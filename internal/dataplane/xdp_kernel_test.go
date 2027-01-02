// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/config"
	"github.com/zyvorai/rivora/internal/loader"
)

// xdpProgram loads the real XDP program over dp's maps, to be driven with BPF_PROG_TEST_RUN.
func xdpProgram(t *testing.T, dp *loader.Datapath) *ebpf.Program {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(filepath.Join("..", "..", "bpf", "xdp_ingress.o"))
	if err != nil {
		t.Fatal(err)
	}
	repl := map[string]*ebpf.Map{}
	for name, ms := range spec.Maps {
		ms.Pinning = ebpf.PinNone
		repl[name] = dp.Maps[name]
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	return coll.Programs["rivora_xdp_ingress"]
}

const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// frame is an Ethernet frame from src:sport to dst:80. The checksums are left zero: the tests
// read only the addresses the program rewrites. flags is ignored for UDP.
func frame(src, dst string, sport uint16, proto config.Protocol, flags byte) []byte {
	s, d := net.ParseIP(src), net.ParseIP(dst)
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4, sport)
	binary.BigEndian.PutUint16(l4[2:], 80)
	num := byte(17)
	if proto == config.ProtoTCP {
		num, l4[12], l4[13] = 6, 5<<4, flags
	} else {
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	}
	eth := make([]byte, 14)
	if d4 := d.To4(); d4 != nil {
		eth[12] = 0x08
		ip := make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, num
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4)))
		copy(ip[12:], s.To4())
		copy(ip[16:], d4)
		return append(append(eth, ip...), l4...)
	}
	eth[12], eth[13] = 0x86, 0xdd
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, num, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
	copy(ip[8:], s)
	copy(ip[24:], d)
	return append(append(eth, ip...), l4...)
}

// sentTo runs in through prog and returns the destination address it leaves with: the backend's,
// under full-NAT.
func sentTo(t *testing.T, prog *ebpf.Program, in []byte) string {
	t.Helper()
	out := make([]byte, len(in)+256)
	opts := &ebpf.RunOptions{Data: in, DataOut: out}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	const xdpPass = 2
	if ret != xdpPass {
		t.Fatalf("program returned %d, want XDP_PASS", ret)
	}
	if in[12] == 0x08 {
		return net.IP(opts.DataOut[30:34]).String()
	}
	return net.IP(opts.DataOut[38:54]).String()
}

// A new connection never follows what an earlier one on the same 5-tuple used, and a flow is only
// kept on a backend its VIP still has.
func TestXDPAffinityNeverOutlivesMembership(t *testing.T) {
	for _, fam := range []struct{ name, client, vip1, vip2, be1, be2 string }{
		{"ipv4", "192.0.2.7", "10.0.0.1", "10.0.0.2", "10.1.0.1", "10.1.0.2"},
		{"ipv6", "2001:db8:c::7", "2001:db8::1", "2001:db8::2", "2001:db8:1::1", "2001:db8:1::2"},
	} {
		for _, proto := range []config.Protocol{config.ProtoTCP, config.ProtoUDP} {
			t.Run(fam.name+"/"+string(proto), func(t *testing.T) {
				dp := kernelDatapath(t)
				d := New(config.Config{}, dp)
				if err := d.Apply(nil); err != nil {
					t.Fatal(err)
				}
				prog := xdpProgram(t, dp)
				upsert := func(vip string, backends ...string) config.VIP {
					v := natVIP(vip, 80, proto, backends...)
					if err := d.UpsertVIP(v); err != nil {
						t.Fatal(err)
					}
					return v
				}
				send := func(flags byte) string {
					return sentTo(t, prog, frame(fam.client, fam.vip1, 40000, proto, flags))
				}
				check := func(what, got, want string) {
					t.Helper()
					if got != want {
						t.Errorf("%s: sent to %s, want %s", what, got, want)
					}
				}

				// A second VIP keeps be1 referenced, so it stays healthy when VIP1 drops it.
				upsert(fam.vip2, fam.be1)
				vip1 := upsert(fam.vip1, fam.be1)
				check("first connection", send(tcpSYN), fam.be1)
				check("its next packet", send(tcpACK), fam.be1)

				// be1 drains while be2 is added: what it already carries stays.
				upsert(fam.vip1, fam.be1, fam.be2)
				if err := d.SetBackendDrainingByKey(VIPKey(vip1), fam.be1+":8080", true); err != nil {
					t.Fatal(err)
				}
				check("established flow on a draining backend", send(tcpACK), fam.be1)
				if proto == config.ProtoTCP {
					check("new connection from the same port, draining", send(tcpSYN), fam.be2)
				}
				if err := d.SetBackendDrainingByKey(VIPKey(vip1), fam.be1+":8080", false); err != nil {
					t.Fatal(err)
				}
				upsert(fam.vip1, fam.be1) // put the entry back on be1 for the removal below
				check("back on be1", send(tcpSYN), fam.be1)

				upsert(fam.vip1, fam.be2)
				check("flow of a backend removed from the VIP", send(tcpACK), fam.be2)

				upsert(fam.vip1, fam.be1)
				check("new connection after the change", send(tcpSYN), fam.be1)
			})
		}
	}
}

// A restart keeps the published members, and removes those of VIPs that are gone.
func TestXDPAdoptionKeepsMembers(t *testing.T) {
	dp := kernelDatapath(t)
	vip := natVIP("10.0.0.1", 80, config.ProtoTCP, "10.1.0.1", "10.1.0.2")
	first := New(config.Config{}, dp)
	if err := first.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if err := first.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	// A draining backend is left out of the table but is still a member.
	if err := first.SetBackendDrainingByKey(VIPKey(vip), "10.1.0.2:8080", true); err != nil {
		t.Fatal(err)
	}
	stale := bpfmaps.ServiceMember{ServiceID: 99, BackendID: 1}
	if err := dp.Maps[bpfmaps.MapServiceMember].Put(&stale, uint8(1)); err != nil {
		t.Fatal(err)
	}

	second := New(config.Config{}, dp)
	if err := second.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if n := countEntries(t, dp.Maps[bpfmaps.MapServiceMember]); n != 2 {
		t.Errorf("after adoption: %d members, want the VIP's 2", n)
	}
	vip.Backends = vip.Backends[:1]
	if err := second.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	if n := countEntries(t, dp.Maps[bpfmaps.MapServiceMember]); n != 1 {
		t.Errorf("after the draining backend left: %d members, want 1", n)
	}
	if err := second.RemoveVIP(VIPKey(vip)); err != nil {
		t.Fatal(err)
	}
	if n := countEntries(t, dp.Maps[bpfmaps.MapServiceMember]); n != 0 {
		t.Errorf("after the VIP was removed: %d members", n)
	}
}
