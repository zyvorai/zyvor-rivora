// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/config"
	"github.com/zyvorai/rivora/internal/loader"
)

// natPrograms loads the real ingress and egress programs over dp's maps.
func natPrograms(t *testing.T, dp *loader.Datapath) (in, out *ebpf.Program) {
	t.Helper()
	load := func(obj, prog string) *ebpf.Program {
		spec, err := ebpf.LoadCollectionSpec(filepath.Join("..", "..", "bpf", obj))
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
			t.Fatalf("load %s: %v", obj, err)
		}
		t.Cleanup(coll.Close)
		return coll.Programs[prog]
	}
	return load("xdp_ingress.o", "rivora_xdp_ingress"), load("tc_nat.o", "rivora_tc_nat_egress")
}

const (
	natSYN = 0x02
	natACK = 0x10
)

type natPacket struct {
	src, dst     string
	sport, dport uint16
}

// checksum is the Internet checksum of the pieces; over data that carries its own it is 0.
func checksum(pieces ...[]byte) uint16 {
	var sum uint32
	for _, p := range pieces {
		for i := 0; i+1 < len(p); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(p[i:]))
		}
		if len(p)%2 == 1 {
			sum += uint32(p[len(p)-1]) << 8
		}
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// run sends p through prog as a TCP segment or UDP datagram with correct checksums, and returns
// what comes out, checking that its checksums still are.
func (p natPacket) run(t *testing.T, prog *ebpf.Program, proto config.Protocol, flags byte) natPacket {
	t.Helper()
	src, dst := net.ParseIP(p.src), net.ParseIP(p.dst)
	v4 := src.To4() != nil
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4, p.sport)
	binary.BigEndian.PutUint16(l4[2:], p.dport)
	num, sumAt := byte(6), 16
	if proto == config.ProtoTCP {
		l4[12], l4[13] = 5<<4, flags
	} else {
		num, sumAt = 17, 6
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	}
	pseudo := func(s, d []byte) []byte {
		return append(append(append([]byte{}, s...), d...), 0, num, 0, byte(len(l4)))
	}
	var ip, ps []byte
	ethType := uint16(0x0800)
	if v4 {
		ip = make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, num
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(l4)))
		copy(ip[12:], src.To4())
		copy(ip[16:], dst.To4())
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		ps = pseudo(src.To4(), dst.To4())
	} else {
		ethType = 0x86dd
		ip = make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, num, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
		copy(ip[8:], src)
		copy(ip[24:], dst)
		ps = pseudo(src, dst)
	}
	binary.BigEndian.PutUint16(l4[sumAt:], checksum(ps, l4))
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], ethType)
	frame := append(append(eth, ip...), l4...)

	opts := &ebpf.RunOptions{Data: frame, DataOut: make([]byte, len(frame)+256)}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	// XDP_PASS is 2; TC_ACT_OK is 0.
	if want := map[ebpf.ProgramType]uint32{ebpf.XDP: 2, ebpf.SchedCLS: 0}[prog.Type()]; ret != want {
		t.Fatalf("%+v: program returned %d, want %d", p, ret, want)
	}
	got := opts.DataOut[14:]
	var out natPacket
	var gotPs, seg []byte
	if v4 {
		if checksum(got[:20]) != 0 {
			t.Errorf("%+v: bad IPv4 header checksum", p)
		}
		out.src, out.dst = net.IP(got[12:16]).String(), net.IP(got[16:20]).String()
		gotPs, seg = pseudo(got[12:16], got[16:20]), got[20:40]
	} else {
		out.src, out.dst = net.IP(got[8:24]).String(), net.IP(got[24:40]).String()
		gotPs, seg = pseudo(got[8:24], got[24:40]), got[40:60]
	}
	if checksum(gotPs, seg) != 0 {
		t.Errorf("%+v: bad L4 checksum", p)
	}
	out.sport, out.dport = binary.BigEndian.Uint16(seg), binary.BigEndian.Uint16(seg[2:])
	return out
}

// Two VIPs share a backend and a client uses one source port for both: the backend must see two
// connections, and each reply must come back from its own VIP to the client's port.
func TestNATSharedBackendSameClientPort(t *testing.T) {
	for _, fam := range []struct{ name, client, vip1, vip2, be string }{
		{"ipv4", "192.0.2.7", "10.0.0.1", "10.0.0.2", "10.1.0.1"},
		{"ipv6", "2001:db8:c::7", "2001:db8::1", "2001:db8::2", "2001:db8:1::1"},
	} {
		for _, proto := range []config.Protocol{config.ProtoTCP, config.ProtoUDP} {
			for _, snat := range []bool{false, true} {
				name := fam.name + "/" + string(proto)
				if snat {
					name += "/sourceNAT"
				}
				t.Run(name, func(t *testing.T) {
					dp := kernelDatapath(t)
					d := New(config.Config{}, dp)
					d.SetSNATEnabler(func() error { return nil })
					if err := d.Apply(nil); err != nil {
						t.Fatal(err)
					}
					in, out := natPrograms(t, dp)
					for _, vip := range []string{fam.vip1, fam.vip2} {
						v := natVIP(vip, 80, proto, fam.be)
						v.SourceNAT = snat
						if err := d.UpsertVIP(v); err != nil {
							t.Fatal(err)
						}
					}
					const cport = 40000
					// forward returns the source port the backend sees.
					forward := func(vip string, port uint16, flags byte) uint16 {
						t.Helper()
						got := natPacket{fam.client, vip, port, 80}.run(t, in, proto, flags)
						if got.dst != fam.be || got.dport != 8080 || got.src != fam.client {
							t.Fatalf("to %s: forwarded as %+v", vip, got)
						}
						return got.sport
					}
					reply := func(seen uint16, vip string, port uint16) {
						t.Helper()
						got := natPacket{fam.be, fam.client, 8080, seen}.run(t, out, proto, natACK)
						if want := (natPacket{vip, fam.client, 80, port}); got != want {
							t.Errorf("reply to port %d went out as %+v, want %+v", seen, got, want)
						}
					}
					one := forward(fam.vip1, cport, natSYN)
					two := forward(fam.vip2, cport, natSYN)
					if one != cport || two == cport {
						t.Fatalf("backend sees ports %d and %d; want %d and another", one, two, cport)
					}
					// Both stay as they were, however their packets interleave.
					for range 2 {
						if got := forward(fam.vip1, cport, natACK); got != one {
							t.Errorf("first connection moved to port %d", got)
						}
						if got := forward(fam.vip2, cport, natACK); got != two {
							t.Errorf("second connection moved to port %d", got)
						}
						reply(one, fam.vip1, cport)
						reply(two, fam.vip2, cport)
					}
					if got := forward(fam.vip2, cport, natSYN); got != two {
						t.Errorf("a retransmitted SYN moved to port %d", got)
					}
					// The translated port used as a real one by the same client is not mistaken
					// for the translated flow.
					three := forward(fam.vip2, two, natSYN)
					if three == two {
						t.Errorf("port %d serves two connections to one VIP", two)
					}
					reply(three, fam.vip2, two)
					reply(two, fam.vip2, cport)
				})
			}
		}
	}
}
