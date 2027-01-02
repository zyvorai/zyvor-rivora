// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"fmt"
	"slices"
	"testing"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/config"
)

func numberedBackends(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.200.%d.%d", (from+i)/256, (from+i)%256)
	}
	return out
}

// tableNames returns the backends key's table names, as the datapath reads it.
func tableNames(t *testing.T, d *Dataplane, key string) []string {
	t.Helper()
	d.mu.Lock()
	entry := d.services[key]
	sid := entry.serviceID
	byID := map[uint32]string{}
	for name, id := range entry.backendIDs {
		byID[id] = name
	}
	d.mu.Unlock()
	var sc bpfmaps.ServiceConfig
	if err := d.dp.Maps[bpfmaps.MapServiceConfig].Lookup(&sid, &sc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := range sc.MaglevSize {
		slot, id := sc.MaglevOffset+i, uint32(0)
		if err := d.dp.Maps[bpfmaps.MapMaglevTable].Lookup(&slot, &id); err != nil {
			t.Fatal(err)
		}
		name, ok := byID[id]
		if !ok {
			name = fmt.Sprintf("backend %d, not one of the VIP's", id)
		}
		seen[name] = true
	}
	var out []string
	for name := range seen {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func withPort(addrs []string) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a + ":8080"
	}
	slices.Sort(out)
	return out
}

// Every one of MaxVIPs VIPs can be programmed.
func TestMaglevHoldsMaxVIPs(t *testing.T) {
	d := New(config.Config{}, kernelDatapath(t))
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	var last config.VIP
	for i := range bpfmaps.MaxVIPs {
		last = natVIP(fmt.Sprintf("10.%d.%d.1", i/256, i%256), 80, config.ProtoTCP, "10.200.0.1", "10.200.0.2")
		if err := d.UpsertVIP(last); err != nil {
			t.Fatalf("VIP %d: %v", i+1, err)
		}
	}
	if got, want := tableNames(t, d, VIPKey(last)), withPort([]string{"10.200.0.1", "10.200.0.2"}); !slices.Equal(got, want) {
		t.Errorf("last VIP's table names %v, want %v", got, want)
	}
}

// With no room to give a VIP the table its new backends call for, it still gets a table over
// those backends and none of the removed ones.
func TestMaglevFullTableNeverKeepsRemovedBackends(t *testing.T) {
	d := New(config.Config{}, kernelDatapath(t))
	d.maglevAlloc = newExtentAllocator(3000)
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	old, next := numberedBackends(0, 5), numberedBackends(100, 30)
	a := natVIP("10.0.0.1", 80, config.ProtoTCP, old...)
	b := natVIP("10.0.0.2", 80, config.ProtoTCP, old...) // keeps the removed backends healthy
	for _, v := range []config.VIP{a, b} {
		if err := d.UpsertVIP(v); err != nil {
			t.Fatal(err)
		}
	}
	// 30 backends call for 4099 slots; 938 are free.
	if err := d.UpsertVIP(natVIP("10.0.0.1", 80, config.ProtoTCP, next...)); err != nil {
		t.Fatal(err)
	}
	if got := tableNames(t, d, VIPKey(a)); !slices.Equal(got, withPort(next)) {
		t.Errorf("table names %d backends %v, want the 30 new ones", len(got), got)
	}
	// A VIP added now gets what is left.
	c := natVIP("10.0.0.3", 80, config.ProtoTCP, "10.200.9.1")
	if err := d.UpsertVIP(c); err != nil {
		t.Fatalf("new VIP in a nearly full table: %v", err)
	}
	if got := tableNames(t, d, VIPKey(c)); !slices.Equal(got, withPort([]string{"10.200.9.1"})) {
		t.Errorf("new VIP's table names %v", got)
	}
	// Health changes still rebuild a table that is smaller than its class.
	id := backendID(t, d, VIPKey(a), next[0])
	if err := d.SetBackendHealth(id, false); err != nil {
		t.Fatal(err)
	}
	if got := tableNames(t, d, VIPKey(a)); !slices.Equal(got, withPort(next[1:])) {
		t.Errorf("after a failed probe the table names %d backends, want 29", len(got))
	}
}

// A VIP that has lost backends gives the room back when another needs it.
func TestMaglevFullTableTakesBackUnusedRoom(t *testing.T) {
	d := New(config.Config{}, kernelDatapath(t))
	d.maglevAlloc = newExtentAllocator(5130) // 4099 + 1031
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	big := natVIP("10.0.0.1", 80, config.ProtoTCP, numberedBackends(0, 30)...)
	if err := d.UpsertVIP(big); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertVIP(natVIP("10.0.0.1", 80, config.ProtoTCP, "10.200.0.1")); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		v := natVIP(addr, 80, config.ProtoTCP, "10.200.9.1")
		if err := d.UpsertVIP(v); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		d.mu.Lock()
		size := d.services[VIPKey(v)].extent.size
		d.mu.Unlock()
		if size != 1031 {
			t.Errorf("%s has %d slots, want 1031", addr, size)
		}
	}
	if got := tableNames(t, d, VIPKey(big)); !slices.Equal(got, withPort([]string{"10.200.0.1"})) {
		t.Errorf("shrunk VIP's table names %v", got)
	}
}

// Weights beyond the largest table (a Gateway API split can ask for them) are scaled, not
// refused with the old backends left in place.
func TestMaglevOversizedWeights(t *testing.T) {
	d := New(config.Config{}, kernelDatapath(t))
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	first := natVIP("10.0.0.1", 80, config.ProtoTCP, "10.200.0.1")
	keep := natVIP("10.0.0.2", 80, config.ProtoTCP, "10.200.0.1")
	for _, v := range []config.VIP{first, keep} {
		if err := d.UpsertVIP(v); err != nil {
			t.Fatal(err)
		}
	}
	heavy := natVIP("10.0.0.1", 80, config.ProtoTCP, "10.200.0.2", "10.200.0.3")
	for i := range heavy.Backends {
		heavy.Backends[i].Weight = 100000
	}
	if err := d.UpsertVIP(heavy); err != nil {
		t.Fatal(err)
	}
	if got := tableNames(t, d, VIPKey(heavy)); !slices.Equal(got, withPort([]string{"10.200.0.2", "10.200.0.3"})) {
		t.Errorf("table names %v", got)
	}
}
