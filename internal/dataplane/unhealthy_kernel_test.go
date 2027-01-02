// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"slices"
	"testing"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/config"
)

// maglevProbes mirrors RIVORA_MAGLEV_PROBES in bpf/rivora_common.h.
const maglevProbes = 8

// Two addresses whose Maglev table has long runs of one backend: built over both, about one hash
// in five has no healthy backend within the probe window once one of them is down.
const (
	runsA = "10.244.1.3"
	runsB = "10.244.2.4"
)

// tableAndDrops reads key's extent of maglev_table and counts the hashes pick_backend() would drop,
// using the same probe walk over the health map.
func tableAndDrops(t *testing.T, d *Dataplane, key string) (slots []uint32, drops int) {
	t.Helper()
	d.mu.Lock()
	ext := d.services[key].extent
	d.mu.Unlock()
	slots = make([]uint32, ext.size)
	for i := range slots {
		slot := ext.offset + uint32(i)
		if err := d.dp.Maps[bpfmaps.MapMaglevTable].Lookup(&slot, &slots[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i := range slots {
		served := false
		for p := 0; p < maglevProbes && !served; p++ {
			id := slots[(i+p)%len(slots)]
			var h uint8
			if err := d.dp.Maps[bpfmaps.MapBackendHealth].Lookup(&id, &h); err != nil {
				t.Fatal(err)
			}
			served = h == bpfmaps.HealthHealthy
		}
		if !served {
			drops++
		}
	}
	return slots, drops
}

func backendID(t *testing.T, d *Dataplane, key, addr string) uint32 {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	id, ok := d.services[key].backendIDs[addr+":8080"]
	if !ok {
		t.Fatalf("%s has no backend %s", key, addr)
	}
	return id
}

func TestMaglevTableFollowsBackendHealth(t *testing.T) {
	d := New(config.Config{}, kernelDatapath(t))
	if err := d.Apply(nil); err != nil {
		t.Fatal(err)
	}
	vip := natVIP("10.0.0.1", 80, config.ProtoTCP, runsA, runsB)
	if err := d.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	key := VIPKey(vip)
	a, b := backendID(t, d, key, runsA), backendID(t, d, key, runsB)
	full, drops := tableAndDrops(t, d, key)
	if drops != 0 {
		t.Fatalf("all healthy: %d drops", drops)
	}

	changes := map[string]func(uint32, bool) error{
		"probe failure":  func(id uint32, out bool) error { return d.SetBackendHealth(id, !out) },
		"endpoint drain": d.SetBackendDraining,
		"operator drain": d.SetBackendAdminDraining,
		"drain by key": func(_ uint32, out bool) error {
			return d.SetBackendDrainingByKey(key, runsB+":8080", out)
		},
	}
	for name, set := range changes {
		if err := set(b, true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		slots, drops := tableAndDrops(t, d, key)
		if drops != 0 || slices.Contains(slots, b) {
			t.Errorf("%s: %d/%d hashes dropped, table still names the backend: %v", name, drops, len(slots), slices.Contains(slots, b))
		}
		if err := set(b, false); err != nil {
			t.Fatalf("%s recovery: %v", name, err)
		}
		if slots, _ := tableAndDrops(t, d, key); !slices.Equal(slots, full) {
			t.Errorf("%s: recovery did not restore the original table", name)
		}
	}

	// With nothing available every flow is dropped, and either backend can come back.
	for _, id := range []uint32{a, b} {
		if err := d.SetBackendHealth(id, false); err != nil {
			t.Fatal(err)
		}
	}
	if slots, drops := tableAndDrops(t, d, key); drops != len(slots) {
		t.Errorf("all down: %d/%d hashes dropped, want all", drops, len(slots))
	}
	if err := d.SetBackendHealth(b, true); err != nil {
		t.Fatal(err)
	}
	if slots, drops := tableAndDrops(t, d, key); drops != 0 || slices.Contains(slots, a) {
		t.Errorf("one recovered: %d drops, table names the down backend: %v", drops, slices.Contains(slots, a))
	}

	// A VIP added while a shared backend is down is built without it.
	other := natVIP("10.0.0.2", 80, config.ProtoTCP, runsA, runsB)
	if err := d.UpsertVIP(other); err != nil {
		t.Fatal(err)
	}
	if slots, _ := tableAndDrops(t, d, VIPKey(other)); slices.Contains(slots, a) {
		t.Error("new VIP's table names a backend that is down")
	}
}

// A restarted rivorad finds tables that omit the backends which were down or draining. They must
// keep their IDs (established connections are pinned to them) and rejoin the table.
func TestMaglevAdoptionKeepsExcludedBackends(t *testing.T) {
	dp := kernelDatapath(t)
	vip := natVIP("10.0.0.1", 80, config.ProtoTCP, runsA, runsB)
	key := VIPKey(vip)

	first := New(config.Config{}, dp)
	if err := first.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if err := first.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	a, b := backendID(t, first, key, runsA), backendID(t, first, key, runsB)
	if err := first.SetBackendAdminDraining(a, true); err != nil {
		t.Fatal(err)
	}

	second := New(config.Config{}, dp)
	if err := second.Apply(nil); err != nil {
		t.Fatal(err)
	}
	// A backend that appears before the excluded one is claimed must not be given its ID.
	unrelated := natVIP("10.0.0.2", 80, config.ProtoTCP, "10.1.0.9")
	if err := second.UpsertVIP(unrelated); err != nil {
		t.Fatal(err)
	}
	if id := backendID(t, second, VIPKey(unrelated), "10.1.0.9"); id == a || id == b {
		t.Fatalf("new backend was given adopted ID %d", id)
	}
	if err := second.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	if got := backendID(t, second, key, runsA); got != a {
		t.Errorf("excluded backend's ID changed from %d to %d", a, got)
	}
	if slots, drops := tableAndDrops(t, second, key); drops != 0 || !slices.Contains(slots, a) {
		t.Errorf("after restart: %d drops, table names the recovered backend: %v", drops, slices.Contains(slots, a))
	}

	// One that the new spec no longer lists is removed once the first pass is over.
	third := New(config.Config{}, dp)
	if err := second.SetBackendAdminDraining(a, true); err != nil {
		t.Fatal(err)
	}
	if err := third.Apply(nil); err != nil {
		t.Fatal(err)
	}
	vip.Backends = vip.Backends[1:]
	if err := third.UpsertVIP(vip); err != nil {
		t.Fatal(err)
	}
	third.PruneUnclaimed()
	var info bpfmaps.BackendInfo
	if err := dp.Maps[bpfmaps.MapBackend].Lookup(&a, &info); err == nil {
		t.Errorf("backend_map still has unclaimed backend %d", a)
	}
}
