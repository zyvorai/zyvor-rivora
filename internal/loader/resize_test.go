// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package loader

import (
	"fmt"
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

// Needs Linux, root and a bpffs; skips elsewhere.
func TestResizePinnedKeepsEntries(t *testing.T) {
	dir := fmt.Sprintf("/sys/fs/bpf/rivora-test-%d", os.Getpid())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Skipf("no bpffs here: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	spec := &ebpf.MapSpec{Name: "flows", Type: ebpf.LRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 1024}
	old, err := ebpf.NewMap(spec)
	if err != nil {
		t.Skipf("cannot create maps here: %v", err)
	}
	defer old.Close()
	if err := old.Pin(dir + "/flows"); err != nil {
		t.Skipf("cannot pin here: %v", err)
	}
	const n = 300
	for i := uint32(0); i < n; i++ {
		if err := old.Put(i, i*2); err != nil {
			t.Fatal(err)
		}
	}

	for _, size := range []uint32{8192, 2048} {
		want := spec.Copy()
		want.MaxEntries = size
		m, resized, err := resizePinned(dir, "flows", want)
		if err != nil || !resized {
			t.Fatalf("to %d: resized=%v err=%v", size, resized, err)
		}
		m.Close()
		m, err = ebpf.LoadPinnedMap(dir+"/flows", nil)
		if err != nil {
			t.Fatal(err)
		}
		if m.MaxEntries() != size {
			t.Fatalf("pinned map has %d entries, want %d", m.MaxEntries(), size)
		}
		for i := uint32(0); i < n; i++ {
			var v uint32
			if err := m.Lookup(i, &v); err != nil || v != i*2 {
				t.Fatalf("to %d: entry %d = %d, %v", size, i, v, err)
			}
		}
		m.Close()
	}

	same := spec.Copy()
	same.MaxEntries = 2048
	if m, resized, err := resizePinned(dir, "flows", same); err != nil || resized || m == nil {
		t.Fatalf("same size: resized=%v err=%v", resized, err)
	} else {
		m.Close()
	}
	if m, _, err := resizePinned(dir, "absent", same); err != nil || m != nil {
		t.Fatalf("absent pin: %v %v", m, err)
	}
}

// An older build's maglev_table is smaller. Its slots keep their indexes, which the pinned
// service_config offsets refer to.
func TestResizePinnedGrowsArray(t *testing.T) {
	dir := fmt.Sprintf("/sys/fs/bpf/rivora-test-array-%d", os.Getpid())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Skipf("no bpffs here: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	spec := &ebpf.MapSpec{Name: "maglev_table", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 65537}
	old, err := ebpf.NewMap(spec)
	if err != nil {
		t.Skipf("cannot create maps here: %v", err)
	}
	defer old.Close()
	if err := old.Pin(dir + "/maglev_table"); err != nil {
		t.Skipf("cannot pin here: %v", err)
	}
	for _, i := range []uint32{0, 1, 1031, 65536} {
		if err := old.Put(i, i+7); err != nil {
			t.Fatal(err)
		}
	}
	want := spec.Copy()
	want.MaxEntries = 4096 * 1031
	m, resized, err := resizePinned(dir, "maglev_table", want)
	if err != nil || !resized {
		t.Fatalf("resized=%v err=%v", resized, err)
	}
	defer m.Close()
	for _, i := range []uint32{0, 1, 1031, 65536} {
		var v uint32
		if err := m.Lookup(i, &v); err != nil || v != i+7 {
			t.Errorf("slot %d = %d, %v", i, v, err)
		}
	}
	if !grownTables["maglev_table"] {
		t.Error("maglev_table is not carried over on upgrade")
	}
}
