// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
)

// DefaultFlowTableSize is the max_entries the BPF objects declare for the flow
// tables.
const DefaultFlowTableSize = 65536

// flowTables are the maps FlowTableSize sizes.
var flowTables = map[string]bool{
	"connection_affinity_map":  true,
	"connection_affinity_map6": true,
	"nat_reverse_map":          true,
	"nat_reverse_map6":         true,
}

// grownTables are arrays that a newer build declares larger than a pinned one from an older
// build; their entries keep their indexes in the new map.
var grownTables = map[string]bool{
	"maglev_table":         true,
	"affinity_timeout_map": true,
}

// resizePinned returns the map pinned at dir/name with spec's size, replacing
// one of another size and carrying its entries over (as many as fit). The pin is
// only replaced once the new map is filled. resized is false when the size
// already matched; a missing pin is (nil, false, nil).
func resizePinned(dir, name string, spec *ebpf.MapSpec) (m *ebpf.Map, resized bool, err error) {
	path := filepath.Join(dir, name)
	old, err := ebpf.LoadPinnedMap(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if old.MaxEntries() == spec.MaxEntries {
		return old, false, nil
	}
	defer old.Close()

	fresh := spec.Copy()
	fresh.Pinning = ebpf.PinNone
	next, err := ebpf.NewMap(fresh)
	if err != nil {
		return nil, false, fmt.Errorf("resize %s to %d entries: %w", name, spec.MaxEntries, err)
	}
	defer func() {
		if err != nil {
			next.Close()
		}
	}()

	key, value := make([]byte, old.KeySize()), make([]byte, old.ValueSize())
	it := old.Iterate()
	for n := uint32(0); n < min(old.MaxEntries(), spec.MaxEntries) && it.Next(&key, &value); n++ {
		if err := next.Put(key, value); err != nil {
			return nil, false, fmt.Errorf("resize %s: copy entry: %w", name, err)
		}
	}
	// A busy table can abort the walk; what was copied is still worth keeping.
	if e := it.Err(); e != nil && !errors.Is(e, ebpf.ErrIterationAborted) {
		return nil, false, fmt.Errorf("resize %s: read entries: %w", name, e)
	}

	tmp := path + "_new" // bpffs refuses dots in names
	_ = os.Remove(tmp)
	if err := next.Pin(tmp); err != nil {
		return nil, false, fmt.Errorf("resize %s: pin: %w", name, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = next.Unpin()
		return nil, false, fmt.Errorf("resize %s: replace pin: %w", name, err)
	}
	return next, true, nil
}
