// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/maglev"
)

// minFallbackSlots is the smallest table a VIP is given when its own size class is not free.
const minFallbackSlots = 101

// placeTableLocked returns where entry's table of `backends` backends should live: its present
// extent if that is large enough, else a new one of size want. With no room for that it first
// takes back what other VIPs hold beyond their need, then settles for less: a smaller table
// spreads flows less evenly, which is much better than keeping a table that names backends the
// VIP no longer has.
func (d *Dataplane) placeTableLocked(entry *serviceEntry, backends int, want uint32) (extent, bool, error) {
	have := entry.extent
	if have.size >= want {
		return have, false, nil
	}
	ext, err := d.maglevAlloc.Alloc(want)
	if err != nil {
		d.shrinkTablesLocked(entry)
		ext, err = d.maglevAlloc.Alloc(want)
	}
	if err == nil {
		return ext, true, nil
	}
	size := maglev.LargestPrime(min(d.maglevAlloc.largestFree(), want))
	if size > have.size && size >= minFallbackSlots && int(size) > backends {
		if ext, err := d.maglevAlloc.Alloc(size); err == nil {
			return ext, true, nil
		}
	}
	if have.size > 0 {
		return have, false, nil
	}
	return extent{}, false, err
}

// shrinkTablesLocked moves every other VIP holding a larger table than it needs (one that has
// lost backends since it was placed) into the front of its own extent and frees the rest. It
// writes in place: every slot, old or new, names one of the VIP's current backends, so lookups
// made meanwhile are served whichever size they read.
func (d *Dataplane) shrinkTablesLocked(skip *serviceEntry) {
	for key, entry := range d.services {
		if entry == skip || d.unclaimed[key] || len(entry.backendIDs) == 0 {
			continue
		}
		desired := desiredBackends(entry.vip)
		size := maglevSizeLocked(entry, desired)
		if entry.extent.size <= size {
			continue
		}
		var sc bpfmaps.ServiceConfig
		m := d.dp.Maps[bpfmaps.MapServiceConfig]
		if err := m.Lookup(&entry.serviceID, &sc); err != nil {
			continue
		}
		old := entry.extent
		if err := d.writeTableLocked(entry, extent{offset: old.offset, size: size}, false, desired); err != nil {
			continue
		}
		sc.MaglevSize = size
		if err := m.Update(&entry.serviceID, &sc, ebpf.UpdateAny); err != nil {
			// The datapath still reads the whole extent, which holds valid backends: keep it.
			d.warn("could not shrink a VIP's maglev table", "vip", key, "err", fmt.Errorf("update service_config_map: %w", err))
			entry.extent, entry.table, entry.tableMembers = old, nil, ""
			continue
		}
		d.maglevAlloc.Free(extent{offset: old.offset + size, size: old.size - size})
	}
}
