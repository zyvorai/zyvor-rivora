// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"fmt"
	"sort"

	"github.com/zyvorai/rivora/internal/maglev"
)

// extent is a (offset, size) range within the single flat maglev_table —
// one VIP's slice of the shared 65537-slot budget.
type extent struct {
	offset uint32
	size   uint32
}

// maglevSizeClasses are the extent sizes a VIP is normally allocated (see maglev.TableSize).
var maglevSizeClasses = maglev.SizeClasses()

// maglevClassFor returns the smallest size class that fits backendCount
// backends with good Maglev distribution.
func maglevClassFor(backendCount int) uint32 {
	return maglevClassForWeight(backendCount, 0)
}

// maglevClassForWeight is maglevClassFor for weighted backends.
func maglevClassForWeight(backendCount int, totalWeight uint64) uint32 {
	return maglev.TableSize(backendCount, totalWeight)
}

// extentAllocator is a first-fit, coalescing allocator over [0, total) —
// the maglev_table's shared slot space. Every VIP on the node gets a
// non-overlapping extent; extents are freed back to the pool (and merged
// with adjacent free extents) when a VIP is removed or outgrows its
// current extent and moves to a new one.
type extentAllocator struct {
	total uint32
	free  []extent // sorted by offset, non-overlapping
}

func newExtentAllocator(total uint32) *extentAllocator {
	return &extentAllocator{total: total, free: []extent{{offset: 0, size: total}}}
}

func (a *extentAllocator) Alloc(size uint32) (extent, error) {
	for i, e := range a.free {
		if e.size < size {
			continue
		}
		alloc := extent{offset: e.offset, size: size}
		if remaining := e.size - size; remaining == 0 {
			a.free = append(a.free[:i], a.free[i+1:]...)
		} else {
			a.free[i] = extent{offset: e.offset + size, size: remaining}
		}
		return alloc, nil
	}
	return extent{}, fmt.Errorf("no free maglev_table extent of size %d available (table exhausted)", size)
}

func (a *extentAllocator) Free(e extent) {
	if e.size == 0 {
		return
	}
	a.free = append(a.free, e)
	sort.Slice(a.free, func(i, j int) bool { return a.free[i].offset < a.free[j].offset })

	merged := a.free[:1]
	for _, cur := range a.free[1:] {
		last := &merged[len(merged)-1]
		if last.offset+last.size == cur.offset {
			last.size += cur.size
		} else {
			merged = append(merged, cur)
		}
	}
	a.free = merged
}

// largestFree returns the size of the largest free extent.
func (a *extentAllocator) largestFree() uint32 {
	var n uint32
	for _, e := range a.free {
		n = max(n, e.size)
	}
	return n
}
