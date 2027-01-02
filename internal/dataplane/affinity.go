// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"fmt"
	"slices"
	"time"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
)

// applyAffinityTimeoutLocked tells the datapath how long service sid remembers
// its clients (0: not at all) and which backends it may remember them on.
func (d *Dataplane) applyAffinityTimeoutLocked(sid uint32, timeout time.Duration, backends []uint32) error {
	timeouts, members := d.dp.Maps[bpfmaps.MapAffinityTimeout], d.dp.Maps[bpfmaps.MapAffinityMember]
	if timeouts == nil || members == nil {
		if timeout == 0 {
			return nil
		}
		return fmt.Errorf("affinityTimeout: this datapath object has no support for it; rebuild the BPF objects")
	}
	seconds := uint32(timeout / time.Second)
	if seconds == 0 {
		backends = nil
	}

	// The map is pinned, so it can hold members from an earlier run.
	var (
		key   bpfmaps.AffinityMember
		value uint8
		stale []bpfmaps.AffinityMember
	)
	it := members.Iterate()
	for it.Next(&key, &value) {
		if key.ServiceID == sid && !slices.Contains(backends, key.BackendID) {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("read affinity_member_map: %w", err)
	}
	for _, k := range stale {
		_ = members.Delete(&k)
	}
	one := uint8(1)
	for _, id := range backends {
		k := bpfmaps.AffinityMember{ServiceID: sid, BackendID: id}
		if err := members.Update(&k, &one, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update affinity_member_map: %w", err)
		}
	}
	if err := timeouts.Update(&sid, &seconds, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update affinity_timeout_map: %w", err)
	}
	return nil
}
