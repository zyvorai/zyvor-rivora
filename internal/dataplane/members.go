// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
)

// service_member_map tells the datapath which backends each service has, so that a remembered
// flow is never kept on one that has left it. serviceEntry.members mirrors what is published.

// addMemberLocked publishes id as one of entry's backends.
func (d *Dataplane) addMemberLocked(entry *serviceEntry, id uint32) error {
	m := d.dp.Maps[bpfmaps.MapServiceMember]
	if m == nil || entry.members[id] {
		return nil
	}
	key, one := bpfmaps.ServiceMember{ServiceID: entry.serviceID, BackendID: id}, uint8(1)
	if err := m.Update(&key, &one, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update service_member_map: %w", err)
	}
	if entry.members == nil {
		entry.members = map[uint32]bool{}
	}
	entry.members[id] = true
	return nil
}

func (d *Dataplane) removeMemberLocked(entry *serviceEntry, id uint32) {
	m := d.dp.Maps[bpfmaps.MapServiceMember]
	if m == nil || !entry.members[id] {
		return
	}
	key := bpfmaps.ServiceMember{ServiceID: entry.serviceID, BackendID: id}
	if err := m.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return // kept in members, so the next sync tries again
	}
	delete(entry.members, id)
}

// syncMembersLocked publishes exactly entry's current backends.
func (d *Dataplane) syncMembersLocked(entry *serviceEntry) error {
	want := make(map[uint32]bool, len(entry.backendIDs))
	for _, id := range entry.backendIDs {
		want[id] = true
	}
	for id := range entry.members {
		if !want[id] {
			d.removeMemberLocked(entry, id)
		}
	}
	for id := range want {
		if err := d.addMemberLocked(entry, id); err != nil {
			return err
		}
	}
	return nil
}

// adoptMembersLocked reads the pinned members back into the adopted entries and deletes those of
// services that were not adopted, whose IDs are free to be given to another VIP.
func (d *Dataplane) adoptMembersLocked() error {
	m := d.dp.Maps[bpfmaps.MapServiceMember]
	if m == nil {
		return nil
	}
	bySID := make(map[uint32]*serviceEntry, len(d.services))
	for _, e := range d.services {
		bySID[e.serviceID] = e
	}
	var (
		key   bpfmaps.ServiceMember
		value uint8
		stale []bpfmaps.ServiceMember
	)
	it := m.Iterate()
	for it.Next(&key, &value) {
		e := bySID[key.ServiceID]
		if e == nil {
			stale = append(stale, key)
			continue
		}
		if e.members == nil {
			e.members = map[uint32]bool{}
		}
		e.members[key.BackendID] = true
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("scan service_member_map: %w", err)
	}
	for _, k := range stale {
		_ = m.Delete(&k)
	}
	return nil
}
