// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package dataplane

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/zyvorai/rivora/internal/bpfmaps"
	"github.com/zyvorai/rivora/internal/outlier"
)

// Passive outlier detection's half in the dataplane: switching the datapath's
// counting on, reading it, and applying ejections. The decisions are
// internal/outlier's.

// applyOutlierConfig tells the datapath whether to count handshakes. Written on
// every start, so a pinned map never keeps an earlier run's setting.
func (d *Dataplane) applyOutlierConfig() error {
	var on, zero uint32
	if d.cfg.OutlierDetection.Enabled {
		on = 1
	}
	m := d.dp.Maps[bpfmaps.MapOutlierConfig]
	if m == nil {
		if on == 0 {
			return nil
		}
		return fmt.Errorf("outlierDetection: this datapath object has no support for it; rebuild the BPF objects")
	}
	if err := m.Update(&zero, &on, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update outlier_config_map: %w", err)
	}
	return nil
}

// OutlierCounts returns every current backend's running handshake counts.
func (d *Dataplane) OutlierCounts() map[uint32]outlier.Counts {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.dp.Maps[bpfmaps.MapOutlierStats]
	if m == nil {
		return nil
	}
	out := make(map[uint32]outlier.Counts, len(d.backendStates))
	for id := range d.backendStates {
		var perCPU []bpfmaps.OutlierStats
		if err := m.Lookup(&id, &perCPU); err != nil {
			continue
		}
		var c outlier.Counts
		for _, s := range perCPU {
			c.Attempts += s.Attempts
			c.Failures += s.Unanswered + s.Refused
		}
		out[id] = c
	}
	return out
}

// Eject stops new flows to backendID, as a drain does; established ones carry
// on. It refuses, returning false, when some VIP listing the backend would be
// left with no healthy backend, or with more than outlierDetection's
// maxEjectedPercent of them ejected (one is always allowed).
func (d *Dataplane) Eject(backendID uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.backendStates[backendID]
	if st == nil || st.ejected || st.health() != bpfmaps.HealthHealthy {
		return false
	}
	for _, entry := range d.services {
		listed, ejected, healthy := false, 1, 0
		for _, id := range entry.backendIDs {
			if id == backendID {
				listed = true
				continue
			}
			if o := d.backendStates[id]; o != nil {
				if o.ejected {
					ejected++
				}
				if o.health() == bpfmaps.HealthHealthy {
					healthy++
				}
			}
		}
		if !listed {
			continue
		}
		allowed := max(1, len(entry.backendIDs)*d.cfg.OutlierDetection.MaxEjectedPercent/100)
		if healthy == 0 || ejected > allowed {
			return false
		}
	}
	st.ejected = true
	// A failed table rebuild leaves the health map, which the datapath checks, correct.
	_ = d.applyHealthLocked(backendID)
	return true
}

// Restore ends an ejection.
func (d *Dataplane) Restore(backendID uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.backendStates[backendID]; st != nil && st.ejected {
		st.ejected = false
		_ = d.applyHealthLocked(backendID)
	}
}

// restoreEjectedLocked ends the ejections of a VIP that has no healthy backend
// left (the others failed a probe, were drained or were removed since): a
// suspect backend beats none.
func (d *Dataplane) restoreEjectedLocked(entry *serviceEntry) {
	var ejected []uint32
	for _, id := range entry.backendIDs {
		st := d.backendStates[id]
		if st == nil {
			continue
		}
		if st.health() == bpfmaps.HealthHealthy {
			return
		}
		if st.ejected {
			ejected = append(ejected, id)
		}
	}
	for _, id := range ejected {
		d.backendStates[id].ejected = false
		_ = d.writeHealthLocked(id)
	}
}
