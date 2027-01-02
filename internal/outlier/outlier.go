// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package outlier decides, from the datapath's per-backend counts of failed TCP
// handshakes, which backends to take out of rotation for a while. It is the
// passive half of health checking: the active probes say whether a backend
// answers a probe, this says whether it answers real connections.
package outlier

import (
	"sort"
	"time"

	"github.com/zyvorai/rivora/internal/config"
)

// Counts are a backend's running totals, as the datapath keeps them.
type Counts struct {
	Attempts uint64 // new connections (first SYNs)
	Failures uint64 // of those, unanswered (SYN sent again) or refused (reset)
}

// Actions is what a Detector does to the dataplane.
type Actions interface {
	// Eject takes a backend out of rotation. It returns false, changing nothing,
	// when that would remove too many of a VIP's backends.
	Eject(id uint32) bool
	Restore(id uint32)
}

type sample struct {
	at               time.Time
	attempts, failed uint64
}

type backend struct {
	last     Counts
	samples  []sample
	until    time.Time // non-zero while ejected
	times    int       // ejections in a row, which lengthen the next one
	restored time.Time
}

// Detector is not safe for concurrent use; one loop calls Observe.
type Detector struct {
	cfg      config.OutlierDetection
	backends map[uint32]*backend
}

func New(cfg config.OutlierDetection) *Detector {
	return &Detector{cfg: cfg, backends: map[uint32]*backend{}}
}

// maxEjectionFactor caps how long repeated ejections grow to.
const maxEjectionFactor = 10

// Observe takes the current counts and ejects or restores as they warrant. It
// returns the IDs it ejected and restored.
func (d *Detector) Observe(now time.Time, counts map[uint32]Counts, act Actions) (ejected, restored []uint32) {
	for id := range d.backends {
		if _, ok := counts[id]; !ok {
			delete(d.backends, id) // gone; a later backend may reuse the ID
		}
	}
	ids := make([]uint32, 0, len(counts))
	for id := range counts {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	for _, id := range ids {
		c := counts[id]
		b, known := d.backends[id]
		if !known {
			// The totals outlive rivorad and backend IDs are reused: what is there
			// now is history, not something that just happened.
			d.backends[id] = &backend{last: c}
			continue
		}
		s := sample{at: now, attempts: c.Attempts - b.last.Attempts, failed: c.Failures - b.last.Failures}
		if c.Attempts < b.last.Attempts || c.Failures < b.last.Failures {
			s = sample{at: now} // counters were reset
		}
		b.last = c

		if !b.until.IsZero() {
			if now.Before(b.until) {
				continue // what still arrives is old connections retrying
			}
			b.until, b.restored, b.samples = time.Time{}, now, nil
			act.Restore(id)
			restored = append(restored, id)
			continue
		}

		b.samples = append(b.samples, s)
		for len(b.samples) > 0 && now.Sub(b.samples[0].at) >= d.cfg.Window {
			b.samples = b.samples[1:]
		}
		var attempts, failed uint64
		for _, s := range b.samples {
			attempts += s.attempts
			failed += s.failed
		}
		// A retried SYN can outlive the window that saw it first.
		attempts = max(attempts, failed)
		if failed < uint64(d.cfg.MinFailures) || failed*100 < attempts*uint64(d.cfg.FailurePercent) {
			continue
		}
		if !act.Eject(id) {
			continue
		}
		// A long enough healthy spell forgives earlier ejections.
		if !b.restored.IsZero() && now.Sub(b.restored) > maxEjectionFactor*d.cfg.EjectionTime {
			b.times = 0
		}
		b.times = min(b.times+1, maxEjectionFactor)
		b.until = now.Add(time.Duration(b.times) * d.cfg.EjectionTime)
		b.samples = nil
		ejected = append(ejected, id)
	}
	return ejected, restored
}
