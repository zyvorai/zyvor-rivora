// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package outlier

import (
	"testing"
	"time"

	"github.com/zyvorai/rivora/internal/config"
)

type fake struct {
	ejected map[uint32]bool
	refuse  bool
}

func (f *fake) Eject(id uint32) bool {
	if f.refuse {
		return false
	}
	f.ejected[id] = true
	return true
}
func (f *fake) Restore(id uint32) { delete(f.ejected, id) }

func TestDetector(t *testing.T) {
	cfg := config.OutlierDetection{Enabled: true, Window: 10 * time.Second, MinFailures: 3, FailurePercent: 50, EjectionTime: 30 * time.Second}
	d := New(cfg)
	f := &fake{ejected: map[uint32]bool{}}
	now := time.Unix(1000, 0)
	var c [3]Counts
	c[1] = Counts{Attempts: 100, Failures: 100} // history from before this process
	step := func(after time.Duration) {
		now = now.Add(after)
		d.Observe(now, map[uint32]Counts{1: c[1], 2: c[2]}, f)
	}
	step(0)
	step(time.Second)
	if len(f.ejected) != 0 {
		t.Fatal("ejected on counts that predate the detector")
	}

	// Two failures: under the minimum. Many failures among far more successes: under the ratio.
	c[1] = Counts{Attempts: 102, Failures: 102}
	c[2] = Counts{Attempts: 100, Failures: 20}
	step(time.Second)
	if len(f.ejected) != 0 {
		t.Fatalf("ejected %v below the thresholds", f.ejected)
	}
	// They age out of the window, so two more are still only two.
	c[1] = Counts{Attempts: 104, Failures: 104}
	step(20 * time.Second)
	if len(f.ejected) != 0 {
		t.Fatal("failures older than the window still counted")
	}
	c[1] = Counts{Attempts: 105, Failures: 105}
	step(time.Second)
	if !f.ejected[1] || f.ejected[2] {
		t.Fatalf("ejected = %v, want only 1", f.ejected)
	}

	step(29 * time.Second)
	if !f.ejected[1] {
		t.Fatal("restored before the ejection time")
	}
	step(2 * time.Second)
	if f.ejected[1] {
		t.Fatal("not restored after the ejection time")
	}
	// Failing again is ejected for longer.
	c[1] = Counts{Attempts: 110, Failures: 110}
	step(time.Second)
	step(31 * time.Second)
	if !f.ejected[1] {
		t.Fatal("second ejection should last twice as long")
	}
	step(30 * time.Second)
	if f.ejected[1] {
		t.Fatal("second ejection never ended")
	}
}

func TestDetectorRefusedEjectionIsRetried(t *testing.T) {
	d := New(config.OutlierDetection{Window: time.Minute, MinFailures: 1, FailurePercent: 50, EjectionTime: time.Second})
	f := &fake{ejected: map[uint32]bool{}, refuse: true}
	now := time.Unix(0, 0)
	d.Observe(now, map[uint32]Counts{1: {}}, f)
	d.Observe(now.Add(time.Second), map[uint32]Counts{1: {Attempts: 5, Failures: 5}}, f)
	f.refuse = false
	d.Observe(now.Add(2*time.Second), map[uint32]Counts{1: {Attempts: 5, Failures: 5}}, f)
	if !f.ejected[1] {
		t.Fatal("a refused ejection must be retried while the failures are in the window")
	}
}
