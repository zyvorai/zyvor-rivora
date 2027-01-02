// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"errors"
	"io"
	"log/slog"
	"testing"
)

// The rule goes in before the program, the program is attached once, and a failed attach is
// retried by the next VIP rather than remembered as done.
func TestSourceNATEnable(t *testing.T) {
	var calls []string
	attachErr := errors.New("no tcx")
	s := &sourceNAT{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		ensure: func() error { calls = append(calls, "rule"); return nil },
		attach: func() error { calls = append(calls, "attach"); return attachErr },
	}
	if err := s.Enable(); !errors.Is(err, attachErr) {
		t.Fatalf("Enable = %v", err)
	}
	attachErr = nil
	for range 2 {
		if err := s.Enable(); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"rule", "attach", "rule", "attach", "rule"}
	if len(calls) != len(want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("calls = %v, want %v", calls, want)
		}
	}
}
