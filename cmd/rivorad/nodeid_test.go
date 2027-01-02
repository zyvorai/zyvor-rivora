// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zyvorai/rivora/internal/config"
)

func TestNodeRouterID(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.7": "10.0.0.7", "": "", "fd00::7": "", "node-a": ""} {
		if got := nodeRouterID(in); got != want {
			t.Errorf("nodeRouterID(%q) = %q, want %q", in, got, want)
		}
	}

	path := filepath.Join(t.TempDir(), "bgp.yaml")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("bgp:\n  asn: 65001\n  peers: [{address: 10.0.0.1, asn: 65000}]\n")
	b, err := config.LoadBGPNode(path, false, "10.0.0.7")
	if err != nil || b.RouterID != "10.0.0.7" {
		t.Errorf("no routerId in the file: %q, %v", b.RouterID, err)
	}
	write("bgp:\n  asn: 65001\n  routerId: 10.9.9.9\n  peers: [{address: 10.0.0.1, asn: 65000}]\n")
	b, err = config.LoadBGPNode(path, false, "10.0.0.7")
	if err != nil || b.RouterID != "10.9.9.9" {
		t.Errorf("a configured routerId must win: %q, %v", b.RouterID, err)
	}
}
