// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package bgp

import (
	"context"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"

	"github.com/zyvorai/rivora/internal/config"
)

// A router such as FRR holds BGP down while BFD is down, so BFD must run before BGP is up.
func TestBFDStartsBeforeBGPIsEstablished(t *testing.T) {
	cfg := config.BGP{ASN: 65001, RouterID: "10.0.0.1",
		Peers: []config.BGPPeer{{Address: "127.0.0.1", ASN: 65000, BFD: true}}}
	// Nothing listens on the peer's port: BGP never gets established.
	sp, err := newSpeaker(cfg, &fakeSource{}, testLogger(), -1, map[string]uint32{"127.0.0.1": 1})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		sessions := 0
		sp.server.ListBfdPeer(context.Background(), func(string, *api.BfdPeerState) { sessions++ })
		if sessions == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no BFD session without an established BGP session")
		}
	}
}
