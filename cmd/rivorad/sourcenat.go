// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/rivora/internal/loader"
	"github.com/zyvorai/rivora/internal/snat"
)

// snatRecheck is how often the netfilter rule is restored if something (a firewall reload, `nft
// flush ruleset`) removed it. A static config has no reconcile loop that would otherwise notice.
const snatRecheck = 30 * time.Second

// sourceNAT sets up what VIPs with sourceNAT need from the host, the first time one appears, so
// that a node that never uses it has no extra program and no netfilter table.
type sourceNAT struct {
	logger *slog.Logger
	ensure func() error // the netfilter rule
	attach func() error // the TC ingress marking program

	mu       sync.Mutex
	attached bool
}

func newSourceNAT(dp *loader.Datapath, iface *net.Interface, logger *slog.Logger) *sourceNAT {
	return &sourceNAT{
		logger: logger,
		ensure: snat.Ensure,
		attach: func() error { return dp.AttachTCXIngress(iface) },
	}
}

// Enable is idempotent and safe to call concurrently. The rule goes in before the program, so no
// packet is ever marked with nothing there to act on it.
func (s *sourceNAT) Enable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensure(); err != nil {
		return err
	}
	if s.attached {
		return nil
	}
	if err := s.attach(); err != nil {
		return err
	}
	s.attached = true
	s.logger.Info("sourceNAT enabled", "nftables_table", "inet "+snat.TableName, "mark", snat.Mark)
	if v, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil && strings.TrimSpace(string(v)) == "0" {
		s.logger.Warn("net.ipv4.ip_forward is 0: this node will not forward full-NAT traffic")
	}
	go func() {
		for range time.Tick(snatRecheck) {
			s.mu.Lock()
			err := s.ensure()
			s.mu.Unlock()
			if err != nil {
				s.logger.Error("restore sourceNAT netfilter rule", "err", err)
			}
		}
	}()
	return nil
}

// hasPersistedLink reports whether a previous run left a link of this name pinned.
func hasPersistedLink(name string) bool {
	names, err := loader.PersistedLinks()
	return err == nil && slices.Contains(names, name)
}
