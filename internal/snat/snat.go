// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package snat owns the netfilter half of a VIP's sourceNAT setting: one nftables table that
// masquerades the packets the TC ingress program marked. Masquerade rewrites the source to this
// node's address on whichever interface leads to the backend, and conntrack allocates the source
// port, so two clients can never be given the same one.
package snat

import (
	"errors"
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	// TableName is the inet-family nftables table rivorad creates; nothing else lives in it.
	TableName = "rivora_snat"
	// Mark is the skb mark bit the datapath sets on a packet to be source-NATed. It must equal
	// RIVORA_SNAT_MARK in bpf/rivora_common.h.
	Mark uint32 = 0x2000

	chainName = "postrouting"
)

// Ensure installs the masquerade rule if it is not already there. It is cheap when it is, so it
// can be called again to restore a rule someone flushed. Needs CAP_NET_ADMIN.
func Ensure() error {
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}
	if installed(c) {
		return nil
	}
	return install(c)
}

func installed(c *nftables.Conn) bool {
	t := &nftables.Table{Name: TableName, Family: nftables.TableFamilyINet}
	rules, err := c.GetRules(t, &nftables.Chain{Name: chainName, Table: t})
	return err == nil && len(rules) == 1
}

func install(c *nftables.Conn) error {
	t := &nftables.Table{Name: TableName, Family: nftables.TableFamilyINet}
	// Add, delete, add: replaces whatever is there in one transaction, and the delete cannot
	// fail for a table that did not exist. Established translations live in conntrack, not
	// in the rule, so replacing it does not disturb them.
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)
	chain := c.AddChain(&nftables.Chain{
		Name:    chainName,
		Table:   t,
		Type:    nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting,
		// Just ahead of the usual srcnat chains (kube-proxy, the CNI): the first one to
		// translate a connection decides.
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATSource - 1),
	})
	c.AddRule(&nftables.Rule{
		Table: t,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1, DestRegister: 1, Len: 4,
				Mask: binaryutil.NativeEndian.PutUint32(Mark),
				Xor:  binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Counter{},
			&expr.Masq{FullyRandom: true},
		},
	})
	if err := c.Flush(); err != nil {
		return fmt.Errorf("install nftables table inet %s (needs CAP_NET_ADMIN and the kernel's nf_tables NAT support): %w", TableName, err)
	}
	return nil
}

// Remove deletes the table. A table that does not exist is not an error.
func Remove() error {
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}
	c.DelTable(&nftables.Table{Name: TableName, Family: nftables.TableFamilyINet})
	if err := c.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("delete nftables table inet %s: %w", TableName, err)
	}
	return nil
}
