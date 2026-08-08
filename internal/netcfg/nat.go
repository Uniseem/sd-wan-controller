package netcfg

import (
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// SetupMasquerade turns the current network namespace into a NAT gateway,
// rewriting the source address of everything leaving the given interface.
//
// Testbed only. It exists so the one property that cannot be reasoned about on
// paper -- that a node behind NAT works as the initiating end of a fiber, with
// the far end learning its translated address by roaming -- is actually
// exercised rather than assumed. The rules go in over netlink because these
// machines have no iptables or nft binary.
func SetupMasquerade(outIface string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}
	table := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   "sdwan_lab_nat",
	})
	chain := conn.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			// oifname == outIface
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(outIface)},
			&expr.Masq{},
		},
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install masquerade on %s: %w", outIface, err)
	}
	return nil
}

// ifname renders an interface name the way the kernel compares it: a fixed
// 16-byte, NUL-padded field.
func ifname(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}
