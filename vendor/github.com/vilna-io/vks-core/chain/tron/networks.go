package tron

import (
	"strings"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// tronNamespace is the CAIP-2 namespace of every chain id this family
// serves.
const tronNamespace = "tron"

// network is one entry of the table Networks reports: a display name and
// the CAIP-2 chain gid.
type network struct {
	name string
	gid  string
}

// tronNetworks returns the three networks a Tron account may be used on.
// Unlike EVM, whose network set is namespace-wide, Tron's references are
// enumerated: a CAIP-2 tron reference is the network's genesis hash's last
// four bytes read as a big-endian decimal. networks_test.go states those
// four bytes for each network and derives the decimal from them, so an
// edit to one number here is caught -- but the tails themselves are
// transcribed from the genesis hashes by hand, and nothing in this module
// asks a node, so a wrong tail is caught only against the live network. A
// function rather than a package variable: the table is data, not state,
// and a fresh slice per call keeps it that way.
func tronNetworks() []network {
	return []network{
		{name: "Mainnet", gid: "tron:728126428"},
		{name: "Nile", gid: "tron:3448148188"},
		{name: "Shasta", gid: "tron:2494104990"},
	}
}

// Networks reports the enumerated set of tron chain ids this package
// serves. A Tron account is format- and network-agnostic at the key level
// -- the address carries no network byte beyond the fixed 0x41 prefix --
// so the account, not the intent, is checked against this set, exactly as
// the seam doc states.
//
// It is also the whole admission answer for intents: Tron has exactly one
// address format, so NewIntent checks a chain id against this one set
// — and because the references are enumerated, that check is
// complete: a chain id outside the three is refused, not merely unmapped.
func (Family) Networks(f protocol.AddressFormat) (chain.NetworkSet, bool) {
	if f != protocol.AddressFormatTron {
		return chain.NetworkSet{Namespace: "", References: nil}, false
	}

	networks := tronNetworks()

	refs := make([]string, 0, len(networks))
	for _, n := range networks {
		_, ref, _ := strings.Cut(n.gid, ":")
		refs = append(refs, ref)
	}

	return chain.NetworkSet{Namespace: tronNamespace, References: refs}, true
}
