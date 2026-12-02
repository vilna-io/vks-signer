package evm

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Family implements chain.Family for the EVM chain family: EIP-1559
// transactions on any eip155 network.
type Family struct{}

func (Family) ID() protocol.Family { return protocol.FamilyEVM }

// Actions lists the intent kinds accepted by NewIntent.
func (Family) Actions() []protocol.IntentKind {
	actions := ActionValues()
	kinds := make([]protocol.IntentKind, len(actions))

	for i, a := range actions {
		kinds[i] = a.Kind()
	}

	return kinds
}

// Networks allows an EVM address on any eip155 chain. An empty References
// list permits all references within that namespace.
func (Family) Networks(f protocol.AddressFormat) (chain.NetworkSet, bool) {
	if f != protocol.AddressFormatEVM {
		return chain.NetworkSet{Namespace: "", References: nil}, false
	}

	return chain.NetworkSet{Namespace: "eip155", References: nil}, true
}

// Deadline reports no network-enforced expiry for EVM transactions.
// Callers are responsible for enforcing intent expiration.
func (Family) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

// The methods below satisfy chain.Family by forwarding to the package-level
// functions of the same name -- those stay free functions, callable without
// a Family value, because they are the calls the rest of this package's own
// code and tests make internally. Assemble lives as a Family method in its
// own file (assemble.go), where its body already is.

// DeriveAddress takes no format argument: the account carries its format,
// one account has one format, and one EVM account has one address.
func (Family) DeriveAddress(acc chain.Account) (string, error) {
	return DeriveAddress(acc)
}

func (Family) NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	return NewIntent(chainGID, p)
}

func (Family) Prepare(acc chain.Account, i chain.Intent) (chain.SigningPlan, error) {
	return Prepare(acc, i)
}

// View builds what a manager reads before approving i's preparation: the
// digests Prepare will actually sign, and a JSON Body in the evm member's
// shape (view.go).
func (Family) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	return View(acc, i)
}

// DecodeParams forwards structural parameter recovery to the family codec.
func (Family) DecodeParams(i chain.Intent) (chain.Params, error) { return DecodeParams(i) }
