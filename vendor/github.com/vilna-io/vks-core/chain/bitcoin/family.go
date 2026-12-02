package bitcoin

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Family implements chain.Family for the Bitcoin chain family: SegWit
// transfers (P2WPKH and P2SH-P2WPKH inputs) on mainnet, testnet3, testnet4
// and signet.
type Family struct{}

func (Family) ID() protocol.Family { return protocol.FamilyBitcoin }

// Actions lists the intent kinds accepted by NewIntent.
func (Family) Actions() []protocol.IntentKind {
	return []protocol.IntentKind{ActionTransfer.Kind(), ActionTransaction.Kind()}
}

// Networks restricts mainnet address formats to mainnet and testnet formats
// to testnet3, testnet4 and signet.
func (Family) Networks(f protocol.AddressFormat) (chain.NetworkSet, bool) {
	mainnet := f == protocol.AddressFormatP2WPKH || f == protocol.AddressFormatP2SH
	testnet := f == protocol.AddressFormatP2WPKHTestnet || f == protocol.AddressFormatP2SHTestnet

	if mainnet {
		return chain.NetworkSet{Namespace: networkNamespace, References: []string{
			mainnetReference,
		}}, true
	}

	if testnet {
		return chain.NetworkSet{Namespace: networkNamespace, References: []string{
			testnet3Reference, testnet4Reference, signetReference,
		}}, true
	}

	return chain.NetworkSet{Namespace: "", References: nil}, false
}

// admitAccount is the family's own account admission, run first on every
// path that takes an Account -- Prepare, View and Assemble all enter
// through rebuildIntent. The policy is the seam's one gate,
// chain.AdmitAccount; this one-line binding exists to name what the policy
// means for Bitcoin:
//
//   - the served-format door refuses a well-formed tron or EVM account --
//     same ECDSA suite, well-formed key, self-consistent -- before anything
//     is built, not after signatures have been spent;
//   - the network door is where the per-format split is enforced: a mainnet
//     format and a -testnet format derive byte-identical scripts from one
//     key, so nothing downstream -- not input ownership, not the
//     recipient's decoding under the intent's own chain id -- can tell the
//     two worlds apart. Only comparing the account's format against the
//     intent's chain id can, so a direct Prepare call does not depend on
//     Set.Resolve having run first. An empty chainGID is
//     refused here like everywhere else: it is not a CAIP-2 id and admits
//     nothing.
func admitAccount(acc chain.Account, chainGID string) error {
	//nolint:wrapcheck // the gate's error is the seam's own complete refusal; this binding forwards it verbatim so every door answers identically
	return chain.AdmitAccount(Family{}, acc, chainGID)
}

// Deadline reports no network-enforced expiry for Bitcoin transactions.
// Callers are responsible for enforcing intent expiration.
func (Family) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

// The methods below satisfy chain.Family by forwarding to the package-level
// functions of the same name -- those stay free functions, callable without
// a Family value, because they are the calls the rest of this package's own
// code and tests make internally. Assemble lives as a Family method in its
// own file, where its body already is.

// DeriveAddress uses the account's format to derive its single Bitcoin address.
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
// digests Prepare will actually sign, and a JSON Body in the bitcoin
// member's shape (view.go).
func (Family) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	return View(acc, i)
}

func (Family) Assemble(i chain.Intent, plan chain.SigningPlan, sigs []chain.Signature) (chain.Assembled, error) {
	return Assemble(i, plan, sigs)
}

// DecodeParams forwards structural parameter recovery to the family codec.
func (Family) DecodeParams(i chain.Intent) (chain.Params, error) { return DecodeParams(i) }
