package tron

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Family implements chain.Family for the Tron chain family: TRX transfers
// on the tron networks (mainnet, Nile, Shasta).
type Family struct{}

func (Family) ID() protocol.Family { return protocol.FamilyTron }

// Actions lists the semantic kinds admitted by NewIntent. Signing support
// remains subject to Prepare admission; codec recovery alone does not authorize it.
func (Family) Actions() []protocol.IntentKind {
	return []protocol.IntentKind{
		ActionTransfer.Kind(),
		ActionTRC20Transfer.Kind(),
		ActionAccountCreate.Kind(),
		ActionStake.Kind(),
		ActionDelegateResource.Kind(),
		ActionUndelegateResource.Kind(),
		ActionUnstake.Kind(),
		ActionWithdrawUnstaked.Kind(),
		ActionContractCall.Kind(),
	}
}

// Deadline reports the intent's own expiration_unix_ms, past which a Tron
// node drops the transaction rather than holds it -- the one network-side
// window among the implemented families that a payload carries in its own
// bytes. The createdAtUnixMs parameter is part of the seam's uniform
// signature; Tron's deadline lives in the payload, so it goes unused here.
// Native transfer preserves its existing rebuild validation. Tagged actions
// report their structurally valid reference window without account admission.
func (Family) Deadline(i chain.Intent, _ int64) (int64, bool) {
	if i.Kind == ActionTransfer.Kind() {
		t, err := rebuildIntent(i.Kind, i.Payload)
		if err != nil {
			return 0, false
		}

		return t.ExpirationUnixMs, true
	}
	p, err := DecodeParams(i)
	if err != nil {
		return 0, false
	}
	ref, ok := p.(interface{ deadline() int64 })
	if !ok {
		return 0, false
	}

	return ref.deadline(), true
}

// The methods below satisfy chain.Family by forwarding to the package-level
// functions of the same name -- those stay free functions, callable without
// a Family value, because they are the calls the rest of this package's own
// code and tests make internally. Assemble lives as a Family method in its
// own file, where its body already is.

// DeriveAddress takes no format argument: the account carries its format,
// one account has one format, and one Tron account has one address.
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
// digests Prepare will actually sign, and a JSON Body in the tron member's
// shape (view.go).
func (Family) View(acc chain.Account, i chain.Intent) (chain.View, error) {
	return View(acc, i)
}

// DecodeParams forwards structural parameter recovery to the family codec.
func (Family) DecodeParams(i chain.Intent) (chain.Params, error) { return DecodeParams(i) }
