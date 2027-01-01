package transfer

import (
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// FinalInput is what the node holds about a final certificate of an account
// it verified, read from its own records: the certificate's key epoch and
// hash, the hash of the row it stores at that key epoch and whether that row
// holds a final, the account's active key epoch, whether the certificate's
// version and the node's current final version of the vault seat it, its
// share at the key epoch and how it compares with the certificate, whether
// the certificate carries the node's own acceptance, and whether the node
// stores the certificate the final continues.
//
// StoredHash is the hash of the row at KeyEpoch, final or only accepted, nil
// when the node stores none there; StoredFinal says that row holds a final.
// Active is nil for an account the node holds no active state of: one it
// holds no row of, or one it is provisioning. Share is the state of the
// node's share at KeyEpoch, nil when it holds none; ShareMatches says its
// own public share and the run that produced it are the ones the
// certificate records for the node's seat. OwnAcceptance says the
// certificate carries exactly one acceptance of the node that names it and
// verifies under the node's own identity key. Predecessor says the node
// stores the final the certificate continues, and is true at key epoch 0,
// which continues none.
type FinalInput struct {
	KeyEpoch      uint64
	StoredHash    *string
	StoredFinal   bool
	Hash          string
	Active        *uint64
	SeatsSelf     bool
	SeatedNow     bool
	Share         *account.MaterialState
	ShareMatches  bool
	OwnAcceptance bool
	Predecessor   bool
}

// FinalAction is what the node does with a final certificate it verified:
//
//   - repeat: it stores the same final at the key epoch, and answers the
//     statement it stored with it;
//   - store: it stores the final and states that it did, and changes
//     nothing else;
//   - switch: the final continues the account's state with a share the node
//     holds and an acceptance it signed, and the node makes it the account's
//     state: it stores the final, activates that share and erases every
//     share below its key epoch;
//   - refuse_no_share: the node holds no share the final records for it;
//   - refuse_not_participant: the final's version gives the node no seat;
//   - refuse_check: the node stores another certificate at the key epoch, or
//     the final does not carry the node's own acceptance;
//   - not_yet_behind: the node does not store the final it continues yet.
//
// ENUM(repeat, store, switch, refuse_no_share, refuse_not_participant, refuse_check, not_yet_behind)
//
//go:generate go tool go-enum --values
type FinalAction string

// DecideFinal decides what the node does with a final certificate it
// verified, by these rules in order; the first that applies decides:
//
//  1. a row at the key epoch of the same certificate that holds a final is
//     repeated; a row of another certificate is refused as a check the final
//     fails, and a row of the same certificate without a final goes on;
//  2. a final whose version does not seat the node, of an account the node
//     holds no active state of, while its current final version of the vault
//     seats it, is a base a holder new to the account receives: it is
//     stored, whatever the node holds of its predecessors;
//  3. a final above the account's active key epoch whose version does not
//     seat the node is refused, whatever the node stores of the
//     predecessors: a node removed from the vault is never moved and erases
//     nothing;
//  4. a final above the account's active key epoch whose version seats the
//     node, while the node holds no pending or accepted share that matches
//     it, is refused: the node holds no share of that state, whatever it
//     stores of the predecessors. A node raised from an older copy of its
//     database, two or more key epochs behind, is such a node: it lost its
//     share of the final and waits for no predecessor;
//  5. a final whose predecessor the node does not store waits for it;
//  6. a final at or below the account's active key epoch is stored and
//     changes nothing else;
//  7. a final whose version does not seat the node is refused, as in rule 3;
//  8. a final the node holds no pending or accepted share of, or whose share
//     does not match it, is refused, as in rule 4;
//  9. a final that does not carry the node's own acceptance is refused as a
//     check it fails;
//  10. anything else is a final to switch to.
func DecideFinal(input FinalInput) FinalAction {
	for _, rule := range finalRules() {
		if rule.applies(input) {
			return rule.action
		}
	}

	return FinalActionSwitch
}

// finalRule is one of DecideFinal's rules: when it applies, and what the
// node does then.
type finalRule struct {
	applies func(input FinalInput) bool
	action  FinalAction
}

// finalRules are DecideFinal's rules 1 to 9, in order.
func finalRules() []finalRule {
	return []finalRule{
		{storesOther, FinalActionRefuseCheck},
		{func(input FinalInput) bool { return input.StoredHash != nil && input.StoredFinal }, FinalActionRepeat},
		{func(input FinalInput) bool {
			return input.Active == nil && input.SeatedNow && !input.SeatsSelf
		}, FinalActionStore},
		{func(input FinalInput) bool {
			return aboveActive(input) && !input.SeatsSelf
		}, FinalActionRefuseNotParticipant},
		{func(input FinalInput) bool {
			return aboveActive(input) && !holdsShare(input)
		}, FinalActionRefuseNoShare},
		{func(input FinalInput) bool { return !input.Predecessor }, FinalActionNotYetBehind},
		{func(input FinalInput) bool {
			return input.Active != nil && input.KeyEpoch <= *input.Active
		}, FinalActionStore},
		{func(input FinalInput) bool { return !input.SeatsSelf }, FinalActionRefuseNotParticipant},
		{func(input FinalInput) bool { return !holdsShare(input) }, FinalActionRefuseNoShare},
		{func(input FinalInput) bool { return !input.OwnAcceptance }, FinalActionRefuseCheck},
	}
}

// storesOther reports whether the node stores a row of another certificate
// at the final's key epoch.
func storesOther(input FinalInput) bool {
	return input.StoredHash != nil && *input.StoredHash != input.Hash
}

// aboveActive reports whether the final is above the account's active key
// epoch, of an account the node holds an active state of.
func aboveActive(input FinalInput) bool {
	return input.Active != nil && input.KeyEpoch > *input.Active
}

// holdsShare reports whether the node holds a share the final may switch
// to: one that matches it, pending or accepted.
func holdsShare(input FinalInput) bool {
	return input.ShareMatches && switchable(input.Share)
}

// switchable reports whether a share in state is one a final may switch to:
// one a change run left the node, pending or accepted.
func switchable(state *account.MaterialState) bool {
	return state != nil && (*state == account.MaterialStatePending || *state == account.MaterialStateAccepted)
}

// FinalReason names why the node does not store a final certificate, in the
// order the node judges it; the first that applies decides:
//
//   - unknown_vault: the node holds no row of the final's vault;
//   - version_not_yet: the final's vault version is not final for the node
//     yet, or the node only joins the vault;
//   - version_off_chain: the node knows the version and it is off its chain
//     of the vault;
//   - account_elsewhere: the node's own records place the account elsewhere:
//     its row of the account or a final it stores of it is of another vault
//     than the final's version, or its row has ended or is still in its key
//     generation;
//   - final_invalid: the final fails the core's checks, against its
//     predecessor when the node stores it, or is not bound to the account,
//     the node's chain of the vault and a version on it;
//   - stored_other, predecessor_not_yet, no_seat, no_share and not_accepted:
//     DecideFinal's refuse_check for a row of another certificate,
//     not_yet_behind, refuse_not_participant, refuse_no_share and
//     refuse_check for a final without the node's acceptance. A final to
//     switch to is refused no_share as well when the share it records does
//     not open under its own binding or holds another own public share or
//     key than the final records, and final_invalid when the final
//     certifies another key than the node's row of the account holds.
//
// ENUM(unknown_vault, version_not_yet, version_off_chain, account_elsewhere, final_invalid, stored_other, predecessor_not_yet, no_seat, no_share, not_accepted)
//
//go:generate go tool go-enum --values
type FinalReason string

// finalActionReasons is the reason each of DecideFinal's actions is given
// for, refuse_check's for a final without the node's acceptance.
//
//nolint:gochecknoglobals // an immutable table over a closed set.
var finalActionReasons = map[FinalAction]FinalReason{
	FinalActionRepeat:               "",
	FinalActionStore:                "",
	FinalActionSwitch:               "",
	FinalActionRefuseNoShare:        FinalReasonNoShare,
	FinalActionRefuseNotParticipant: FinalReasonNoSeat,
	FinalActionNotYetBehind:         FinalReasonPredecessorNotYet,
	FinalActionRefuseCheck:          FinalReasonNotAccepted,
}

// RefusalOf is the reason the node gives for a final DecideFinal decided on
// with action, for input: none for repeat, store and switch, which the node
// answers with its stored statement, and for refuse_check the rule that refused it,
// a row of another certificate or a final without the node's acceptance.
func RefusalOf(action FinalAction, input FinalInput) FinalReason {
	if action == FinalActionRefuseCheck && storesOther(input) {
		return FinalReasonStoredOther
	}

	return finalActionReasons[action]
}

// Final is what the node's judgement of a final certificate came to: the
// reason it does not store it, or the statement it stored with it, its
// canonical bytes and its signature as stored. Exactly one is set. Ended
// names the change runs of the account a switch ended, whose native work
// the caller stops once the switch committed; it is empty for every other
// judgement.
type Final struct {
	Refused FinalReason
	Stored  *account.SignedArtifact
	Ended   []ids.AttemptID
}
