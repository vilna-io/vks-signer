package transfer

import (
	"slices"
	"time"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// MaxQuorumSize bounds the set T a change names: the holders that run it are
// at most the participants of a version.
const MaxQuorumSize = accessrule.MaxParticipants

// MaxRunsPerCount is the most change runs of one account the node admits
// within one window of its run count.
const MaxRunsPerCount int32 = 32

// ChangeFrame is a change manifest as the hub delivered it: the frame's own
// fields, the manifest's canonical bytes and their decoding, absent when they
// did not decode.
type ChangeFrame struct {
	AccountID      ids.AccountID
	AttemptID      ids.AttemptID
	Manifest       []byte
	Decoded        *artifacts.AccountManifest
	KeyEpoch       uint64
	BaseKeyEpoch   uint64
	Quorum         []ids.SignerID
	Proofs         []pairing.SignedArtifact
	StartsAtUnixMs int64
	DeadlineUnixMs int64
}

// RunRef is the node's run under the frame's attempt id, of any account: the
// account it runs for, the hash of the request that admitted it and its kind.
type RunRef struct {
	AccountID   ids.AccountID
	RequestHash string
	Kind        account.AttemptKind
}

// ChangeInput is everything a change admission is judged on: the frame, and
// the node's own records the caller read for it. Nothing in it but the frame
// comes from the hub.
type ChangeInput struct {
	Frame ChangeFrame
	// RequestHash is the hash of the request the frame makes, as the node
	// records it beside a run it admits.
	RequestHash string
	Now         time.Time
	Self        ids.SignerID
	// Suites are the suites this node runs.
	Suites []protocol.Suite
	// RunOfAttempt is the node's run under the frame's attempt id, nil when
	// it holds none.
	RunOfAttempt *RunRef
	// Current is the node's current final version of the manifest's vault,
	// nil when it holds none.
	Current *vault.Version
	// Target is how the manifest's version stands on the node's chain.
	Target VersionStanding
	// Base is the final certificate the node stores at the frame's base key
	// epoch, nil when it stores none.
	Base *artifacts.AccountCertificate
	// BaseIsLatest reports whether Base is the latest final certificate the
	// node holds of the account.
	BaseIsLatest bool
	// BaseVersion is the node's record of the vault version Base stands in.
	BaseVersion *vault.Version
	// ActiveShare reports whether the node holds its active share of the
	// account at the base key epoch.
	ActiveShare bool
	// Held is the node's row of the account, nil when it holds none.
	Held *account.Account
	// GreatestAccepted is the greatest key epoch the node signed a
	// certificate acceptance of the account at, nil when it signed none.
	GreatestAccepted *uint64
	// ProofSigners are the frame's proofs of a spent key epoch that verified
	// under the node's record of the manifest's version, by signer: one
	// entry per signer, so two proofs of one signer leave fewer entries than
	// proofs. The caller verifies them once the rules before them hold; nil
	// until then.
	ProofSigners map[ids.SignerID]uint64
	// Counts are the account's window counts at Now.
	Counts account.Counts
	// Counted is how many accounts the node holds under its account limit,
	// and MaxAccounts is that limit.
	Counted, MaxAccounts int64
}

// ChangeDecision is the judgement of a change manifest. Reason is empty for
// a change the node admits, with the node's Role in it. Repeat reports a
// frame that repeats the request of the node's run under its attempt id: it
// is answered from that run, and nothing else is judged.
type ChangeDecision struct {
	Role   Role
	Reason Reason
	Repeat bool
}

// Admitted reports whether the decision admits the change as a new run.
func (d ChangeDecision) Admitted() bool {
	return d.Reason == "" && !d.Repeat
}

// rule is one rule of a change admission: the reason a manifest that fails it
// is refused for, and whether the input holds it.
type rule struct {
	reason Reason
	holds  func(input *ChangeInput) bool
}

// JudgeChange judges a change manifest by the node's own records. It runs the
// rules in Reason's order and the first that fails decides. A frame that
// repeats the request of the node's run under its attempt id is recognised
// once the rules of the frame alone hold, before any rule of time or state,
// so a repeat is answered from its run however the node's state moved since.
// It reads no clock and no storage: everything it judges is in the input.
func JudgeChange(input ChangeInput) ChangeDecision {
	if reason, failed := firstFailing(&input, frameRules()); failed {
		return ChangeDecision{Role: "", Reason: reason, Repeat: false}
	}

	if input.RunOfAttempt != nil {
		if repeats(&input) {
			return ChangeDecision{Role: "", Reason: "", Repeat: true}
		}

		return ChangeDecision{Role: "", Reason: ReasonAttemptReused, Repeat: false}
	}

	if reason, failed := firstFailing(&input, stateRules()); failed {
		return ChangeDecision{Role: "", Reason: reason, Repeat: false}
	}

	return ChangeDecision{Role: roleOf(&input), Reason: "", Repeat: false}
}

// firstFailing is the reason of the first rule the input does not hold.
func firstFailing(input *ChangeInput, rules []rule) (Reason, bool) {
	for _, each := range rules {
		if !each.holds(input) {
			return each.reason, true
		}
	}

	return "", false
}

// frameRules are the rules of the frame alone, judged before a repeat is
// recognised.
func frameRules() []rule {
	return []rule{
		{ReasonFrameMismatch, frameMatches},
		{ReasonQuorumNotAscending, quorumAscending},
		{ReasonManifestInvalid, manifestValid},
		{ReasonSuiteUnsupported, suiteSupported},
	}
}

// stateRules are the rules of time and of the node's records, judged for a
// frame that is no repeat.
func stateRules() []rule {
	return []rule{
		{ReasonExpired, live},
		{ReasonVersionNotYet, versionFinal},
		{ReasonVersionLeft, versionNotLeft},
		{ReasonVersionOffChain, versionOnChain},
		{ReasonNoSeat, seated},
		{ReasonBaseNotYet, baseHeld},
		{ReasonBaseMoved, baseLatest},
		{ReasonAccountChanged, accountKept},
		{ReasonVersionNotLater, versionLater},
		{ReasonQuorumInvalid, quorumValid},
		{ReasonNoShare, shareHeld},
		{ReasonProofInvalid, proofsValid},
		{ReasonEpochRefused, epochAdmitted},
		{ReasonRunLimit, runsLeft},
		{ReasonOverLimit, accountsLeft},
	}
}

// frameMatches holds when the frame's key epoch and account id are the
// manifest's. A manifest that did not decode is judged by manifestValid.
func frameMatches(input *ChangeInput) bool {
	manifest := input.Frame.Decoded

	return manifest == nil ||
		(input.Frame.KeyEpoch == manifest.KeyEpoch && input.Frame.AccountID.UUID() == manifest.AccountID)
}

// quorumAscending holds when T names one to MaxQuorumSize signers in strictly
// ascending order of their id bytes.
func quorumAscending(input *ChangeInput) bool {
	quorum := input.Frame.Quorum

	return len(quorum) > 0 && len(quorum) <= MaxQuorumSize && ids.StrictlyAscending(quorum)
}

// manifestValid holds for a manifest within its size bound that decoded and
// validates, at a storable key epoch, with a window of at most
// artifact.TransferMaxWindowMs, created at most
// artifact.TransferMaxFutureSkewMs ahead of Now, whose expiry the attempt's
// deadline does not pass.
func manifestValid(input *ChangeInput) bool {
	manifest := input.Frame.Decoded
	if len(input.Frame.Manifest) > MaxManifestCanonicalBytes || manifest == nil || manifest.Validate() != nil {
		return false
	}

	// Validate holds ExpiresAtUnixMs above CreatedAtUnixMs; a difference too
	// large for an int64 wraps below zero and is refused like any other
	// window past the bound.
	window := manifest.ExpiresAtUnixMs - manifest.CreatedAtUnixMs

	return input.Frame.DeadlineUnixMs <= manifest.ExpiresAtUnixMs &&
		window > 0 && window <= artifact.TransferMaxWindowMs &&
		manifest.CreatedAtUnixMs <= input.Now.UnixMilli()+artifact.TransferMaxFutureSkewMs &&
		StorableEpoch(manifest.KeyEpoch)
}

// suiteSupported holds when the node runs the manifest's suite.
func suiteSupported(input *ChangeInput) bool {
	return slices.Contains(input.Suites, input.Frame.Decoded.Suite)
}

// repeats reports whether the node's run under the frame's attempt id is a
// change run of the same account for the same request.
func repeats(input *ChangeInput) bool {
	run := input.RunOfAttempt

	return run.Kind == account.AttemptKindChange &&
		run.AccountID == input.Frame.AccountID && run.RequestHash == input.RequestHash
}

// live holds while Now is before both the attempt's deadline and the
// manifest's expiry.
func live(input *ChangeInput) bool {
	now := input.Now.UnixMilli()

	return now < input.Frame.DeadlineUnixMs && now < input.Frame.Decoded.ExpiresAtUnixMs
}

// versionFinal holds unless the manifest's version is not final for the node
// yet. A version said to be current that is not the node's current final
// version of the vault is not final for it either.
func versionFinal(input *ChangeInput) bool {
	//nolint:exhaustive // not_yet, and a standing this build does not name, are the default arm.
	switch input.Target {
	case VersionStandingCurrent:
		return input.Current != nil && input.Current.VaultHash == input.Frame.Decoded.VaultHash
	case VersionStandingLeft, VersionStandingOffChain:
		return true
	default:
		return false
	}
}

// versionNotLeft holds unless the node holds a later final version than the
// manifest's.
func versionNotLeft(input *ChangeInput) bool {
	return input.Target != VersionStandingLeft
}

// versionOnChain holds unless the manifest's version is off the node's chain.
func versionOnChain(input *ChangeInput) bool {
	return input.Target != VersionStandingOffChain
}

// seated holds when the node holds a seat in the manifest's version, which
// the rules before it hold to be the node's current final version.
func seated(input *ChangeInput) bool {
	return holdsSeat(input.Current, input.Self)
}

// baseHeld holds when the node stores the final certificate at the frame's
// base key epoch.
func baseHeld(input *ChangeInput) bool {
	return input.Base != nil && input.Base.KeyEpoch == input.Frame.BaseKeyEpoch
}

// baseLatest holds when that certificate is the latest final the node holds
// of the account.
func baseLatest(input *ChangeInput) bool {
	return input.BaseIsLatest
}

// accountKept holds when the manifest keeps the base's account id, address
// format and suite.
func accountKept(input *ChangeInput) bool {
	manifest, base := input.Frame.Decoded, input.Base

	return manifest.AccountID == base.AccountID &&
		manifest.AddressFormat == base.AccountManifest.AddressFormat &&
		manifest.Suite == base.AccountManifest.Suite
}

// versionLater holds when the node's record of the base's version is the
// version the base stands in, of the manifest's vault, and lies before the
// manifest's version on the chain, by any number of versions.
func versionLater(input *ChangeInput) bool {
	base := input.BaseVersion

	return base != nil && base.VaultHash == input.Base.VaultHash &&
		base.VaultID == input.Current.VaultID && base.Sequence < input.Current.Sequence
}

// quorumValid holds when every member of T holds a seat in the base's version
// and in the manifest's version, and T is a set the base version's access
// rule authorises.
func quorumValid(input *ChangeInput) bool {
	for _, member := range input.Frame.Quorum {
		if !holdsSeat(input.BaseVersion, member) || !holdsSeat(input.Current, member) {
			return false
		}
	}

	return input.BaseVersion.Manifest.AccessRule.Authorizes(signerUUIDs(input.Frame.Quorum))
}

// shareHeld holds for a node that stays and holds its active share at the
// base key epoch, and for a node new to the account. A new holder is never a
// member of T: quorumValid already refused a T with a member seated nowhere
// in the base's version.
func shareHeld(input *ChangeInput) bool {
	return input.ActiveShare || roleOf(input) == RoleNew
}

// proofsValid holds when every proof the frame lists verified, one per
// signer.
func proofsValid(input *ChangeInput) bool {
	return len(input.ProofSigners) == len(input.Frame.Proofs)
}

// epochAdmitted holds when the key epoch lies above the floor and at most at
// the ceiling of Window, under the access rule of the manifest's version.
func epochAdmitted(input *ChangeInput) bool {
	floor, ceiling := Window(input.Frame.BaseKeyEpoch, input.GreatestAccepted, input.ProofSigners,
		input.Current.Manifest.AccessRule)

	return floor < input.Frame.KeyEpoch && input.Frame.KeyEpoch <= ceiling
}

// runsLeft holds while the account's run count is below MaxRunsPerCount.
func runsLeft(input *ChangeInput) bool {
	return input.Counts.Runs < MaxRunsPerCount
}

// accountsLeft holds for a node that stays, for a new holder whose row of the
// account is provisioning or active and so counted already, and for a new
// holder the account limit leaves room for.
func accountsLeft(input *ChangeInput) bool {
	if roleOf(input) == RoleStays {
		return true
	}

	if input.Held != nil && (input.Held.State == account.StateProvisioning || input.Held.State == account.StateActive) {
		return true
	}

	return input.Counted < input.MaxAccounts
}

// roleOf is the node's role in the change: it stays when it holds a seat in
// the base's version, and is new otherwise.
func roleOf(input *ChangeInput) Role {
	if holdsSeat(input.BaseVersion, input.Self) {
		return RoleStays
	}

	return RoleNew
}

// holdsSeat reports whether signer holds a seat in the version.
func holdsSeat(version *vault.Version, signer ids.SignerID) bool {
	if version == nil {
		return false
	}

	_, ok := version.Manifest.SeatOf(signer.UUID())

	return ok
}
