package transfer

import (
	"errors"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaxChallengeCanonicalBytes bounds the canonical bytes of the activation
// challenge of a self-test above key epoch zero. The judgement of such a
// self-test enforces it (the rule challenge_invalid), after the worker
// decoded the frame's challenge once to learn its key epoch; a key
// generation's self-test holds its challenge to no bound of its own. The
// largest challenge the core validates, with a 65-byte public key, is well
// within it.
const MaxChallengeCanonicalBytes = 1024

// SelfTestRequest is the hub's request for the self-test of a change's new
// shares by one minimal quorum, as the frame carried it: the self-test's
// attempt, the challenge's canonical bytes, the quorum in the frame's order
// and the frame's deadline.
type SelfTestRequest struct {
	AttemptID      ids.AttemptID
	Challenge      []byte
	Quorum         []ids.SignerID
	DeadlineUnixMs int64
}

// SelfTestReason names the rule a self-test request failed, in the order the
// node checks them; the first that fails decides:
//
//   - deadline_missing: the frame carries no deadline;
//   - quorum_not_ascending: the quorum is empty, longer than MaxQuorumSize,
//     or not strictly ascending by signer id bytes;
//   - challenge_invalid: the challenge is longer than
//     MaxChallengeCanonicalBytes, does not decode or names another attempt
//     than the frame; or, judged after the quorum rules, it fails its own
//     checks under the key profile of the run's suite or names another
//     account, key epoch or public key than the run's share;
//   - attempt_reused: the node holds another attempt under the attempt id:
//     another account's, another kind's, or a self-test of another
//     challenge;
//   - run_not_yet: the node holds no succeeded change run of the account at
//     the challenge's key epoch under the challenge's manifest;
//   - no_share: the node holds no share of that run, pending or accepted;
//   - version_left: the run's vault version is not the node's current
//     final version of its vault;
//   - no_seat: that version gives the node no seat;
//   - quorum_invalid: the quorum is not a minimal quorum of that version's
//     access rule that contains the node;
//   - quorum_used: the run holds a succeeded self-test of the same quorum
//     under another attempt; one that ended without success leaves the
//     quorum free to be tested again, and a live one is the live rule's;
//   - expired: the frame's deadline, capped by the run's manifest's expiry,
//     has passed;
//   - self_test_limit: the account's self-test count reached its cap
//     (SelfTestCap).
//
// ENUM(deadline_missing, quorum_not_ascending, challenge_invalid, attempt_reused, run_not_yet, no_share, version_left, no_seat, quorum_invalid, quorum_used, expired, self_test_limit)
//
//go:generate go tool go-enum --values
type SelfTestReason string

// SelfTestUnder is what a self-test of a change runs under, from the node's
// own records: the change run whose share it tests, the account manifest of
// that run, and the vault version that manifest names, the node's current
// final version.
type SelfTestUnder struct {
	Run      ids.AttemptID
	Manifest *artifacts.AccountManifest
	Version  artifacts.VaultManifest
}

// SelfTestAdmitted is what a judgement or an admission of a self-test request
// came to; at most one field of the first four is set, and none when the
// request goes on:
//
//   - Refused names the rule it failed; nothing was stored;
//   - Repeat is the self-test the node holds under the request's attempt for
//     the same account and challenge, which answers it;
//   - Live is a self-test of the account at the same key epoch that is
//     pending or running: this one waits for it, or goes on once the caller
//     ended an overdue one;
//   - Attempt is the self-test the admission stored, pending, with Under,
//     what it runs under, and Quorum, the quorum it stored, in the frame's
//     order.
type SelfTestAdmitted struct {
	Refused SelfTestReason
	Repeat  *account.Attempt
	Live    *account.Attempt
	Attempt *account.Attempt
	Under   *SelfTestUnder
	Quorum  []ids.SignerID
}

// SelfTestCap is the most self-tests of one account the node adopts within
// one count's life: one per minimal quorum of rule that contains self, for
// each of the account.MaxRunsPerCount runs the count of runs admits, and
// never more than account.MaxSelfTestsPerCount. A rule MinimalQuorums refuses
// is refused.
func SelfTestCap(rule accessrule.Rule, self ids.SignerID) (int32, error) {
	minimal, err := rule.MinimalQuorums()
	if err != nil {
		return 0, werr.Wrap(err)
	}

	var own int32

	for _, quorum := range minimal {
		if slices.Contains(quorum, self.UUID()) {
			own++
		}
	}

	return min(own*account.MaxRunsPerCount, account.MaxSelfTestsPerCount), nil
}

// MinimalQuorumOf reports whether quorum, as a set, is one of rule's minimal
// quorums and contains self. It only compares: the quorum keeps the order the
// frame named it in.
func MinimalQuorumOf(rule accessrule.Rule, quorum []ids.SignerID, self ids.SignerID) bool {
	if !slices.Contains(quorum, self) {
		return false
	}

	minimal, err := rule.MinimalQuorums()
	if err != nil {
		return false
	}

	return slices.ContainsFunc(minimal, func(candidate accessrule.Quorum) bool {
		return sameSet(candidate, quorum)
	})
}

// SameQuorum reports whether two quorums name the same signers.
func SameQuorum(left, right []ids.SignerID) bool {
	return len(left) == len(right) && !slices.ContainsFunc(left, func(member ids.SignerID) bool {
		return !slices.Contains(right, member)
	})
}

// sameSet reports whether a minimal quorum of a rule and a quorum of signer
// ids name the same signers; both hold each signer once.
func sameSet(candidate accessrule.Quorum, quorum []ids.SignerID) bool {
	return len(candidate) == len(quorum) && !slices.ContainsFunc(quorum, func(member ids.SignerID) bool {
		return !slices.Contains(candidate, member.UUID())
	})
}

// ErrSelfTestRequestMalformed refuses bytes that are not a self-test's
// request as SelfTestRequestBytes encodes one. The node wrote them; bytes
// that do not decode are its own storage's failure.
var ErrSelfTestRequestMalformed = errors.New("transfer: a stored self-test request does not decode")

// StoredSelfTest is a self-test of a change as the node records it beside the
// attempt: the challenge's exact bytes, the change run whose share it tests,
// and the quorum in the frame's order.
type StoredSelfTest struct {
	Challenge []byte
	Run       ids.AttemptID
	Quorum    []ids.SignerID
}

// SelfTestRequestBytes is the request of a self-test of a change as the node
// stores it: one canonical encoding of the challenge's bytes, the attempt id
// of the run whose share it tests and the quorum in the frame's order.
func SelfTestRequestBytes(stored StoredSelfTest) []byte {
	run := stored.Run.UUID()

	return canonical.New().
		Nested(stored.Challenge).
		Bytes(run[:]).
		Repeated(len(stored.Quorum), func(index int, member *canonical.Encoder) {
			id := stored.Quorum[index].UUID()
			member.Bytes(id[:])
		}).
		Finish()
}

// DecodeSelfTestRequest reads a self-test's request (SelfTestRequestBytes)
// back.
func DecodeSelfTestRequest(request []byte) (StoredSelfTest, error) {
	var stored StoredSelfTest

	decoder, err := canonical.NewDecoder(request)
	if err == nil {
		stored.Challenge, err = decoder.Nested()
	}

	var run []byte
	if err == nil {
		run, err = decoder.Bytes()
	}

	if err == nil && len(run) != len(stored.Run) {
		err = werr.Wrapf(ErrSelfTestRequestMalformed, "a run id of %d bytes", len(run))
	}

	if err == nil {
		copy(stored.Run[:], run)
		stored.Quorum, err = decodeQuorum(decoder)
	}

	if err == nil {
		err = decoder.Finish()
	}

	if err != nil {
		return StoredSelfTest{Challenge: nil, Run: ids.AttemptID{}, Quorum: nil},
			werr.Wrap(errors.Join(ErrSelfTestRequestMalformed, err))
	}

	return stored, nil
}
