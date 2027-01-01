package transferservice

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// JudgeSelfTest judges a request for the self-test of a change's new shares
// on one consistent read of the node's records, with no lock and no write.
// It answers what the request comes to up to the rules the process's own
// bounds come after (the caller's gate): a refusal, a repeat, a live
// self-test of the account at the challenge's key epoch, or nothing, when
// the request may go on to AdmitSelfTest. Its rules are transfer.
// SelfTestReason's, in that order, the count's cap last; a stored self-test
// under the request's attempt for the same account and challenge answers it
// once the rules of the frame alone hold.
func (t *Transfers) JudgeSelfTest(
	ctx context.Context, request transfer.SelfTestRequest,
) (transfer.SelfTestAdmitted, error) {
	var none transfer.SelfTestAdmitted

	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	var judged selfTestJudgement

	err = t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		judged, judgeErr = t.readAndJudgeSelfTest(ctx, request, self.SignerID, t.now())

		return judgeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "judging the self-test")
	}

	return judged.answer(), nil
}

// AdmitSelfTest judges the request again under the locks and, when it is
// admitted, stores it, in one unit: the vault row of the run's version and
// the account row are locked, in the node's order; everything is read and
// judged again, and that judgement is the answer; then one self-test is taken
// from the account's count, under the count row's own lock, the last lock of
// the unit; then the self-test is stored, pending, as an attempt of kind
// activation at the run's key epoch, with the challenge's hash as its
// request's hash, the challenge, the run and the quorum as its request, and
// the frame's deadline capped by the run's manifest's expiry as its own; and
// last it is recorded ceremony_started on the audit chain, as a key
// generation's self-test is at its adoption. A count at its cap refuses the
// request with nothing written.
func (t *Transfers) AdmitSelfTest(
	ctx context.Context, request transfer.SelfTestRequest,
) (transfer.SelfTestAdmitted, error) {
	var none transfer.SelfTestAdmitted

	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's identity")
	}

	now := t.now()

	var first selfTestJudgement

	err = t.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var judgeErr error
		first, judgeErr = t.readAndJudgeSelfTest(ctx, request, self.SignerID, now)

		return judgeErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "judging the self-test")
	}

	if !first.admits() {
		return first.answer(), nil
	}

	var admitted transfer.SelfTestAdmitted

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var admitErr error
		admitted, admitErr = t.admitSelfTestLocked(ctx, request, self.SignerID, now, first)

		return admitErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "admitting the self-test")
	}

	return admitted, nil
}

// admitSelfTestLocked is AdmitSelfTest's unit.
func (t *Transfers) admitSelfTestLocked(
	ctx context.Context, request transfer.SelfTestRequest, self ids.SignerID, now time.Time,
	first selfTestJudgement,
) (transfer.SelfTestAdmitted, error) {
	var none transfer.SelfTestAdmitted

	_, found, err := t.vaults.GetLockByVaultID(ctx, ids.VaultID(first.input.current.Manifest.VaultID))
	if err != nil {
		return none, werr.Wrapf(err, "locking the vault of the self-test")
	}

	if !found {
		return none, werr.Wrapf(errorz.StorageFailure, "the vault of the self-test has no row")
	}

	_, _, err = t.accounts.GetLockByAccountID(ctx, first.input.run.AccountID)
	if err != nil {
		return none, werr.Wrapf(err, "locking the account of the self-test")
	}

	locked, err := t.readAndJudgeSelfTest(ctx, request, self, now)
	if err != nil {
		return none, err
	}

	if !locked.admits() {
		return locked.answer(), nil
	}

	return t.storeSelfTest(ctx, request, locked, now)
}

// storeSelfTest takes one self-test from the account's count and stores the
// self-test a judgement under the locks admitted, in AdmitSelfTest's order.
func (t *Transfers) storeSelfTest(
	ctx context.Context, request transfer.SelfTestRequest, locked selfTestJudgement, now time.Time,
) (transfer.SelfTestAdmitted, error) {
	var none transfer.SelfTestAdmitted

	input := locked.input
	accountID := input.run.AccountID

	taken, err := t.counts.TakeSelfTest(ctx, accountID, locked.limit, now.Add(account.SelfTestCountLifetime), now)
	if err != nil {
		return none, werr.Wrapf(err, "taking a self-test of the account's count")
	}

	if !taken {
		return refusedSelfTest(transfer.SelfTestReasonSelfTestLimit), nil
	}

	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID: request.AttemptID,
		AccountID: accountID,
		KeyEpoch:  input.run.KeyEpoch,
		Kind:      account.AttemptKindActivation,
		RequestBytes: transfer.SelfTestRequestBytes(transfer.StoredSelfTest{
			Challenge: request.Challenge, Run: input.run.AttemptID, Quorum: request.Quorum,
		}),
		RequestHash: input.challenge.Hash(),
		ExpiresAt:   locked.deadline,
	}, now)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "building the self-test")
	}

	stored, err := t.insertSelfTest(ctx, attempt)
	if err != nil {
		return none, err
	}

	_, err = t.auditor.Append(ctx, audit.AccountSubject(accountID), audit.EventTypeCeremonyStarted,
		stored.RequestHash, stored.CreatedAt)
	if err != nil {
		return none, werr.Wrapf(err, "recording the adopted self-test")
	}

	return transfer.SelfTestAdmitted{
		Refused: "", Repeat: nil, Live: nil, Attempt: stored,
		Under: &transfer.SelfTestUnder{
			Run: input.run.AttemptID, Manifest: input.manifest, Version: input.current.Manifest,
		},
		Quorum: slices.Clone(request.Quorum),
	}, nil
}

// insertSelfTest stores the self-test and reads it back. An insert that
// stores nothing met another row under its attempt id or another live
// self-test of the account at its key epoch, stored by a unit the locks did
// not order before this one: the request stays due, and its next delivery
// is judged on what that unit stored.
func (t *Transfers) insertSelfTest(ctx context.Context, attempt *account.Attempt) (*account.Attempt, error) {
	inserted, err := t.runs.Insert(ctx, attempt)
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the self-test")
	}

	if !inserted {
		return nil, werr.Wrapf(errorz.StorageFailure, "the self-test's attempt id or key epoch was taken meanwhile")
	}

	stored, found, err := t.runs.GetByAttemptID(ctx, attempt.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the self-test")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the self-test stored no row")
	}

	return stored, nil
}

// selfTestInput is what one judgement of a self-test request reads: the
// request and its challenge, decoded when it decodes within its bound, and
// the node's own records found under the challenge's account, key epoch and
// manifest.
type selfTestInput struct {
	request   transfer.SelfTestRequest
	challenge *artifacts.ActivationChallenge
	now       time.Time
	self      ids.SignerID
	// run is the node's latest succeeded change run of the account at the
	// challenge's key epoch under the challenge's manifest, and manifest is
	// the manifest its request holds.
	run      *account.Attempt
	manifest *artifacts.AccountManifest
	// share is the node's share of the account at the run's key epoch.
	share *account.Material
	// current is the node's current final version of the run's vault, nil
	// when it holds none it understands.
	current *vault.Version
	// selfTests are the account's other self-tests at the run's key epoch.
	selfTests []*account.Attempt
	counts    account.Counts
}

// selfTestJudgement is one judgement of a self-test request: the reason of a
// refusal, the repeat or the live self-test that answers it, and for a
// request that goes on the count's cap and the self-test's deadline.
type selfTestJudgement struct {
	input    selfTestInput
	refused  transfer.SelfTestReason
	repeat   *account.Attempt
	live     *account.Attempt
	limit    int32
	deadline time.Time
}

// admits reports whether the judgement lets the request go on.
func (j selfTestJudgement) admits() bool {
	return j.refused == "" && j.repeat == nil && j.live == nil
}

// answer is what the judgement comes to for the caller.
func (j selfTestJudgement) answer() transfer.SelfTestAdmitted {
	return transfer.SelfTestAdmitted{
		Refused: j.refused, Repeat: j.repeat, Live: j.live, Attempt: nil, Under: nil, Quorum: nil,
	}
}

// refusedSelfTest is the answer that refuses a self-test for reason.
func refusedSelfTest(reason transfer.SelfTestReason) transfer.SelfTestAdmitted {
	return transfer.SelfTestAdmitted{Refused: reason, Repeat: nil, Live: nil, Attempt: nil, Under: nil, Quorum: nil}
}

// readAndJudgeSelfTest reads what a judgement needs, inside the caller's unit, and
// judges the request by transfer.SelfTestReason's rules in order: the rules
// of the frame alone, the repeat, then the node's records. Each read is made
// only once the rules before it hold.
func (t *Transfers) readAndJudgeSelfTest(
	ctx context.Context, request transfer.SelfTestRequest, self ids.SignerID, now time.Time,
) (selfTestJudgement, error) {
	judged := selfTestJudgement{
		input: selfTestInput{
			request: request, challenge: nil, now: now, self: self, run: nil, manifest: nil, share: nil,
			current: nil, selfTests: nil, counts: account.Counts{Runs: 0, SelfTests: 0, Acceptances: 0},
		},
		refused: "", repeat: nil, live: nil, limit: 0, deadline: time.Time{},
	}

	challenge, reason := frameReason(request)
	if reason != "" {
		judged.refused = reason

		return judged, nil
	}

	judged.input.challenge = challenge

	stored, found, err := t.runs.GetByAttemptID(ctx, request.AttemptID)
	if err != nil {
		return judged, werr.Wrapf(err, "reading the attempt under the self-test's attempt id")
	}

	if found {
		if stored.Kind == account.AttemptKindActivation && stored.AccountID == ids.AccountID(challenge.AccountID) &&
			stored.RequestHash == challenge.Hash() {
			judged.repeat = stored
		} else {
			judged.refused = transfer.SelfTestReasonAttemptReused
		}

		return judged, nil
	}

	err = t.readSelfTest(ctx, &judged.input)
	if err != nil {
		return judged, err
	}

	return judgeRecords(judged)
}

// frameReason is the first rule of the frame alone the request fails, or
// none with the challenge decoded: its deadline, its quorum's order and its
// challenge's bytes, which must name the frame's attempt and a key epoch of a
// change the node can store.
func frameReason(request transfer.SelfTestRequest) (*artifacts.ActivationChallenge, transfer.SelfTestReason) {
	if request.DeadlineUnixMs <= 0 {
		return nil, transfer.SelfTestReasonDeadlineMissing
	}

	quorum := request.Quorum
	if len(quorum) == 0 || len(quorum) > transfer.MaxQuorumSize || !ids.StrictlyAscending(quorum) {
		return nil, transfer.SelfTestReasonQuorumNotAscending
	}

	if len(request.Challenge) > transfer.MaxChallengeCanonicalBytes {
		return nil, transfer.SelfTestReasonChallengeInvalid
	}

	challenge, err := artifacts.DecodeActivationChallenge(request.Challenge)
	if err != nil {
		return nil, transfer.SelfTestReasonChallengeInvalid
	}

	if challenge.KeyEpoch == 0 || !transfer.StorableEpoch(challenge.KeyEpoch) ||
		challenge.AttemptID != request.AttemptID.UUID() {
		return nil, transfer.SelfTestReasonChallengeInvalid
	}

	return challenge, ""
}

// readSelfTest reads the node's records under the challenge's account, key
// epoch and manifest: the run, its share, the current version of its vault,
// the account's other self-tests at its key epoch and its counts. A record it
// does not hold stays nil, and the rule that needs it refuses.
func (t *Transfers) readSelfTest(ctx context.Context, input *selfTestInput) error {
	accountID := ids.AccountID(input.challenge.AccountID)
	keyEpoch := int64(input.challenge.KeyEpoch)

	err := t.readRun(ctx, input, accountID, keyEpoch)
	if err != nil || input.run == nil {
		return err
	}

	share, found, err := t.shares.Get(ctx, accountID, keyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the share the self-test signs with")
	}

	if found {
		input.share = share
	}

	memory, err := t.memoryOf(ctx, input.manifest.VaultHash)
	if err != nil {
		return err
	}

	if current, understood := memory.CurrentFinal(); understood {
		input.current = &current
	}

	input.selfTests, err = t.runs.SelectOthersForKind(ctx, accountID, keyEpoch, account.AttemptKindActivation,
		input.request.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's self-tests at the key epoch")
	}

	input.counts, err = t.counts.Get(ctx, accountID, input.now)
	if err != nil {
		return werr.Wrapf(err, "reading the account's counts")
	}

	return nil
}

// readRun finds the node's latest succeeded change run of the account at the
// key epoch whose manifest is the one the challenge names, with that
// manifest.
func (t *Transfers) readRun(ctx context.Context, input *selfTestInput, accountID ids.AccountID, keyEpoch int64) error {
	runs, err := t.runs.SelectOthersForKind(ctx, accountID, keyEpoch, account.AttemptKindChange,
		input.request.AttemptID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's change runs at the key epoch")
	}

	for _, run := range slices.Backward(runs) {
		if run.State != account.AttemptStateSucceeded {
			continue
		}

		manifest, decodeErr := runManifest(run)
		if decodeErr != nil {
			return decodeErr
		}

		if manifest.Hash() == input.challenge.AccountManifestHash {
			input.run, input.manifest = run, manifest

			return nil
		}
	}

	return nil
}

// runManifest is the manifest a run's stored request holds. The node wrote
// the request; one that does not read back is its own storage's failure.
func runManifest(run *account.Attempt) (*artifacts.AccountManifest, error) {
	stored, err := transfer.DecodeChangeRequest(run.RequestBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's request")
	}

	manifest, err := artifacts.DecodeAccountManifest(stored.Manifest)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back the run's manifest")
	}

	return manifest, nil
}

// judgeRecords judges the rules of the node's records, in order, on what
// readSelfTest read.
func judgeRecords(judged selfTestJudgement) (selfTestJudgement, error) {
	input := judged.input

	reason := stateReason(input)
	if reason != "" {
		judged.refused = reason

		return judged, nil
	}

	used, err := quorumUsed(input)
	if err != nil {
		return judged, err
	}

	if used {
		judged.refused = transfer.SelfTestReasonQuorumUsed

		return judged, nil
	}

	if !challengeOfShare(input) {
		judged.refused = transfer.SelfTestReasonChallengeInvalid

		return judged, nil
	}

	judged.deadline = time.UnixMilli(min(input.request.DeadlineUnixMs, input.manifest.ExpiresAtUnixMs)).UTC()
	if !input.now.Before(judged.deadline) {
		judged.refused = transfer.SelfTestReasonExpired

		return judged, nil
	}

	if live := liveSelfTest(input.selfTests); live != nil {
		judged.live = live

		return judged, nil
	}

	judged.limit, err = transfer.SelfTestCap(input.current.Manifest.AccessRule, input.self)
	if err != nil {
		return judged, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the minimal quorums of the version")
	}

	if input.counts.SelfTests >= judged.limit {
		judged.refused = transfer.SelfTestReasonSelfTestLimit
	}

	return judged, nil
}

// stateReason is the first rule of the run, its share and its version the
// input fails, or none.
func stateReason(input selfTestInput) transfer.SelfTestReason {
	switch {
	case input.run == nil:
		return transfer.SelfTestReasonRunNotYet
	case input.share == nil || input.share.AttemptID != input.run.AttemptID ||
		(input.share.State != account.MaterialStatePending && input.share.State != account.MaterialStateAccepted):
		return transfer.SelfTestReasonNoShare
	case input.current == nil || input.current.VaultHash != input.manifest.VaultHash:
		return transfer.SelfTestReasonVersionLeft
	}

	if _, seated := input.current.Manifest.SeatOf(input.self.UUID()); !seated {
		return transfer.SelfTestReasonNoSeat
	}

	if !transfer.MinimalQuorumOf(input.current.Manifest.AccessRule, input.request.Quorum, input.self) {
		return transfer.SelfTestReasonQuorumInvalid
	}

	return ""
}

// quorumUsed reports whether the run holds a succeeded self-test of the
// request's quorum under another attempt. A self-test that ended without
// success does not use the quorum up: it may be asked again, each time
// taking one more from the account's count. A live one is left to the live
// rule.
func quorumUsed(input selfTestInput) (bool, error) {
	for _, other := range input.selfTests {
		if other.State != account.AttemptStateSucceeded {
			continue
		}

		stored, err := transfer.DecodeSelfTestRequest(other.RequestBytes)
		if err != nil {
			return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading back a stored self-test")
		}

		if stored.Run == input.run.AttemptID && transfer.SameQuorum(stored.Quorum, input.request.Quorum) {
			return true, nil
		}
	}

	return false, nil
}

// challengeOfShare reports whether the challenge passes its own checks under
// the key profile of the run's suite and names the run's account, key epoch
// and the account key the share signs for.
func challengeOfShare(input selfTestInput) bool {
	profile, known := keyprofile.For(input.manifest.Suite)
	if !known {
		return false
	}

	challenge := input.challenge

	return challenge.Validate(profile) == nil && ids.AccountID(challenge.AccountID) == input.run.AccountID &&
		challenge.KeyEpoch == uint64(input.run.KeyEpoch) && bytes.Equal(challenge.PublicKey, input.share.PublicKey)
}

// liveSelfTest is the account's self-test at the key epoch that is pending
// or running, nil when there is none; the table holds one at most.
func liveSelfTest(selfTests []*account.Attempt) *account.Attempt {
	for _, other := range selfTests {
		if !other.State.Terminal() {
			return other
		}
	}

	return nil
}
