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
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// SelfTests admits the self-test of a transfer try for one minimal quorum of
// its target version and carries it through its life: adopted pending,
// running, then succeeded or ended, or gone with its try. A try runs each
// quorum once and one self-test at a time, and the node counts the
// self-tests of an account across the tries that replace one another,
// whatever their key epochs.
//
// Kind: worker-facing surface.
type SelfTests struct {
	manager      Manager
	vaults       VaultLocker
	versions     Versions
	accounts     AccountReader
	materials    Materials
	certificates Certificates
	histories    HistoryStore
	tries        TryStore
	restores     RestoreStore
	selfTests    SelfTestStore
	lifecycle    SelfTestLifecycle
	ceremonies   CeremonyLookup
	live         LiveAttempts
	signer       Signer
	now          func() time.Time
}

// SelfTestsParams is NewSelfTests' argument.
type SelfTestsParams struct {
	Manager  Manager
	Vaults   VaultLocker
	Versions Versions
	// Accounts, Materials and Certificates are a kept holder's base: its
	// account row, its share at the base's key epoch and the active
	// certificate. Histories is a new holder's.
	Accounts     AccountReader
	Materials    Materials
	Certificates Certificates
	Histories    HistoryStore
	Tries        TryStore
	// Restores is the share a new holder restored in its try.
	Restores  RestoreStore
	SelfTests SelfTestStore
	Lifecycle SelfTestLifecycle
	// Ceremonies are the node's ceremony attempts, whose ids a self-test
	// never takes.
	Ceremonies CeremonyLookup
	// Live is what this process runs right now: a live self-test it runs is
	// never expired from its stored deadline.
	Live   LiveAttempts
	Signer Signer
	Now    func() time.Time
}

// NewSelfTests composes SelfTests. Every dependency is required.
func NewSelfTests(p SelfTestsParams) (*SelfTests, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, needsManager},
		{p.Vaults == nil, needsVaultLocker},
		{p.Versions == nil, needsVaultMemory},
		{p.Accounts == nil, needsAccountReader},
		{p.Materials == nil, needsShareReader},
		{p.Certificates == nil, needsCertificateReader},
		{p.Histories == nil, needsHistoryStore},
		{p.Tries == nil, needsTryStore},
		{p.Restores == nil, needsRestoreStore},
		{p.SelfTests == nil, "the self-test store"},
		{p.Lifecycle == nil, "the self-test lifecycle"},
		{p.Ceremonies == nil, "the ceremony attempts"},
		{p.Live == nil, "the live attempts"},
		{p.Signer == nil, needsIdentitySigner},
		{p.Now == nil, needsClock},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &SelfTests{
		manager: p.Manager, vaults: p.Vaults, versions: p.Versions, accounts: p.Accounts,
		materials: p.Materials, certificates: p.Certificates, histories: p.Histories, tries: p.Tries,
		restores: p.Restores, selfTests: p.SelfTests, lifecycle: p.Lifecycle, ceremonies: p.Ceremonies,
		live: p.Live, signer: p.Signer, now: p.Now,
	}, nil
}

// SelfTestRequest is the hub's request for the self-test of a try: the
// attempt the frame names, the challenge's canonical bytes, the quorum in the
// hub's order and the frame's deadline.
type SelfTestRequest struct {
	AttemptID      ids.AttemptID
	Challenge      []byte
	Quorum         []ids.SignerID
	DeadlineUnixMs int64
}

// SelfTestAdmitted is what admitting a request came to. Attempt is the
// self-test adopted now or stored before, with ParentExpiresAt, the cap of
// every deadline of the attempt, and Quorum, the quorum it stores, sorted by
// id; nil when the request was refused, with Refusal set, or is left
// unanswered, with Silent naming why.
type SelfTestAdmitted struct {
	Attempt         *account.Attempt // adopted or stored; nil when refused or silent
	ParentExpiresAt time.Time
	Quorum          []ids.SignerID
	Refusal         *transfer.Refusal
	Silent          transfer.Reason
}

// Admit admits the hub's request for the self-test of a try for one quorum.
//
// The checks run in one order, each answered as it falls: the challenge
// (bounded, decoded, naming the frame's attempt), a self-test stored under
// the attempt (the same request is answered from its row, any other is
// attempt_reused, as is an id a ceremony or a try holds), the try the
// challenge names (try_not_yet while the node stores none of its manifest),
// the node's standing in it, the share the self-test would sign with
// (share_not_yet while a new holder's restore is not stored), the
// challenge's content, the quorum, the try's self-test of the quorum under
// another attempt, a live self-test of the try (self_test_busy, unless this
// process does not run it and its deadline passed) and the count. They run
// in one consistent read, so a request refused or left unanswered opens no
// unit and writes nothing. The unit that adopts locks the vault row and then
// the try row and judges every check against the node's own rows again; it
// then takes the count, expires the overdue live self-test, if any, and
// stores the self-test pending. A refusal there rolls everything back.
//
// Nothing of the frame but the attempt id, the challenge, the quorum set and
// the deadline is kept, and the deadline only capped: the self-test runs
// under the try's state, its manifest, key epoch and share, and the parties
// of its target version.
func (s *SelfTests) Admit(ctx context.Context, req SelfTestRequest) (SelfTestAdmitted, error) {
	challenge, reason := decodeChallenge(req)
	if reason != "" {
		return refusedTest(reason), nil
	}

	self, err := s.signer.Metadata(ctx)
	if err != nil {
		return SelfTestAdmitted{}, werr.Wrapf(err, "reading the node's identity")
	}

	asked := testRequest{req: req, challenge: challenge, self: self.SignerID}

	first, err := s.firstLook(ctx, asked)
	if err != nil || first.decided != nil {
		return orNone(first.decided), err
	}

	adopted, err := s.adopt(ctx, asked, first)
	if errors.Is(err, errRepeatInUnit) {
		return s.repeat(ctx, asked)
	}

	return adopted, err
}

// Attempt reads the self-test under the attempt as an attempt of kind
// activation, with the cap of its deadlines; false when there is none.
//
//nolint:revive // the attempt, its cap, whether it is stored, and the failure.
func (s *SelfTests) Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, time.Time, bool, error) {
	stored, found, err := s.selfTests.SelfTest(ctx, attemptID)
	if err != nil || !found {
		return nil, time.Time{}, false, werr.Wrapf(err, "reading the self-test")
	}

	attempt, found, err := s.selfTests.Attempt(ctx, attemptID)
	if err != nil || !found {
		return nil, time.Time{}, false, werr.Wrapf(err, "reading the self-test's lifecycle")
	}

	return attempt, stored.ParentExpiresAt, true, nil
}

// Begin moves the self-test under the attempt from pending to running; a
// running or ended one is left as it is. A self-test no longer stored went
// with its try: transfer.ErrTryGone. It locks the self-test's row alone.
func (s *SelfTests) Begin(ctx context.Context, attemptID ids.AttemptID) error {
	err := s.manager.DoOutermost(ctx, func(ctx context.Context) error {
		locked, err := s.lockStored(ctx, attemptID)
		if err != nil || locked.State.Terminal() {
			return err
		}

		_, err = s.lifecycle.Begin(ctx, attemptID, s.now())

		return werr.Wrapf(err, "beginning the self-test")
	})
	if err != nil {
		return werr.Wrapf(err, "beginning the self-test")
	}

	return nil
}

// Succeed stores the response of the running self-test under the attempt
// and returns the self-test as its row then holds it: one already ended is
// returned as it is, and nothing is stored. A self-test no longer stored
// went with its try: transfer.ErrTryGone, and nothing is stored. It locks
// the self-test's row alone.
func (s *SelfTests) Succeed(
	ctx context.Context, attemptID ids.AttemptID, response artifact.Response,
) (*account.Attempt, error) {
	var committed *account.Attempt

	err := s.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var unitErr error
		committed, unitErr = s.succeedLocked(ctx, attemptID, response)

		return unitErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "recording the self-test outcome")
	}

	return committed, nil
}

// Fail ends the live self-test under the attempt in state -- failed,
// expired or native_state_lost -- with code, and reports whether this call
// ended it: false when it had ended already, whose own reason stands, or
// went with its try. It locks the self-test's row alone.
func (s *SelfTests) Fail(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code string,
) (bool, error) {
	if state == account.AttemptStateSucceeded || !state.Terminal() {
		return false, werr.Wrapf(errorz.BackendFailure, "a self-test cannot fail into state %s", state)
	}

	var recorded bool

	err := s.manager.DoOutermost(ctx, func(ctx context.Context) error {
		locked, found, err := s.lifecycle.LockAttempt(ctx, attemptID)
		if err != nil {
			return werr.Wrapf(err, "locking the self-test")
		}

		if !found || locked.State.Terminal() {
			return nil
		}

		recorded, err = s.lifecycle.Fail(ctx, attemptID, state, code, "", s.now())

		return werr.Wrapf(err, "ending the self-test")
	})
	if err != nil {
		return false, werr.Wrapf(err, "ending the self-test")
	}

	return recorded, nil
}

// testRequest is a request for a self-test with its decoded challenge and the
// node it reached.
type testRequest struct {
	req       SelfTestRequest
	challenge *artifacts.ActivationChallenge
	self      ids.SignerID
}

// testLook is what one judgement of a request came to: decided when it is
// answered without an adoption, and otherwise the try it adopts under, the
// sorted quorum, the count's limit and a live self-test of the try that is
// overdue and that this process does not run.
type testLook struct {
	decided *SelfTestAdmitted
	try     transfer.Try
	quorum  []ids.SignerID
	limit   int32
	overdue *ids.AttemptID
}

// decodeChallenge decodes the request's challenge within its bound and
// refuses one that names a key epoch no try can be stored under, or another
// attempt than the frame. A request without a deadline is refused before
// anything is read.
func decodeChallenge(req SelfTestRequest) (*artifacts.ActivationChallenge, transfer.Reason) {
	if req.DeadlineUnixMs <= 0 {
		return nil, transfer.ReasonDeadlineMissing
	}

	if len(req.Challenge) == 0 || len(req.Challenge) > account.MaxActivationChallengeCanonicalBytes {
		return nil, transfer.ReasonChallengeInvalid
	}

	challenge, err := artifacts.DecodeActivationChallenge(req.Challenge)
	if err != nil || !account.StorableEpoch(challenge.KeyEpoch) {
		return nil, transfer.ReasonChallengeInvalid
	}

	if challenge.AttemptID != req.AttemptID.UUID() {
		return nil, transfer.ReasonAttemptMismatch
	}

	return challenge, ""
}

// firstLook judges the request in one consistent read.
func (s *SelfTests) firstLook(ctx context.Context, r testRequest) (testLook, error) {
	var result testLook

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var readErr error
		result, readErr = s.lookOnRead(ctx, r)

		return readErr
	})
	if err != nil {
		return testLook{}, werr.Wrapf(err, "judging the self-test request")
	}

	return result, nil
}

// lookOnRead is every check of the request on what the open read gives: the
// self-test stored under the attempt, the try and every check against the
// node's own rows, the count included.
func (s *SelfTests) lookOnRead(ctx context.Context, r testRequest) (testLook, error) {
	stored, found, err := s.storedUnder(ctx, r)
	if err != nil || found {
		return decidedLook(stored), err
	}

	try, found, err := s.tries.AccountTry(ctx, ids.AccountID(r.challenge.AccountID))
	if err != nil {
		return testLook{}, werr.Wrapf(err, "reading the transfer try")
	}

	if !found || try.KeyEpoch != r.challenge.KeyEpoch || try.ManifestHash != r.challenge.AccountManifestHash {
		return decidedLook(silentTest(transfer.ReasonTryNotYet)), nil
	}

	memory, err := s.versions.LoadMemory(ctx, try.VaultID)
	if err != nil {
		return testLook{}, werr.Wrapf(err, "reading the try's vault")
	}

	judged, err := s.judge(ctx, r, *try, memory)
	if err != nil || judged.decided != nil {
		return judged, err
	}

	return s.limitOnRead(ctx, judged)
}

// limitOnRead refuses an admissible request whose try's count is at its
// cap: self_test_limit.
func (s *SelfTests) limitOnRead(ctx context.Context, judged testLook) (testLook, error) {
	started, err := s.selfTests.Started(ctx, judged.try.AccountID, s.now())
	if err != nil {
		return testLook{}, werr.Wrapf(err, "reading the self-test count")
	}

	if started >= judged.limit {
		return decidedLook(refusedTest(transfer.ReasonSelfTestLimit)), nil
	}

	return judged, nil
}

// storedUnder answers a request whose attempt id the node stores: from the
// self-test's row when it is the same request -- the same challenge and the
// same quorum, whatever the deadline -- and attempt_reused when it is
// another, or when a ceremony attempt or a try holds the id.
func (s *SelfTests) storedUnder(ctx context.Context, r testRequest) (SelfTestAdmitted, bool, error) {
	stored, found, err := s.selfTests.SelfTest(ctx, r.req.AttemptID)
	if err != nil {
		return SelfTestAdmitted{}, false, werr.Wrapf(err, "reading the self-test under the attempt")
	}

	if found {
		answered, answerErr := s.answerStored(ctx, r, stored)

		return answered, answerErr == nil, answerErr
	}

	taken, err := s.idTaken(ctx, r.req.AttemptID)
	if err != nil || !taken {
		return SelfTestAdmitted{}, false, err
	}

	return refusedTest(transfer.ReasonAttemptReused), true, nil
}

// answerStored answers a request from stored, the self-test under its
// attempt: attempt_reused when the request is not the one stored.
func (s *SelfTests) answerStored(
	ctx context.Context, r testRequest, stored *transfer.SelfTest,
) (SelfTestAdmitted, error) {
	if stored.RequestHash != r.challenge.Hash() || !sameQuorum(stored.Quorum, r.req.Quorum) {
		return refusedTest(transfer.ReasonAttemptReused), nil
	}

	attempt, found, err := s.selfTests.Attempt(ctx, r.req.AttemptID)
	if err != nil {
		return SelfTestAdmitted{}, werr.Wrapf(err, "reading the self-test's lifecycle")
	}

	if !found {
		return SelfTestAdmitted{}, werr.Wrapf(errorz.StorageFailure, "the self-test under the attempt is not read back")
	}

	var answered SelfTestAdmitted
	answered.Attempt, answered.ParentExpiresAt, answered.Quorum = attempt, stored.ParentExpiresAt, stored.Quorum

	return answered, nil
}

// idTaken reports whether a ceremony attempt or a try holds the attempt id.
func (s *SelfTests) idTaken(ctx context.Context, attemptID ids.AttemptID) (bool, error) {
	_, ceremony, err := s.ceremonies.GetByAttemptID(ctx, attemptID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the ceremony attempt under the attempt")
	}

	_, try, err := s.tries.TryByAttempt(ctx, attemptID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the try under the attempt")
	}

	return ceremony || try, nil
}

// sameQuorum reports whether quorum names the set stored, which is sorted.
func sameQuorum(stored, quorum []ids.SignerID) bool {
	return slices.Equal(stored, slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare))
}

// judge makes the checks of a request against try, the node's memory of its
// vault and the rows the open read or unit gives, in their order: the
// standing, the share, the challenge, then the quorum and the try's
// self-tests. It reads no count; the caller judges the limit it reports.
func (s *SelfTests) judge(ctx context.Context, r testRequest, try transfer.Try, memory vault.Memory) (testLook, error) {
	now := s.now()

	target, reason := testStanding(memory, try, r, now)
	if reason != "" {
		return decidedLook(refusedTest(reason)), nil
	}

	base, decided, err := s.material(ctx, try)
	if err != nil || decided != nil {
		return orDecided(decided), err
	}

	reason, err = checkChallenge(r.challenge, try, base)
	if err != nil {
		return testLook{}, err
	}

	if reason != "" {
		return decidedLook(refusedTest(reason)), nil
	}

	return s.judgeQuorum(ctx, r, try, target, now)
}

// testStanding is the try's target when the node may still act in the try
// at now and the request's deadline has not passed: restored_vault,
// version_not_current or expired otherwise.
func testStanding(
	memory vault.Memory,
	try transfer.Try,
	r testRequest,
	now time.Time,
) (vault.Version, transfer.Reason) {
	target, reason := tryStanding(memory, try, r.self, now)

	switch {
	case reason == transfer.ReasonVersionMoved:
		return target, transfer.ReasonVersionNotCurrent
	case reason != "":
		return target, reason
	case !now.Before(time.UnixMilli(r.req.DeadlineUnixMs)):
		return target, transfer.ReasonExpired
	}

	return target, ""
}

// judgeQuorum judges the request's quorum under the target version, the
// try's self-test of the quorum under another attempt and the try's live
// self-test, and reports the count's limit.
func (s *SelfTests) judgeQuorum(
	ctx context.Context, r testRequest, try transfer.Try, target vault.Version, now time.Time,
) (testLook, error) {
	quorum, minimal := transfer.QuorumOf(target.Manifest.AccessRule, r.req.Quorum, r.self)
	if !minimal {
		return decidedLook(refusedTest(transfer.ReasonQuorumInvalid)), nil
	}

	limit, err := transfer.SelfTestCap(target.Manifest.AccessRule, r.self)
	if err != nil {
		return testLook{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting the target's quorums")
	}

	_, used, err := s.selfTests.ByQuorum(ctx, try.AccountID, try.KeyEpoch, quorum)
	if err != nil {
		return testLook{}, werr.Wrapf(err, "reading the try's self-test of the quorum")
	}

	if used {
		return decidedLook(refusedTest(transfer.ReasonQuorumUsed)), nil
	}

	overdue, busy, err := s.liveOf(ctx, try, now)
	if err != nil {
		return testLook{}, err
	}

	if busy {
		return decidedLook(silentTest(transfer.ReasonSelfTestBusy)), nil
	}

	judged := testLook{decided: nil, try: try, quorum: quorum, limit: 0, overdue: overdue}
	// SelfTestCap is at most 320, the count's own bound.
	judged.limit = int32(limit)

	return judged, nil
}

// material judges the share the self-test of try would sign with, and is
// the base certificate whose key it holds. A kept holder's account row
// must be active on the try's base certificate and key epoch, and its share
// of that epoch active and holding the base's key, else base_moved. A new
// holder signs with the share restored in its try, or with the share an
// acceptance attests on the try's seat, whatever its key epoch. Its try is
// share_not_yet, unanswered, until its restore attestation is stored, or,
// on an attested share, its key attestation; a refused restore, a try
// without the key attestation of its share, and a restored share the node
// holds for another try or none are no_restored_share. A refused restore
// is no_restored_share even when the node holds an attested share for the
// seat: a bundle the checks refuse is the try's own failure, and the share
// an acceptance attests is not what a try's refusal can take away -- it
// stays as it is, and the next try of the seat signs with it again.
func (s *SelfTests) material(
	ctx context.Context, try transfer.Try,
) (*artifacts.AccountCertificate, *SelfTestAdmitted, error) {
	switch try.Role {
	case transfer.RoleKept:
		return s.keptMaterial(ctx, try)
	case transfer.RoleNew:
		return s.restoredMaterial(ctx, try)
	default:
		return nil, nil, werr.Wrapf(errorz.StorageFailure, "the stored try names no role")
	}
}

func (s *SelfTests) keptMaterial(
	ctx context.Context, try transfer.Try,
) (*artifacts.AccountCertificate, *SelfTestAdmitted, error) {
	moved := refusedTest(transfer.ReasonBaseMoved)

	held, found, err := s.accounts.GetByAccountID(ctx, try.AccountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account")
	}

	if !found || !heldOnBase(held, try) {
		return nil, &moved, nil
	}

	base, err := activeCertificateOf(ctx, s.certificates, held)
	if err != nil {
		return nil, nil, err
	}

	material, found, err := s.materials.GetByAccountIDAndKeyEpoch(ctx, try.AccountID, held.KeyEpoch)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the base's share")
	}

	if !found || material.State != account.MaterialStateActive || !bytes.Equal(material.PublicKey, base.PublicKey) {
		return nil, &moved, nil
	}

	return base, nil, nil
}

func (s *SelfTests) restoredMaterial(
	ctx context.Context, try transfer.Try,
) (*artifacts.AccountCertificate, *SelfTestAdmitted, error) {
	share, found, err := s.restores.Restored(ctx, try.AccountID)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the account's restored share")
	}

	if !found {
		share = nil
	}

	decided, done, err := restoreStanding(try, share)
	if err != nil || done {
		return nil, &decided, err
	}

	if share == nil || !share.Serves(try) {
		none := refusedTest(transfer.ReasonNoRestoredShare)

		return nil, &none, nil
	}

	return s.historyBase(ctx, try)
}

// restoreStanding judges a new holder's try on its own row and share, the
// account's restored share or nil: share_not_yet before its restore
// attestation is stored, and no_restored_share for a refused restore or a
// try without the key attestation of its restored share. A try without a
// restore attestation stands on a share an acceptance attests on its seat
// once it holds its key attestation, which attestHeld signed from that
// share: the node never replaces an attested share, so no restore is
// awaited.
func restoreStanding(try transfer.Try, share *transfer.RestoredShare) (SelfTestAdmitted, bool, error) {
	var admissible SelfTestAdmitted

	if try.Attestation == nil {
		if share != nil && share.Attested() && share.Serves(try) && keyAttestsRestore(try) {
			return admissible, false, nil
		}

		return silentTest(transfer.ReasonShareNotYet), true, nil
	}

	attestation, err := artifacts.DecodeShareRestoreAttestation(try.Attestation.Canonical)
	if err != nil {
		return SelfTestAdmitted{}, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"decoding the stored restore attestation")
	}

	if attestation.Refusal != "" || !keyAttestsRestore(try) {
		return refusedTest(transfer.ReasonNoRestoredShare), true, nil
	}

	return admissible, false, nil
}

// historyBase is a new holder's base: the history row of the try's base
// certificate, base_moved when the node holds none.
func (s *SelfTests) historyBase(
	ctx context.Context, try transfer.Try,
) (*artifacts.AccountCertificate, *SelfTestAdmitted, error) {
	history, found, err := s.histories.ByHash(ctx, try.AccountID, try.BaseCertificateHash)
	if err != nil {
		return nil, nil, werr.Wrapf(err, "reading the try's base")
	}

	if !found {
		moved := refusedTest(transfer.ReasonBaseMoved)

		return nil, &moved, nil
	}

	base, err := artifacts.DecodeAccountCertificateFile(history.File)
	if err != nil || base.Hash() != try.BaseCertificateHash {
		return nil, nil, werr.Wrapf(errorz.StorageFailure, "the stored account history is not the certificate it names")
	}

	return base, nil, nil
}

// keyAttestsRestore reports whether the try holds the key attestation of
// its share, as the restore or attestHeld stored it: of origin restored,
// for the try's account, key epoch, attempt and seat.
func keyAttestsRestore(try transfer.Try) bool {
	if try.KeyAttestation == nil {
		return false
	}

	key, err := artifacts.DecodeKeyAttestation(try.KeyAttestation.Canonical)
	if err != nil {
		return false
	}

	return key.KeyEpoch == try.KeyEpoch && key.Seat == try.OwnSeat && key.Origin == artifacts.KeyOriginRestored &&
		key.AccountID == try.AccountID.UUID() && key.AttemptID == try.AttemptID.UUID()
}

// checkChallenge judges the challenge's content: it validates under the key
// profile of the try manifest's suite and names the base's public key. Its
// account, manifest hash and key epoch are the try's, which was read by
// them. A stored manifest that does not decode is the node's own failure.
func checkChallenge(
	challenge *artifacts.ActivationChallenge, try transfer.Try, base *artifacts.AccountCertificate,
) (transfer.Reason, error) {
	manifest, err := artifacts.DecodeAccountManifest(try.Manifest)
	if err != nil {
		return "", werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the stored try manifest")
	}

	profile, known := keyprofile.For(manifest.Protocol.Suite)
	if !known || !validates(challenge, profile) || !bytes.Equal(challenge.PublicKey, base.PublicKey) {
		return transfer.ReasonChallengeInvalid, nil
	}

	return "", nil
}

// validates reports whether the challenge holds to its rules under profile.
// Validate reads nothing of the node's, so a refusal is the frame's fault.
func validates(challenge *artifacts.ActivationChallenge, profile keyprofile.Profile) bool {
	return challenge.Validate(profile) == nil
}

// liveOf judges the try's live self-test. A live one this process runs, or
// whose deadline has not passed, keeps the try busy. One this process does
// not run and whose deadline -- the stored one, or the one its lease is
// held to when that is later, capped by its parent -- has passed is overdue:
// the adoption expires it first.
func (s *SelfTests) liveOf(ctx context.Context, try transfer.Try, now time.Time) (*ids.AttemptID, bool, error) {
	live, found, err := s.selfTests.Live(ctx, try.AccountID, try.KeyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the try's live self-test")
	}

	if !found {
		return nil, false, nil
	}

	if s.live.Registered(live.AttemptID) {
		return nil, true, nil
	}

	deadline := live.ExpiresAt
	if held, holds := s.live.LiveDeadline(live.AttemptID); holds && held.After(deadline) {
		deadline = held
	}

	if deadline.After(live.ParentExpiresAt) {
		deadline = live.ParentExpiresAt
	}

	if now.Before(deadline) {
		return nil, true, nil
	}

	return &live.AttemptID, false, nil
}

// errRepeatInUnit ends the adoption unit that found the request's attempt
// stored meanwhile, so that it rolls back and the request is answered from
// the stored row.
var errRepeatInUnit = errors.New("the self-test was stored meanwhile")

// errRefusedTestInUnit ends the adoption unit that refused the request, so
// that it rolls back.
var errRefusedTestInUnit = errors.New("the adoption unit refused the self-test")

// adopt is the adoption unit, which takes the vault row first.
func (s *SelfTests) adopt(ctx context.Context, r testRequest, first testLook) (SelfTestAdmitted, error) {
	var result SelfTestAdmitted

	err := inVaultUnit(ctx, s.manager, s.vaults, s.versions, first.try.VaultID,
		func(ctx context.Context, memory vault.Memory) error {
			var unitErr error

			result, unitErr = s.adoptLocked(ctx, r, first.try, memory)
			if unitErr == nil && result.Attempt == nil {
				return werr.Wrap(errRefusedTestInUnit)
			}

			return unitErr
		})

	switch {
	case errors.Is(err, errRefusedTestInUnit):
		return result, nil
	case errors.Is(err, errRepeatInUnit):
		return SelfTestAdmitted{}, werr.Wrap(errRepeatInUnit)
	case err != nil:
		return SelfTestAdmitted{}, werr.Wrapf(err, "adopting the self-test")
	}

	return result, nil
}

// adoptLocked is the body of the adoption unit, after the vault row lock:
// the try row, which must still be the try the first look judged, else
// try_gone; every check against the node's rows again; then the count, which
// a first self-test starts for transfer.SelfTestCountLifetime, the
// expiry of the overdue live self-test of the try and the self-test stored
// pending. A result without an attempt is a refusal, and the caller rolls
// back.
func (s *SelfTests) adoptLocked(
	ctx context.Context, r testRequest, judged transfer.Try, memory vault.Memory,
) (SelfTestAdmitted, error) {
	again, err := s.lookLocked(ctx, r, judged, memory)
	if err != nil || again.decided != nil {
		return orNone(again.decided), err
	}

	now := s.now()

	// The count's end is the node's own, never the try's window: a count
	// first taken now ends then, and a count that exists keeps its end.
	taken, err := s.selfTests.TakeCount(ctx, again.try.AccountID, again.limit, transfer.SelfTestCountEnd(now), now)
	if err != nil {
		return SelfTestAdmitted{}, werr.Wrapf(err, "taking the self-test count")
	}

	if !taken {
		return refusedTest(transfer.ReasonSelfTestLimit), nil
	}

	if again.overdue != nil {
		expired, expireErr := s.selfTests.ExpireOverdue(ctx, *again.overdue, now)
		if expireErr != nil {
			return SelfTestAdmitted{}, werr.Wrapf(expireErr, "expiring the try's overdue self-test")
		}

		if !expired {
			return silentTest(transfer.ReasonSelfTestBusy), nil
		}
	}

	return s.put(ctx, r, again, now)
}

// lookLocked locks the try row and judges the request again on what the
// unit reads.
func (s *SelfTests) lookLocked(
	ctx context.Context, r testRequest, judged transfer.Try, memory vault.Memory,
) (testLook, error) {
	locked, found, err := s.tries.LockAccountTry(ctx, judged.AccountID)
	if err != nil {
		return testLook{}, werr.Wrapf(err, "locking the transfer try")
	}

	if !found || !sameTry(*locked, judged) {
		return decidedLook(refusedTest(transfer.ReasonTryGone)), nil
	}

	_, stored, err := s.selfTests.SelfTest(ctx, r.req.AttemptID)
	if err != nil {
		return testLook{}, werr.Wrapf(err, "reading the self-test under the attempt")
	}

	if stored {
		return testLook{}, werr.Wrap(errRepeatInUnit)
	}

	return s.judge(ctx, r, *locked, memory)
}

// put stores the self-test pending and reads it back. Its parent window is
// the try's, capped at transfer.MaxSelfTestLifetime from now; its deadline
// is the request's, capped at the parent.
func (s *SelfTests) put(ctx context.Context, r testRequest, judged testLook, now time.Time) (SelfTestAdmitted, error) {
	try := judged.try

	parent := now.Add(transfer.MaxSelfTestLifetime).Truncate(time.Microsecond)
	if try.ExpiresAt.Before(parent) {
		parent = try.ExpiresAt
	}

	expires := time.UnixMilli(r.req.DeadlineUnixMs).UTC()
	if parent.Before(expires) {
		expires = parent
	}

	put, err := s.selfTests.Put(ctx, transfer.SelfTest{
		AttemptID: r.req.AttemptID, AccountID: try.AccountID, KeyEpoch: try.KeyEpoch, TryAttemptID: try.AttemptID,
		Quorum: judged.quorum, RequestBytes: bytes.Clone(r.req.Challenge), RequestHash: r.challenge.Hash(),
		ExpiresAt: expires, ParentExpiresAt: parent, CreatedAt: now,
	})

	switch {
	case errors.Is(err, transfer.ErrTryGone):
		return refusedTest(transfer.ReasonTryGone), nil
	case errors.Is(err, transfer.ErrQuorumUsed):
		return refusedTest(transfer.ReasonQuorumUsed), nil
	case errors.Is(err, transfer.ErrSelfTestBusy):
		return silentTest(transfer.ReasonSelfTestBusy), nil
	case err != nil:
		return SelfTestAdmitted{}, werr.Wrapf(err, "storing the self-test")
	case !put:
		return SelfTestAdmitted{}, werr.Wrap(errRepeatInUnit)
	}

	attempt, found, err := s.selfTests.Attempt(ctx, r.req.AttemptID)
	if err != nil || !found {
		return SelfTestAdmitted{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"the self-test stored is not read back")
	}

	var adopted SelfTestAdmitted
	adopted.Attempt, adopted.ParentExpiresAt, adopted.Quorum = attempt, parent, judged.quorum

	return adopted, nil
}

// repeat answers a request whose attempt was stored while it was judged,
// from the stored row, as a repeat is. A row gone again before it is read
// went with its try, so the request is judged afresh, as one after that
// row's end is: a judgement that adopts nothing is the answer, and one that
// would adopt again is left unanswered as try_not_yet -- the try it was
// judged against is gone -- for the hub's repeat to adopt.
func (s *SelfTests) repeat(ctx context.Context, r testRequest) (SelfTestAdmitted, error) {
	var (
		answered SelfTestAdmitted
		found    bool
	)

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var readErr error
		answered, found, readErr = s.storedUnder(ctx, r)

		return readErr
	})
	if err != nil {
		return SelfTestAdmitted{}, werr.Wrapf(err, "reading the self-test stored meanwhile")
	}

	if found {
		return answered, nil
	}

	again, err := s.firstLook(ctx, r)
	if err != nil {
		return SelfTestAdmitted{}, err
	}

	if again.decided != nil {
		return *again.decided, nil
	}

	return silentTest(transfer.ReasonTryNotYet), nil
}

// lockStored locks the self-test under the attempt; transfer.ErrTryGone when
// it is no longer stored, gone with its try.
func (s *SelfTests) lockStored(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, error) {
	locked, found, err := s.lifecycle.LockAttempt(ctx, attemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the self-test")
	}

	if !found {
		return nil, werr.Wrapf(transfer.ErrTryGone, "the self-test went with its try")
	}

	return locked, nil
}

// succeedLocked is the body of Succeed's unit.
func (s *SelfTests) succeedLocked(
	ctx context.Context, attemptID ids.AttemptID, response artifact.Response,
) (*account.Attempt, error) {
	locked, err := s.lockStored(ctx, attemptID)
	if err != nil {
		return nil, err
	}

	if locked.State.Terminal() {
		return locked, nil
	}

	stored := response.Encode()

	succeeded, err := s.lifecycle.Succeed(ctx, attemptID, stored, artifact.Hash(stored), s.now())
	if err != nil {
		return nil, werr.Wrapf(err, "storing the self-test's response")
	}

	if !succeeded {
		return nil, werr.Wrapf(errorz.StorageFailure, "a self-test that never began was given a response")
	}

	committed, found, err := s.selfTests.Attempt(ctx, attemptID)
	if err != nil || !found {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "the self-test's response is not read back")
	}

	return committed, nil
}
