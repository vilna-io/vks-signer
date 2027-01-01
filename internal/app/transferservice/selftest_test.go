package transferservice_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// selfTestScene is the world after a change run at key epoch 1 succeeded at
// node a: the run, under the manifest the world's frame names, and its
// pending share of the account key.
type selfTestScene struct {
	world

	node      *store
	run       *account.Attempt
	manifest  artifacts.AccountManifest
	publicKey []byte
}

// newSelfTestScene is node a of the world holding a succeeded change run at
// key epoch 1 and its pending share.
func newSelfTestScene(t *testing.T) selfTestScene {
	t.Helper()

	scene := selfTestScene{world: newWorld(t)}
	scene.node = newStore(scene.world)
	scene.node.held = scene.activeAccount(t)

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	scene.publicKey = key.PubKey().SerializeUncompressed()

	frame := scene.frame()
	scene.manifest = *frame.Decoded
	scene.run = succeededRun(t, frame, scene.now.Add(-time.Minute))
	scene.node.runs[scene.run.AttemptID] = scene.run
	scene.node.shares[1] = scene.pendingShare(scene.run.AttemptID)

	return scene
}

// succeededRun is a change run of frame's request, created at createdAt, that
// succeeded.
func succeededRun(t *testing.T, frame transfer.ChangeFrame, createdAt time.Time) *account.Attempt {
	t.Helper()

	run := storedRun(t, frame)
	run.CreatedAt = createdAt
	require.NoError(t, run.Run(createdAt))

	response := []byte("the run's key attestation")
	require.NoError(t, run.Succeed(response, artifact.Hash(response), createdAt))

	return run
}

// pendingShare is the node's pending share of the account at key epoch 1,
// produced by the run under runID.
func (s selfTestScene) pendingShare(runID ids.AttemptID) *account.Material {
	return &account.Material{
		AccountID: s.accountID, KeyEpoch: 1, State: account.MaterialStatePending, AttemptID: runID,
		PublicKey: s.publicKey, Suite: protocol.SuiteCBMPCEcdsaMPACv1,
	}
}

// challenge is the hub's challenge of the run's share under attemptID.
func (s selfTestScene) challenge(attemptID ids.AttemptID) *artifacts.ActivationChallenge {
	return &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: s.accountID.UUID(),
		AccountManifestHash: s.manifest.Hash(), KeyEpoch: 1, AttemptID: attemptID.UUID(),
		PublicKey: s.publicKey, Nonce: bytes.Repeat([]byte{0x2b}, 32),
	}
}

// request is the hub's request of the self-test of the run's share by
// quorum, under a new attempt.
func (s selfTestScene) request(quorum ...holder) transfer.SelfTestRequest {
	attemptID := ids.AttemptID(uuid.New())

	return transfer.SelfTestRequest{
		AttemptID: attemptID, Challenge: s.challenge(attemptID).Canonical(), Quorum: ascendingIDs(quorum...),
		DeadlineUnixMs: time.Now().Add(10 * time.Minute).UnixMilli(),
	}
}

// ascendingIDs are the holders' ids, ascending by their bytes.
func ascendingIDs(members ...holder) []ids.SignerID {
	quorum := make([]ids.SignerID, len(members))
	for index, member := range members {
		quorum[index] = member.id
	}

	slices.SortFunc(quorum, ids.SignerID.Compare)

	return quorum
}

// selfTestRow is a self-test of the run's share by quorum, stored under
// attemptID in state.
func (s selfTestScene) selfTestRow(
	t *testing.T, attemptID ids.AttemptID, runID ids.AttemptID, state account.AttemptState, quorum ...holder,
) *account.Attempt {
	t.Helper()

	challenge := s.challenge(attemptID)

	row, err := account.NewAttempt(account.AttemptParams{
		AttemptID: attemptID, AccountID: s.accountID, KeyEpoch: 1, Kind: account.AttemptKindActivation,
		RequestBytes: transfer.SelfTestRequestBytes(transfer.StoredSelfTest{
			Challenge: challenge.Canonical(), Run: runID, Quorum: ascendingIDs(quorum...),
		}),
		RequestHash: challenge.Hash(), ExpiresAt: time.Now().Add(10 * time.Minute),
	}, time.Now().UTC())
	require.NoError(t, err)

	if state != account.AttemptStatePending {
		require.NoError(t, row.Run(time.Now().UTC()))
	}

	if state == account.AttemptStateSucceeded {
		response := []byte("an activation attestation")
		require.NoError(t, row.Succeed(response, artifact.Hash(response), time.Now().UTC()))
	}

	return row
}

// judged is the service's unlocked judgement of request.
func (s selfTestScene) judged(t *testing.T, request transfer.SelfTestRequest) transfer.SelfTestAdmitted {
	t.Helper()

	judged, err := s.node.service().JudgeSelfTest(t.Context(), request)
	require.NoError(t, err)

	return judged
}

// admitted is the service's admission of request.
func (s selfTestScene) admitted(t *testing.T, request transfer.SelfTestRequest) transfer.SelfTestAdmitted {
	t.Helper()

	admitted, err := s.node.service().AdmitSelfTest(t.Context(), request)
	require.NoError(t, err)

	return admitted
}

// refusedFor holds when the judgement and the admission both refuse request
// for reason and the admission locked and wrote nothing.
func (s selfTestScene) refusedFor(t *testing.T, request transfer.SelfTestRequest, reason transfer.SelfTestReason) {
	t.Helper()

	require.Equal(t, reason, s.judged(t, request).Refused)

	admitted := s.admitted(t, request)
	require.Equal(t, reason, admitted.Refused)
	require.Nil(t, admitted.Attempt)
	require.Empty(t, s.node.locks(), "a refused self-test took a lock")
	require.Empty(t, s.node.writes(), "a refused self-test wrote")
	require.Empty(t, s.node.events, "a refused self-test was recorded")
}

// An admitted self-test locks the vault row and the account row, judges
// again, takes one self-test from the count and stores the attempt, pending,
// of kind activation at the run's key epoch: its request holds the challenge
// as the frame carried it, the run and the quorum in the frame's order, its
// hash is the challenge's, and its deadline is the frame's. It is recorded
// ceremony_started, last. No share is read for writing or changed.
func TestAnAdmittedSelfTestIsStoredUnderTheLocks(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	request := scene.request(scene.a, scene.b)

	admitted := scene.admitted(t, request)

	require.Empty(t, admitted.Refused)
	require.NotNil(t, admitted.Attempt)
	require.Equal(t, []string{"lock vault", "lock account"}, scene.node.locks())
	require.Equal(t, []string{"TakeSelfTest", "Insert"}, scene.node.writes())
	require.Equal(t, "audit ceremony_started", scene.node.calls[len(scene.node.calls)-1])

	attempt := admitted.Attempt
	challenge := scene.challenge(request.AttemptID)
	require.Equal(t, request.AttemptID, attempt.AttemptID)
	require.Equal(t, account.AttemptKindActivation, attempt.Kind)
	require.Equal(t, account.AttemptStatePending, attempt.State)
	require.Equal(t, int64(1), attempt.KeyEpoch)
	require.Equal(t, challenge.Hash(), attempt.RequestHash)
	require.Equal(t, request.DeadlineUnixMs, attempt.ExpiresAt.UnixMilli())

	stored, err := transfer.DecodeSelfTestRequest(attempt.RequestBytes)
	require.NoError(t, err)
	require.Equal(t, request.Challenge, stored.Challenge)
	require.Equal(t, scene.run.AttemptID, stored.Run)
	require.Equal(t, request.Quorum, stored.Quorum)
	require.Equal(t, request.Quorum, admitted.Quorum)

	require.Equal(t, []recordedEvent{{subject: audit.AccountSubject(scene.accountID),
		eventType: audit.EventTypeCeremonyStarted, payloadHash: challenge.Hash()}}, scene.node.events)

	require.NotNil(t, admitted.Under)
	require.Equal(t, scene.manifest.Hash(), admitted.Under.Manifest.Hash())
	require.Equal(t, scene.current.Hash(), admitted.Under.Version.Hash())
	require.Equal(t, account.MaterialStatePending, scene.node.shares[1].State, "the self-test changed the share")
}

// A self-test of a change the node has not finished is not yet
// account_state_behind: a run still running, and a run under another
// manifest, are no run of the challenge's state.
func TestASelfTestBeforeTheRunIsNotYetBehind(t *testing.T) {
	t.Parallel()

	running := newSelfTestScene(t)
	live := storedRun(t, running.frame())
	require.NoError(t, live.Run(time.Now().UTC()))
	running.node.runs = map[ids.AttemptID]*account.Attempt{live.AttemptID: live}
	running.refusedFor(t, running.request(running.a, running.b), transfer.SelfTestReasonRunNotYet)

	other := newSelfTestScene(t)
	frame := atKeyEpoch(other.frame(), 1)
	manifest := *frame.Decoded
	manifest.ExpiresAtUnixMs++
	frame.Decoded, frame.Manifest = &manifest, manifest.Canonical()
	another := succeededRun(t, frame, other.now)
	other.node.runs = map[ids.AttemptID]*account.Attempt{another.AttemptID: another}
	other.refusedFor(t, other.request(other.a, other.b), transfer.SelfTestReasonRunNotYet)
}

// A self-test of a share the node does not hold is no_share: the share
// erased by a later admission, and a share of another run at the key epoch.
func TestASelfTestOfAnErasedShareIsNoShare(t *testing.T) {
	t.Parallel()

	erased := newSelfTestScene(t)
	delete(erased.node.shares, 1)
	erased.refusedFor(t, erased.request(erased.a, erased.b), transfer.SelfTestReasonNoShare)

	another := newSelfTestScene(t)
	another.node.shares[1] = another.pendingShare(ids.AttemptID(uuid.New()))
	another.refusedFor(t, another.request(another.a, another.b), transfer.SelfTestReasonNoShare)
}

// A self-test whose run's version the node has left for a later final one
// is version_left, and one of a version that gives the node no seat is
// not_participant's no_seat.
func TestASelfTestOfALeftVersionIsVersionLeft(t *testing.T) {
	t.Parallel()

	left := newSelfTestScene(t)
	later := left.version(2, left.current.Hash(), map[string]holder{
		artifacts.NewSeat(uuid.New()): left.a, artifacts.NewSeat(uuid.New()): left.b,
		artifacts.NewSeat(uuid.New()): left.n,
	})
	moved := left.memory
	moved.Chain = append(slices.Clone(left.memory.Chain), vault.Version{
		VaultID: left.vaultID, VaultHash: later.Hash(), Sequence: 2, PreviousVaultHash: left.current.Hash(),
		Manifest: later, Status: vault.VersionStatusFinal, Entry: left.memory.Chain[1].Entry,
		ExpiresAt: left.now.Add(time.Hour), ReceivedAt: left.now, StatusAt: left.now,
	})
	moved.Vault = new(vault.Vault)
	*moved.Vault = *left.memory.Vault
	moved.Vault.FinalSequence = 2
	left.node.memories = []vault.Memory{moved}
	left.refusedFor(t, left.request(left.a, left.b), transfer.SelfTestReasonVersionLeft)

	unseated := newSelfTestScene(t)
	unseated.node.self = identityOf(unseated.c)
	unseated.refusedFor(t, unseated.request(unseated.a, unseated.c), transfer.SelfTestReasonNoSeat)
}

// A quorum that is not a minimal quorum of the run's version containing the
// node is refused: every holder, and a minimal quorum without the node.
func TestASelfTestOfAQuorumNotMinimalIsCheckFailed(t *testing.T) {
	t.Parallel()

	all := newSelfTestScene(t)
	all.refusedFor(t, all.request(all.a, all.b, all.n), transfer.SelfTestReasonQuorumInvalid)

	without := newSelfTestScene(t)
	without.refusedFor(t, without.request(without.b, without.n), transfer.SelfTestReasonQuorumInvalid)
}

// The run holds one succeeded self-test of each minimal quorum: a second
// request of a quorum that succeeded is refused, while a self-test of the
// same quorum of an earlier run of the key epoch does not count against this
// run, and another quorum goes on.
func TestASecondSelfTestOfOneQuorumInARunIsCheckFailed(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	first := scene.selfTestRow(t, ids.AttemptID(uuid.New()), scene.run.AttemptID,
		account.AttemptStateSucceeded, scene.a, scene.b)
	scene.node.runs[first.AttemptID] = first

	scene.refusedFor(t, scene.request(scene.a, scene.b), transfer.SelfTestReasonQuorumUsed)
	require.Empty(t, scene.judged(t, scene.request(scene.a, scene.n)).Refused, "another quorum was refused")

	earlier := newSelfTestScene(t)
	old := earlier.selfTestRow(t, ids.AttemptID(uuid.New()), ids.AttemptID(uuid.New()),
		account.AttemptStateSucceeded, earlier.a, earlier.b)
	earlier.node.runs[old.AttemptID] = old
	require.Empty(t, earlier.judged(t, earlier.request(earlier.a, earlier.b)).Refused,
		"a self-test of an earlier run counted against this one")
}

// A self-test of a quorum that ended without success leaves the quorum free:
// the next request of it is admitted, taking one more from the count. While
// one of it is live, the live rule answers.
func TestASelfTestOfAQuorumAfterAFailedOneIsAdmitted(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	failed := scene.selfTestRow(t, ids.AttemptID(uuid.New()), scene.run.AttemptID,
		account.AttemptStateRunning, scene.a, scene.b)
	require.NoError(t, failed.Fail(account.AttemptFailureLibraryFailed, time.Now().UTC()))
	scene.node.runs[failed.AttemptID] = failed

	admitted := scene.admitted(t, scene.request(scene.a, scene.b))
	require.Empty(t, admitted.Refused)
	require.NotNil(t, admitted.Attempt, "a quorum whose self-test failed was not tested again")
	require.Equal(t, []string{"TakeSelfTest", "Insert"}, scene.node.writes())

	live := newSelfTestScene(t)
	running := live.selfTestRow(t, ids.AttemptID(uuid.New()), live.run.AttemptID,
		account.AttemptStateRunning, live.a, live.b)
	live.node.runs[running.AttemptID] = running
	require.Same(t, running, live.judged(t, live.request(live.a, live.b)).Live)
}

// The judgement under the locks decides: a node whose records moved between
// the unlocked read and the locked one, here its current version, answers by
// the locked judgement, with the locks taken and nothing written.
func TestTheJudgementUnderTheLocksDecidesTheSelfTest(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)

	moved := scene.memory
	moved.Chain = slices.Clone(scene.memory.Chain[:1])
	moved.Vault = new(vault.Vault)
	*moved.Vault = *scene.memory.Vault
	moved.Vault.FinalSequence = 0
	scene.node.memories = []vault.Memory{scene.memory, moved}

	admitted := scene.admitted(t, scene.request(scene.a, scene.b))
	require.Equal(t, transfer.SelfTestReasonVersionLeft, admitted.Refused)
	require.Nil(t, admitted.Attempt)
	require.Equal(t, []string{"lock vault", "lock account"}, scene.node.locks())
	require.Empty(t, scene.node.writes())
	require.Empty(t, scene.node.events)
}

// An attempt id the node holds another attempt under is refused: a change
// run's, and a self-test of another challenge. Nothing is stored.
func TestASelfTestUnderAnotherAttemptsIDIsCheckFailed(t *testing.T) {
	t.Parallel()

	ofRun := newSelfTestScene(t)
	request := ofRun.request(ofRun.a, ofRun.b)
	request.AttemptID = ofRun.run.AttemptID
	request.Challenge = ofRun.challenge(ofRun.run.AttemptID).Canonical()
	ofRun.refusedFor(t, request, transfer.SelfTestReasonAttemptReused)

	ofChallenge := newSelfTestScene(t)
	request = ofChallenge.request(ofChallenge.a, ofChallenge.b)
	stored := ofChallenge.selfTestRow(t, request.AttemptID, ofChallenge.run.AttemptID,
		account.AttemptStateSucceeded, ofChallenge.a, ofChallenge.b)
	stored.RequestHash = artifact.Hash([]byte("another challenge"))
	ofChallenge.node.runs[stored.AttemptID] = stored
	ofChallenge.refusedFor(t, request, transfer.SelfTestReasonAttemptReused)
}

// A repeat of a stored self-test is answered from its row before any rule of
// the node's records, with the count at its cap: nothing is taken or
// written.
func TestARepeatedSelfTestAtTheCapIsAnsweredFromItsRow(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	request := scene.request(scene.a, scene.b)
	stored := scene.selfTestRow(t, request.AttemptID, scene.run.AttemptID,
		account.AttemptStateSucceeded, scene.a, scene.b)
	scene.node.runs[stored.AttemptID] = stored
	scene.node.counts = []account.Counts{{Runs: 1, SelfTests: account.MaxSelfTestsPerCount, Acceptances: 0}}

	require.Same(t, stored, scene.judged(t, request).Repeat)

	admitted := scene.admitted(t, request)
	require.Same(t, stored, admitted.Repeat)
	require.Nil(t, admitted.Attempt)
	require.Empty(t, scene.node.writes())
	require.Empty(t, scene.node.locks())
}

// The account's self-test count is capped at one per minimal quorum
// containing the node per run the run count admits, two quorums of three for
// a here: at the cap the request is not yet window_limit before anything is
// locked, and a take that fails under the locks refuses it with nothing
// stored.
func TestTheSelfTestBudgetIsNotYetWindowLimit(t *testing.T) {
	t.Parallel()

	capped := newSelfTestScene(t)
	limit, err := transfer.SelfTestCap(capped.current.AccessRule, capped.a.id)
	require.NoError(t, err)
	require.Equal(t, 2*account.MaxRunsPerCount, limit)

	capped.node.counts = []account.Counts{{Runs: 1, SelfTests: limit, Acceptances: 0}}
	capped.refusedFor(t, capped.request(capped.a, capped.b), transfer.SelfTestReasonSelfTestLimit)

	below := newSelfTestScene(t)
	below.node.counts = []account.Counts{{Runs: 1, SelfTests: limit - 1, Acceptances: 0}}
	below.node.selfTestRefused = true

	admitted := below.admitted(t, below.request(below.a, below.b))
	require.Equal(t, transfer.SelfTestReasonSelfTestLimit, admitted.Refused)
	require.Nil(t, admitted.Attempt)
	require.Equal(t, []string{"TakeSelfTest"}, below.node.writes())
	require.Empty(t, below.node.events)
}

// A live self-test of the account at the key epoch stands in the request's
// way: it is reported, and nothing is locked or stored.
func TestALiveSelfTestOfTheKeyEpochIsReported(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	live := scene.selfTestRow(t, ids.AttemptID(uuid.New()), scene.run.AttemptID,
		account.AttemptStateRunning, scene.a, scene.n)
	scene.node.runs[live.AttemptID] = live

	require.Same(t, live, scene.judged(t, scene.request(scene.a, scene.b)).Live)

	admitted := scene.admitted(t, scene.request(scene.a, scene.b))
	require.Same(t, live, admitted.Live)
	require.Empty(t, scene.node.locks())
	require.Empty(t, scene.node.writes())
}

// The rules of the frame alone refuse before anything is read: no deadline,
// a quorum not strictly ascending, a challenge too long, one that names
// another attempt, and one that names no change's key epoch. A challenge of
// another key than the share's is refused once the run is found, and a
// deadline that has passed, capped by the run manifest's expiry, is expired.
func TestTheFrameAndChallengeRulesRefuse(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	valid := func() transfer.SelfTestRequest { return scene.request(scene.a, scene.b) }

	//nolint:exhaustive // the reasons of the frame, the challenge and the deadline; the others have their own cases.
	cases := map[transfer.SelfTestReason][]func(request *transfer.SelfTestRequest){
		transfer.SelfTestReasonDeadlineMissing: {func(request *transfer.SelfTestRequest) {
			request.DeadlineUnixMs = 0
		}},
		transfer.SelfTestReasonQuorumNotAscending: {func(request *transfer.SelfTestRequest) {
			request.Quorum = []ids.SignerID{request.Quorum[1], request.Quorum[0]}
		}},
		transfer.SelfTestReasonChallengeInvalid: {
			func(request *transfer.SelfTestRequest) {
				request.Challenge = append(slices.Clone(request.Challenge), make([]byte, 1024)...)
			},
			func(request *transfer.SelfTestRequest) {
				request.Challenge = scene.challenge(ids.AttemptID(uuid.New())).Canonical()
			},
			func(request *transfer.SelfTestRequest) {
				challenge := scene.challenge(request.AttemptID)
				challenge.KeyEpoch = 0
				request.Challenge = challenge.Canonical()
			},
			func(request *transfer.SelfTestRequest) {
				challenge := scene.challenge(request.AttemptID)
				other, err := secp256k1.GeneratePrivateKey()
				require.NoError(t, err)
				challenge.PublicKey = other.PubKey().SerializeUncompressed()
				request.Challenge = challenge.Canonical()
			},
		},
		transfer.SelfTestReasonExpired: {func(request *transfer.SelfTestRequest) {
			request.DeadlineUnixMs = time.Now().Add(-time.Second).UnixMilli()
		}},
	}

	for reason, changes := range cases {
		for _, change := range changes {
			request := valid()
			change(&request)
			require.Equal(t, reason, scene.judged(t, request).Refused)
		}
	}

	require.Empty(t, scene.node.writes())
}

// The self-test's deadline is the frame's, capped by the run manifest's
// expiry: a later deadline does not carry it past the manifest.
func TestTheSelfTestDeadlineIsCappedByTheRunsManifest(t *testing.T) {
	t.Parallel()

	scene := newSelfTestScene(t)
	request := scene.request(scene.a, scene.b)
	request.DeadlineUnixMs = scene.manifest.ExpiresAtUnixMs + time.Hour.Milliseconds()

	admitted := scene.admitted(t, request)
	require.NotNil(t, admitted.Attempt)
	require.Equal(t, scene.manifest.ExpiresAtUnixMs, admitted.Attempt.ExpiresAt.UnixMilli())
}
