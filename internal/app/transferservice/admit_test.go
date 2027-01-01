package transferservice_test

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// stayerWrites are the admission's writes in the order the unit makes them
// for a holder that stays; a new holder writes its row of the account before
// the epoch row.
func stayerWrites() []string {
	return []string{"TakeRun", "EndLiveChange", "DeletePending", "Prepare", "Insert"}
}

// A stayer's admission locks the vault row and the account row, judges again
// and writes the run, in that order, with nothing else.
func TestAnAdmittedRunIsWrittenUnderTheLocks(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.held = scene.activeAccount(t)
	frame := scene.frame()

	admitted, err := node.service().AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	require.Equal(t, transfer.OutcomeAdmitted, admitted.Decision.Outcome)
	require.Equal(t, transfer.RoleStays, admitted.Decision.Role)
	require.Nil(t, admitted.Replaced)
	require.Equal(t, []string{"lock vault", "lock account"}, node.locks())
	require.Equal(t, stayerWrites(), node.writes())
	require.Equal(t, "audit ceremony_started", node.calls[len(node.calls)-1], "the run was not recorded last")
	require.Equal(t, []recordedEvent{{subject: audit.AccountSubject(scene.accountID),
		eventType: audit.EventTypeCeremonyStarted, payloadHash: transfer.ChangeRequestHash(frame)}}, node.events)

	require.NotNil(t, admitted.Run)
	require.Equal(t, frame.AttemptID, admitted.Run.AttemptID)
	require.Equal(t, account.AttemptKindChange, admitted.Run.Kind)
	require.Equal(t, account.AttemptStatePending, admitted.Run.State)
	require.Equal(t, int64(1), admitted.Run.KeyEpoch)
	require.Equal(t, transfer.ChangeRequestHash(frame), admitted.Run.RequestHash)
	require.Equal(t, frame.DeadlineUnixMs, admitted.Run.ExpiresAt.UnixMilli())

	// What the run runs under: the manifest and T as the stored request
	// holds them, the base and both versions as the locked judgement read
	// them.
	require.NotNil(t, admitted.Inputs)
	require.Equal(t, frame.Decoded.Hash(), admitted.Inputs.Manifest.Hash())
	require.Equal(t, frame.Quorum, admitted.Inputs.Quorum)
	require.Equal(t, scene.certificate.Hash(), admitted.Inputs.Base.Hash())
	require.Equal(t, scene.base.Hash(), admitted.Inputs.OldVersion.Hash())
	require.Equal(t, scene.current.Hash(), admitted.Inputs.NewVersion.Hash())
}

// A refusal at the first read takes no lock and writes nothing, not a count
// either.
func TestARefusalWritesNothing(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	delete(node.certificates, 0)

	admitted, err := node.service().AdmitChange(t.Context(), scene.frame())
	require.NoError(t, err)

	require.Equal(t, transfer.OutcomeRefused, admitted.Decision.Outcome)
	require.Equal(t, transfer.ReasonBaseNotYet, admitted.Decision.Reason)
	require.Nil(t, admitted.Run)
	require.Empty(t, node.locks())
	require.Empty(t, node.writes())
	require.Empty(t, node.events, "a refusal was recorded on the chain")
}

// A frame of the node's run of the same request is answered from that run,
// whatever the node's state came to since, and nothing is written.
func TestARepeatReturnsTheStoredRun(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	frame := scene.frame()
	stored := storedRun(t, frame)
	node.runs[frame.AttemptID] = stored
	delete(node.shares, 0)

	admitted, err := node.service().AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	require.Equal(t, transfer.OutcomeRepeat, admitted.Decision.Outcome)
	require.Same(t, stored, admitted.Run)
	require.Empty(t, node.locks())
	require.Empty(t, node.writes())
}

// The judgement under the locks is the answer: a run count spent between the
// two reads refuses the frame, and nothing is written.
func TestTheJudgementUnderTheLocksAnswers(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.counts = []account.Counts{{Runs: 0}, {Runs: account.MaxRunsPerCount}}

	admitted, err := node.service().AdmitChange(t.Context(), scene.frame())
	require.NoError(t, err)

	require.Equal(t, transfer.OutcomeRefused, admitted.Decision.Outcome)
	require.Equal(t, transfer.ReasonRunLimit, admitted.Decision.Reason)
	require.Equal(t, []string{"lock vault", "lock account"}, node.locks())
	require.Empty(t, node.writes())
}

// A count at its limit when the unit takes its run refuses the frame as the
// judgement would, and the unit writes nothing after it.
func TestACountAtItsLimitAtTheTakeRefuses(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.refused = true

	admitted, err := node.service().AdmitChange(t.Context(), scene.frame())
	require.NoError(t, err)

	require.Equal(t, transfer.ReasonRunLimit, admitted.Decision.Reason)
	require.Equal(t, []string{"TakeRun"}, node.writes())
}

// A new run ends the account's live run and names it.
func TestANewRunEndsTheLiveRunAndNamesIt(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	earlier := storedRun(t, scene.frame())
	node.runs[earlier.AttemptID] = earlier
	node.liveRun = &earlier.AttemptID
	frame := scene.frame()

	admitted, err := node.service().AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	require.True(t, admitted.Decision.Admitted())
	require.NotNil(t, admitted.Replaced)
	require.Equal(t, earlier.AttemptID, *admitted.Replaced)

	// The replaced run's end is recorded as every other end of a run is,
	// before the new run's start, as the last writes of the unit.
	subject := audit.AccountSubject(scene.accountID)
	require.Equal(t, []recordedEvent{
		{subject: subject, eventType: audit.EventTypeCeremonyFailed, payloadHash: earlier.RequestHash},
		{subject: subject, eventType: audit.EventTypeCeremonyStarted, payloadHash: transfer.ChangeRequestHash(frame)},
	}, node.events)
	require.Equal(t, []string{"audit ceremony_failed", "audit ceremony_started"}, node.calls[len(node.calls)-2:])
}

// A node new to the account also locks the settings row, between the vault
// row and the account row, and stores its provisioning row of the account
// before the epoch row.
func TestANewHolderLocksTheSettingsAndHoldsTheAccount(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.self = identityOf(scene.n)
	delete(node.shares, 0)

	admitted, err := node.service().AdmitChange(t.Context(), scene.frame())
	require.NoError(t, err)

	require.Equal(t, transfer.RoleNew, admitted.Decision.Role)
	require.Equal(t, []string{"lock vault", "lock settings", "lock account"}, node.locks())
	require.Equal(t, []string{"TakeRun", "EndLiveChange", "DeletePending", "InsertMoving", "Prepare", "Insert"},
		node.writes())
	require.Equal(t, account.StateProvisioning, node.held.State)
	require.Equal(t, int64(1), node.held.KeyEpoch)
}

// A new holder that holds the provisioning row of an earlier run moves the
// row onto this one.
func TestANewHolderMovesItsProvisioningRow(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.self = identityOf(scene.n)
	delete(node.shares, 0)

	earlier, err := account.NewMoving(scene.manifest(3, scene.current.Hash()), scene.certificate, scene.now)
	require.NoError(t, err)

	node.held = earlier

	admitted, err := node.service().AdmitChange(t.Context(), atKeyEpoch(scene.frame(), 4))
	require.NoError(t, err)

	require.True(t, admitted.Decision.Admitted())
	require.Equal(t, []string{"TakeRun", "EndLiveChange", "DeletePending", "MoveProvisioning", "Prepare", "Insert"},
		node.writes())
	require.Equal(t, int64(4), node.held.KeyEpoch)
}

// The proofs are verified only once every rule before the proof rule passed:
// a frame an earlier rule refuses is answered by that rule, and its proofs
// are never read, here under a record whose keys would not read.
func TestProofsAreNotVerifiedWhenAnEarlierRuleRefuses(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.memory.Chain[1].Entry = nil
	delete(node.shares, 0)

	frame := scene.frame()
	frame.Proofs = []pairing.SignedArtifact{scene.proof(t, scene.b)}

	admitted, err := node.service().AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	require.Equal(t, transfer.ReasonNoShare, admitted.Decision.Reason)
	require.Empty(t, node.writes())
}

// A record of the version whose keys the node cannot read is the node's own
// failure, never a refusal of the frame, and nothing is written.
func TestAFailureToReadTheVersionsKeysIsTheNodesError(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.memory.Chain[1].Entry = nil

	frame := scene.frame()
	frame.Proofs = []pairing.SignedArtifact{scene.proof(t, scene.b)}

	_, err := node.service().AdmitChange(t.Context(), frame)
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Empty(t, node.writes())
}

// A repeat is answered from its run before any proof is judged: a proof that
// would not verify does not refuse it.
func TestAnInvalidProofOnARepeatDoesNotRefuseIt(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	frame := scene.frame()
	frame.Proofs = []pairing.SignedArtifact{{Canonical: []byte("not a proof"), IdentitySignature: []byte("none")}}
	node.runs[frame.AttemptID] = storedRun(t, frame)

	admitted, err := node.service().AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	require.Equal(t, transfer.OutcomeRepeat, admitted.Decision.Outcome)
}

// A proof verified under the node's record of the version counts: another
// holder's acceptance at key epoch 5 raises the floor, so key epoch 1 is
// refused and key epoch 6 admitted. A forged proof, one of another account
// and one of a signer the version does not seat refuse the frame.
func TestProofsAreVerifiedUnderTheNodesRecordOfTheVersion(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)

	judge := func(t *testing.T, frame transfer.ChangeFrame) transfer.ChangeDecision {
		t.Helper()

		node := newStore(scene)

		admitted, err := node.service().AdmitChange(t.Context(), frame)
		require.NoError(t, err)

		return admitted.Decision
	}

	proven := scene.frame()
	proven.Proofs = []pairing.SignedArtifact{scene.proof(t, scene.b)}
	require.Equal(t, transfer.ReasonEpochRefused, judge(t, proven).Reason)

	later := atKeyEpoch(scene.frame(), 6)
	later.Proofs = proven.Proofs
	require.True(t, judge(t, later).Admitted())

	forged := scene.proof(t, scene.b)
	forged.IdentitySignature = scene.proof(t, scene.a).IdentitySignature

	other := scene
	other.accountID = ids.AccountID(uuid.New())

	for name, proof := range map[string]pairing.SignedArtifact{
		"forged":             forged,
		"of another account": other.proof(t, scene.b),
		"of no participant":  scene.proof(t, scene.c),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			frame := atKeyEpoch(scene.frame(), 6)
			frame.Proofs = []pairing.SignedArtifact{proof}
			require.Equal(t, transfer.ReasonProofInvalid, judge(t, frame).Reason)
		})
	}
}

// storedRun is the node's run of frame's own request.
func storedRun(t *testing.T, frame transfer.ChangeFrame) *account.Attempt {
	t.Helper()

	run, err := account.NewAttempt(account.AttemptParams{
		AttemptID: frame.AttemptID, AccountID: frame.AccountID, KeyEpoch: int64(frame.KeyEpoch),
		Kind: account.AttemptKindChange, RequestBytes: transfer.ChangeRequest(frame),
		RequestHash: transfer.ChangeRequestHash(frame),
	}, time.Now().UTC())
	require.NoError(t, err)

	return run
}

// A judgement under the locks that admits the node in another role than the
// one the locks were taken for ends the unit with nothing written: a node
// judged new at the first read, and so holding the settings row, that the
// locked read finds seated in the base's version.
func TestARoleThatMovedUnderTheLocksWritesNothing(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	node.self = identityOf(scene.n)

	seated := scene.memory
	seated.Chain = slices.Clone(scene.memory.Chain)
	seated.Chain[0].Manifest = scene.version(0, "", map[string]holder{
		artifacts.NewSeat(uuid.New()): scene.a, artifacts.NewSeat(uuid.New()): scene.b,
		artifacts.NewSeat(uuid.New()): scene.c, artifacts.NewSeat(uuid.New()): scene.n,
	})
	node.memories = []vault.Memory{scene.memory, seated}

	_, err := node.service().AdmitChange(t.Context(), scene.frame())
	require.ErrorContains(t, err, "the node's role in the change moved")

	require.Equal(t, []string{"lock vault", "lock settings", "lock account"}, node.locks())
	require.Empty(t, node.writes())
}
