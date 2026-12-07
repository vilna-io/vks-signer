package accountservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// A restart has no native MPC state. Every locally non-terminal attempt is
// marked lost and every pending share is quarantined, in one transaction,
// before this signer answers anything.
func TestReconcileMarksLiveAttemptsLostAndQuarantinesPendingMaterial(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	pending := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStatePending)
	running := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	for _, attemptID := range []ids.AttemptID{pending, running} {
		after, _, err := live.ceremonies.Attempt(t.Context(), attemptID)
		require.NoError(t, err)
		require.Equal(t, account.AttemptStateNativeStateLost, after.State,
			"a live attempt survived the restart")
		require.True(t, after.StartedAt.Valid, "a lost attempt has no start instant the schema requires")
		require.True(t, after.EndedAt.Valid)
		require.Equal(t, account.ReasonNativeStateLost, after.ErrorCode.Val)
	}

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State,
		"uncertain material survived the restart as PENDING")

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateQuarantined, epoch.State,
		"the epoch of quarantined material was left live")
}

// An attempt that already recorded its outcome is not rewritten by the
// restart: attempts are monotonic-terminal.
func TestReconcileLeavesTerminalAttemptsAlone(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	done := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStatePending)
	require.NoError(t, live.ceremonies.Begin(t.Context(), done))
	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: done,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   nil,
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeDKGAttestationEmitted,
	})
	require.NoError(t, err)

	before, _, err := live.ceremonies.Attempt(t.Context(), done)
	require.NoError(t, err)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	after, _, err := live.ceremonies.Attempt(t.Context(), done)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, after.State)
	require.Equal(t, before.ResponseBytes, after.ResponseBytes,
		"a committed attestation was rewritten by the restart repair")
}

// The shutdown step quarantines uncommitted material without touching the
// attempts, which the step before it owns.
func TestQuarantinePendingMaterialLeavesAttemptsAlone(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	running := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.QuarantinePendingMaterial(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State)

	attempt, _, err := live.ceremonies.Attempt(t.Context(), running)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, attempt.State,
		"the material quarantine moved an attempt the abort step owns")
}

// A share committed in ONE transaction with its own SUCCEEDED DKG attestation
// is committed, not uncertain: a restart between the key generation and the
// certificate must leave it activatable. The alternative bricks
// the account on any ordinary stop and start, permanently.
func TestAnAttestedShareSurvivesARestart(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	id := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: id,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   live.material(seeded, account.MaterialStatePending),
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeDKGAttestationEmitted,
	})
	require.NoError(t, err)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))
	require.NoError(t, live.ceremonies.QuarantinePendingMaterial(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStatePending, material.State,
		"a committed post-DKG share was quarantined by an ordinary restart")

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateAttested, epoch.State, "the epoch of a committed share was quarantined")
}

// And a share whose key generation never finished IS uncertain, so it is
// quarantined with its epoch — the case the sweep exists for.
func TestAShareWhoseKeyGenerationNeverFinishedIsQuarantined(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State)

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateQuarantined, epoch.State)
}
