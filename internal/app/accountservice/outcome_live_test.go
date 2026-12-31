package accountservice_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// An activation self-test's response carries the designated result party's
// quorum signature ALONGSIDE the attestation pair. A store that kept only the
// pair would answer a reannouncement with a frame that is neither the bytes
// nor the shape of the first one.
func TestAnActivationResponseReplaysByteForByteIncludingItsQuorumSignature(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	id := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)

	first := artifact.Response{
		Canonical:         []byte("the activation attestation"),
		IdentitySignature: []byte("the identity signature"),
		QuorumSignature:   []byte("the quorum signature"),
	}

	committed, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: id, Response: first, Material: nil,
		EpochState: account.EpochStateAttested, AuditEvent: audit.EventTypeActivationSigned,
	})
	require.NoError(t, err)

	replay, _, err := live.ceremonies.Attempt(t.Context(), id)
	require.NoError(t, err)

	require.Equal(t, committed.ResponseBytes, replay.ResponseBytes,
		"the reannounced response is not the bytes the first one committed")

	decoded, err := artifact.DecodeResponse(replay.ResponseBytes)
	require.NoError(t, err)
	require.Equal(t, first, decoded, "the stored response lost a half of the first answer")
}

// Two terminal conditions racing for one attempt: the first records its reason
// and the second is told, from inside the transaction that took the row's
// lock, that there was nothing left to record.
//
// The report is what keeps one attempt to one attempt-terminal frame. A caller
// that read the row and then wrote would still have a window between the two,
// and would answer the Hub with a reason the row does not hold.
func TestFailingAnAlreadyTerminalAttemptRecordsNothingAndSaysSo(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	id := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	first, err := live.ceremonies.Fail(
		t.Context(), id, account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost)
	require.NoError(t, err)
	require.True(t, first, "the first terminal condition did not record its own transition")

	events := live.auditEvents(t)

	second, err := live.ceremonies.Fail(t.Context(), id, account.AttemptStateFailed, "INVALID_ENVELOPE")
	require.NoError(t, err)
	require.False(t, second, "the second terminal condition claimed it recorded the attempt")

	stored, _, err := live.ceremonies.Attempt(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateNativeStateLost, stored.State)
	require.Equal(
		t,
		account.AttemptFailureNativeStateLost.String(),
		stored.ErrorCode.Val,
		"the loser overwrote the winner",
	)
	require.Equal(t, events, live.auditEvents(t), "the loser appended an audit event of its own")
}

// The two ports that end an attempt answer an UNKNOWN identifier the same
// way: an error, never the "somebody else recorded it" report.
//
// The bool they return is a race outcome, and a caller reading it acts on the
// belief that a row exists and somebody else moved it. An identifier nothing
// was ever adopted under is a different fact — the Hub naming work this signer
// does not have — and answering it with false would let that pass silently
// through a path built to notice exactly one thing.
func TestFailingAnAttemptThisSignerNeverAdoptedIsAnError(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	stranger := ids.AttemptID(uuid.Must(uuid.NewV7()))

	recorded, err := live.ceremonies.Fail(
		t.Context(), stranger, account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost)
	require.ErrorIs(t, err, account.ErrAttemptNotFound,
		"an attempt identifier this signer never adopted was reported as somebody else's write")
	require.False(t, recorded)
}

func TestRecordOutcomeRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	attemptID := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	_, err := closeLiveService(live).Close(
		t.Context(), seeded.accountID, seeded.manifest.Hash())
	require.NoError(t, err)

	committed, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: attemptID,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   live.material(seeded, account.MaterialStatePending),
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeKeyAttestationEmitted,
	})
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateFailed, committed.State)
	require.Equal(t, account.AttemptFailureSuperseded.String(), committed.ErrorCode.Val)
	require.Empty(t, committed.ResponseBytes)

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Nil(t, material, "a late outcome persisted material")

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateFailed, epoch.State)
	require.Equal(t, account.ReasonAccountClosed, epoch.FailureCode.Val)
}
