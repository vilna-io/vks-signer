package announcementresponder_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
)

// abort_test.go pins Worker.Abort (relayplane.go): the signer side of the
// Hub's CeremonyAbort frame. What matters here is not the wire -- that is
// mapping_test.go's TestEveryInboundClassIsMapped and
// TestEveryFrameRoundTrips/CeremonyAbort in the hubclient package -- but
// what the worker does with a decoded frame against the binding it actually
// holds for the named attempt: end the run under its own reason when the
// binding matches, and refuse to touch it otherwise.

// openAbortTestAttempt opens one live attempt under the given binding and
// arranges for its release at test end.
func openAbortTestAttempt(t *testing.T, h *harness, binding mpc.AttemptBinding) {
	t.Helper()

	// Permit registration; these cases exercise abort handling, not row admission.
	h.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	opened, err := h.relay.Open(t.Context(), binding, pairing.Roster{}, ids.SignerID(uuid.New()))
	require.NoError(t, err)
	t.Cleanup(opened.Release)
}

// abortTestBinding is one live attempt's binding, with a manifest hash of the
// canonical shape: nothing in Worker.Abort reads its bytes for meaning, but a
// realistic value keeps the fixture honest.
func abortTestBinding(attemptID ids.AttemptID) mpc.AttemptBinding {
	return mpc.AttemptBinding{
		AttemptID:           attemptID,
		AccountID:           ids.AccountID(uuid.New()),
		AccountManifestHash: "sha256:" + strings.Repeat("a", 64),
		KeyEpoch:            0,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}
}

// TestCeremonyAbortEndsTheRunUnderTheNodesOwnReason is the deliverable's
// happy path: a CeremonyAbort naming the binding this process actually holds
// ends the live run and records ReasonHubAborted, the local reason no field
// on the frame supplied.
func TestCeremonyAbortEndsTheRunUnderTheNodesOwnReason(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	failed := h.fail(t, true, nil)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attempt,
		AccountID:           binding.AccountID,
		AccountManifestHash: binding.AccountManifestHash,
	}))

	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateFailed, row.state)
	require.Equal(t, account.ReasonHubAborted, row.code)

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.False(t, live, "the run outlived the abort that ended it")
}

// TestCeremonyAbortForAnotherAccountIsIgnored is the mismatch hostile case:
// the Hub is untrusted, and an abort whose account_id or
// account_manifest_hash does not match the binding this process holds for
// the named attempt must not end anything. The run stays alive, no Fail call
// is ever made (armed with nothing: an unexpected call fails the test by
// name), and the mismatch is recorded as a security event under the account
// THIS process actually holds -- not the one the frame claimed.
func TestCeremonyAbortForAnotherAccountIsIgnored(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	bogusAccount := ids.AccountID(uuid.New())
	require.NotEqual(t, binding.AccountID, bogusAccount)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attempt,
		AccountID:           bogusAccount,
		AccountManifestHash: binding.AccountManifestHash,
	}))

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live, "a mismatched abort ended a run it had no binding for")

	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, h.evidence.recorded)
	require.Equal(t, []audit.Subject{audit.AccountSubject(binding.AccountID)}, h.evidence.subjects,
		"the mismatch was recorded under the account this process actually holds, not the frame's claim")
	require.Equal(t, []string{binding.AccountManifestHash}, h.evidence.hashes,
		"the audit hash must use the local binding, never a string supplied by the Hub")
}

// TestCeremonyAbortWithTheWrongManifestHashIsIgnored is the other mismatch
// axis: the account_id may agree while the manifest hash does not, and that
// is refused exactly the same way. Two independent checks, not one
// comparison of a combined key -- a decoder that only compared the account
// would pass this case and still be wrong.
func TestCeremonyAbortWithTheWrongManifestHashIsIgnored(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attempt,
		AccountID:           binding.AccountID,
		AccountManifestHash: "sha256:" + strings.Repeat("b", 64),
	}))

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live, "an abort naming the wrong manifest hash ended a run it had no binding for")
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, h.evidence.recorded)
	require.Equal(t, []string{binding.AccountManifestHash}, h.evidence.hashes,
		"the audit hash must be this process's own binding, never the wrong one the frame carried")
}

// Malformed peer hashes must not suppress mismatch evidence. Audit validators
// reject malformed hashes, so record this signer's stored binding rather than
// copying an untrusted hash into the audit event.
func TestCeremonyAbortWithAMalformedManifestHashStillRecordsEvidence(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attempt,
		AccountID:           binding.AccountID,
		AccountManifestHash: "not a hash at all",
	}))

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, h.evidence.recorded,
		"a malformed hash on the frame must not suppress the audit record")
	require.Equal(t, []string{binding.AccountManifestHash}, h.evidence.hashes)
}

// Deduplicate mismatch evidence per attempt, not per attacker-controlled claim.
// Vary both forged account and manifest values while requiring one audit record.
func TestARepeatedMismatchedAbortRecordsEvidenceOnlyOnce(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	const flood = 25
	for i := range flood {
		require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
			AttemptID:           attempt,
			AccountID:           ids.AccountID(uuid.New()),
			AccountManifestHash: fmt.Sprintf("sha256:%064x", i+1),
		}))
	}

	require.Equal(
		t,
		[]audit.EventType{audit.EventTypeMismatchDetected},
		h.evidence.recorded,
		"a flood of mismatched aborts, each claiming a different account and hash, must record the "+
			"evidence exactly once for the attempt, not zero and not %d times",
		flood,
	)

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live, "a flood of mismatched aborts must never end the run")
}

// TestCeremonyAbortIsIdempotent is the repeat hostile case: a second abort
// for an attempt this process already ended changes nothing and does not
// fail. The registry no longer holds the attempt by the time the repeat
// arrives, so the second call never reaches Ceremonies.Fail at all -- which
// is exactly why only one Fail expectation is armed below.
func TestCeremonyAbortIsIdempotent(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	abort := pairing.CeremonyAbort{
		AttemptID: attempt, AccountID: binding.AccountID, AccountManifestHash: binding.AccountManifestHash,
	}

	failed := h.fail(t, true, nil)
	require.NoError(t, h.worker.Abort(t.Context(), abort))
	waittest.Within(t, failed, recordWait, "the failure was never recorded")

	require.NoError(t, h.worker.Abort(t.Context(), abort), "a repeated abort must not fail")

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.False(t, live)
}

// TestCeremonyAbortForAnUnknownAttemptIsANoOp is the unknown-attempt hostile
// case: an attempt id this process never opened, or one it opened and
// already released through some other path, earns silence -- no error, no
// evidence, no attempt at a database write.
func TestCeremonyAbortForAnUnknownAttemptIsANoOp(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attemptID(t),
		AccountID:           ids.AccountID(uuid.New()),
		AccountManifestHash: "sha256:" + strings.Repeat("c", 64),
	}))

	require.Empty(t, h.evidence.recorded, "an abort for an attempt this process never held recorded evidence")
}

// TestALateCeremonyAbortDoesNotOverwriteAnAlreadyRecordedReason is the fourth
// hostile case: the row can go terminal by a path other than this abort -- a
// native failure racing it on another strand -- between the moment the
// registry still called the attempt live and the moment this call's own
// write reaches the row. Ceremonies.Fail reports that race the same way it
// always does (recorded=false, no error; endAttempt in terminal.go), and
// Abort must read that as nothing left to say, not as a failure to retry or
// report.
func TestALateCeremonyAbortDoesNotOverwriteAnAlreadyRecordedReason(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	openAbortTestAttempt(t, h, binding)

	failed := h.fail(t, false, nil)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID:           attempt,
		AccountID:           binding.AccountID,
		AccountManifestHash: binding.AccountManifestHash,
	}))

	waittest.Within(t, failed, recordWait, "the failure was never recorded")

	_, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.False(t, live, "the registry still held an attempt Abort had already told to close")
}

// TestAnUnknownAbortCostsTheMPCStrandNoDatabaseWork pins the MPC strand's
// half of an abort in a build that takes part in transfers: an attempt the
// live registry does not hold -- a transfer try's attempt among them -- is
// answered from the registry alone. No store behind the worker is reached,
// the transfers included, however many such aborts arrive: a try's abort is
// the backup strand's to judge.
func TestAnUnknownAbortCostsTheMPCStrandNoDatabaseWork(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)

	for range 1000 {
		require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
			AttemptID:           attemptID(t),
			AccountID:           ids.AccountID(uuid.New()),
			AccountManifestHash: "sha256:" + strings.Repeat("d", 64),
		}))
	}

	require.Empty(t, h.evidence.recorded, "an abort of an attempt the registry does not hold recorded evidence")
	require.Empty(t, h.transfers.abortCalls(), "the MPC strand handed an abort to the transfers")
	require.Empty(t, h.transfers.calls(), "the MPC strand reached the transfer admission")
	h.ceremonies.AssertExpectations(t)
}
