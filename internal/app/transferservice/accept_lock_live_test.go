package transferservice_test

import (
	"context"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// lockRounds is how often the acceptance's unit is raced against the other
// units of its vault.
const lockRounds = 50

// The acceptance's unit takes the vault row first, as every unit of a
// transfer does. Held after its vault lock until the admission's unit of
// the same try, a self-test adoption of it and the abort of another try of
// the vault all wait on it, every one of them finishes, time after time,
// and none is chosen as a deadlock victim.
func TestTheAcceptanceAndTheUnitsOfItsTryAllFinish(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	made.recordBase(t, party)

	original := made.storedAcceptanceOf(t, party)

	for round := range lockRounds {
		made.resetRound(t, party, original)
		made.lockRound(t, party, round)
	}
}

// resetRound puts party back where the acceptance and the self-test
// adoption of a round each reach their unit: the acceptance row at its
// original mark without a count of acceptances, and the try without
// self-tests or a count.
func (a accepting) resetRound(t *testing.T, party *transfertest.Party, original *account.Acceptance) {
	t.Helper()

	accountID := a.world.Account.ID.UUID()

	_, err := party.Database.Owner.Exec(t.Context(), `UPDATE account_acceptances
		SET key_epoch = $2, certificate_hash = $3, acceptance_bytes = $4, acceptance_hash = $5, accepted_at = $6
		WHERE account_id = $1`, accountID, int64(original.KeyEpoch), original.CertificateHash, original.Bytes,
		original.Hash, original.AcceptedAt)
	require.NoError(t, err)

	for _, statement := range []string{
		"DELETE FROM transfer_self_tests WHERE account_id = $1",
		"DELETE FROM transfer_self_test_counts WHERE account_id = $1",
		"DELETE FROM account_acceptance_counts WHERE account_id = $1",
	} {
		_, err = party.Database.Owner.Exec(t.Context(), statement, accountID)
		require.NoError(t, err)
	}
}

// lockRound is one round: the acceptance's unit, held after its vault lock
// while the three other units are started and seen waiting on a lock.
func (a accepting) lockRound(t *testing.T, party *transfertest.Party, round int) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	other := a.otherTry(t, party)
	request := a.selfTestRequest(t, party)
	adoptions := selfTestsOf(t, party, selfTestSeams{})
	transfers := a.world.Transfers(t, party)
	units := make(chan error, 3)

	start := func() {
		go func() {
			outcome, err := transfers.AdmitManifest(ctx,
				a.world.Admission(a.restoration.Manifest, a.restoration.AttemptID))
			if err == nil && outcome.KeyAttestation == nil {
				err = errUnexpectedOutcome
			}

			units <- err
		}()
		go func() {
			admitted, err := adoptions.Admit(ctx, request)
			if err == nil && admitted.Attempt == nil {
				err = errUnexpectedOutcome
			}

			units <- err
		}()
		go func() {
			units <- transfers.Abort(ctx, pairing.CeremonyAbort{
				AttemptID: other.AttemptID, AccountID: other.AccountID, AccountManifestHash: other.ManifestHash,
			})
		}()
	}

	waited := false
	stepped := &steppedVaults{VaultLocker: postgres.NewVaultRepo(party.Worker), call: 1, held: true}
	stepped.at = func(ctx context.Context) bool {
		start()

		waited = awaitLockWaiters(ctx, party, 3)

		return waited
	}

	params := a.world.TransfersParams(t, party)
	params.Vaults = stepped
	outcome, err := transfertest.Compose(t, params).AcceptDraft(ctx, a.world.Account.ID, draftFrame(a.draft))
	require.NoError(t, err, "round %d: the acceptance did not finish", round)
	requireAccepted(t, outcome, a.draft, party)
	require.True(t, waited, "round %d: the other units never all waited on the acceptance's locks", round)

	for range 3 {
		unitErr := <-units
		if unitErr != nil {
			require.NotContains(t, unitErr.Error(), "40P01", "round %d: a unit was chosen as a deadlock victim", round)
		}

		require.NoError(t, unitErr, "round %d: a unit of the vault did not finish", round)
	}

	require.Zero(t, count(t, party, "SELECT count(*) FROM transfer_tries WHERE account_id = $1",
		other.AccountID.UUID()), "round %d: the abort left the other try", round)
}

// otherTry stores, on party, a try of another account in the world's vault
// for an abort to delete.
func (a accepting) otherTry(t *testing.T, party *transfertest.Party) transfer.Try {
	t.Helper()

	now := time.Now().UTC()
	try := transfer.Try{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), KeyEpoch: 1, VaultID: a.world.VaultID(),
		AttemptID: newAttemptID(), Manifest: []byte("another try's manifest"),
		ManifestHash: "sha256:" + hexOf("a"), TargetHash: a.world.Current.Hash(),
		BaseCertificateHash: "sha256:" + hexOf("b"), BaseKeyEpoch: 0, Role: transfer.RoleNew,
		OwnSeat: a.world.SeatOf(t, party), ExpiresAt: now.Add(time.Hour), AdmittedAt: now,
		Attestation: nil, KeyAttestation: nil,
	}

	require.NoError(t, postgres.NewManager(party.Owner).DoOutermost(t.Context(), func(ctx context.Context) error {
		stored, err := postgres.NewTransferRepo(party.Owner).PutTry(ctx, try)
		if err == nil && !stored {
			err = errUnexpectedOutcome
		}

		return err
	}))

	return try
}

// selfTestRequest is a fresh request for a self-test of the try by a
// minimal quorum that contains party.
func (a accepting) selfTestRequest(t *testing.T, party *transfertest.Party) transferservice.SelfTestRequest {
	t.Helper()

	quorums, err := a.world.Current.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	index := slices.IndexFunc(quorums, func(quorum accessrule.Quorum) bool {
		return slices.Contains(quorum, party.ID.UUID())
	})
	require.GreaterOrEqual(t, index, 0, "no minimal quorum contains party %s", party.ID)

	members := make([]ids.SignerID, 0, len(quorums[index]))
	for _, member := range quorums[index] {
		members = append(members, ids.SignerID(member))
	}

	nonce := make([]byte, challengeNonceLen)
	_, err = rand.Read(nonce)
	require.NoError(t, err)

	attemptID := newAttemptID()
	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: a.world.Account.ID.UUID(),
		AccountManifestHash: a.restoration.Manifest.Hash(), KeyEpoch: a.restoration.Manifest.KeyEpoch,
		AttemptID: attemptID.UUID(), PublicKey: a.world.Account.Certificate.PublicKey, Nonce: nonce,
	}

	return transferservice.SelfTestRequest{
		AttemptID: attemptID, Challenge: challenge.Canonical(), Quorum: members,
		DeadlineUnixMs: time.Now().Add(2 * time.Minute).UnixMilli(),
	}
}

// awaitLockWaiters waits until waiters backends of party's database wait on a
// lock, and reports whether they did before ctx ended.
func awaitLockWaiters(ctx context.Context, party *transfertest.Party, waiters int) bool {
	for {
		var waiting int

		err := party.Database.Owner.QueryRow(ctx, `SELECT count(DISTINCT l.pid)
			FROM pg_locks AS l JOIN pg_stat_activity AS a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = current_database()`).Scan(&waiting)
		if err == nil && waiting >= waiters {
			return true
		}

		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
}

// The acceptance's unit takes the vault row before anything of its try:
// while another transaction holds the vault row, the acceptance waits on it
// and stores nothing, and once the row is released it stores.
func TestTheAcceptanceWaitsForTheVaultBeforeItsTry(t *testing.T) {
	t.Parallel()

	made := newAccepting(t, transfertest.LayoutTwo)
	party := made.kept
	made.recordBase(t, party)

	holder, err := party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	t.Cleanup(func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) })

	_, err = holder.Exec(t.Context(), "SELECT 1 FROM vaults WHERE vault_id = $1 FOR UPDATE",
		made.world.VaultID().UUID())
	require.NoError(t, err)

	accepted := make(chan transfer.Outcome, 1)
	failed := make(chan error, 1)

	go func() {
		outcome, acceptErr := made.world.Transfers(t, party).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		if acceptErr != nil {
			failed <- acceptErr

			return
		}

		accepted <- outcome
	}()

	pgtest.AwaitRowLockWaiters(t, party.Database, 1, 30*time.Second, "the acceptance never waited on the vault row")
	require.Zero(t, made.storedAcceptanceOf(t, party).KeyEpoch, "the acceptance stored before it held the vault row")

	require.NoError(t, holder.Rollback(t.Context()))

	select {
	case outcome := <-accepted:
		requireAccepted(t, outcome, made.draft, party)
	case acceptErr := <-failed:
		require.NoError(t, acceptErr)
	case <-time.After(30 * time.Second):
		require.Fail(t, "the acceptance did not finish once the vault row was released")
	}

	require.Equal(t, made.draft.KeyEpoch, made.storedAcceptanceOf(t, party).KeyEpoch)
}
