//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package signer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The expiry sweeps only help if the running process calls them. This starts
// the real entrypoint against a real database holding undecided work whose
// window already closed, and expects the process itself -- with no decision
// and no repository call from the test -- to move it to expired, to leave the
// work still inside its window alone, and to keep sweeping afterwards.
func TestTheRunningSignerExpiresUndecidedWorkWhoseWindowClosed(t *testing.T) {
	database := pgtest.New(t, migrationsPath)
	now := time.Now().UTC()

	dueVault := seedVault(t, database, now.Add(-2*time.Hour), now.Add(-time.Hour))
	openVault := seedVault(t, database, now, now.Add(time.Hour))

	account := seedAccount(t, database, now)
	duePending := seedTransaction(t, database, account, "pending_decision", now.Add(-2*time.Hour), now.Add(-time.Hour))
	dueApproved := seedTransaction(t, database, account, "approved", now.Add(-2*time.Hour), now.Add(-time.Hour))
	openPending := seedTransaction(t, database, account, "pending_decision", now, now.Add(time.Hour))

	triesVault := seedVault(t, database, now, now.Add(24*time.Hour))
	dueTry := seedTry(t, database, triesVault, now.Add(-time.Minute))
	openTry := seedTry(t, database, triesVault, now.Add(time.Hour))

	t.Setenv("SIGNER_EXPIRY_SWEEP_INTERVAL", "100ms")

	running := startSigner(t, freshDataDir(t), roleDSN(t, database.DSN))

	for _, due := range []struct{ table, key, id string }{
		{"vaults", "vault_id", dueVault},
		{"transactions", "intent_id", duePending},
		{"transactions", "intent_id", dueApproved},
	} {
		awaitState(t, database, due.table, due.key, due.id, "expired")
	}

	require.Equal(t, "invited", stateOf(t, database, "vaults", "vault_id", openVault),
		"the sweep retired an invitation still inside its window")
	require.Equal(t, "pending_decision", stateOf(t, database, "transactions", "intent_id", openPending),
		"the sweep retired an intent still inside its window")

	require.Eventually(t, func() bool { return !holdsTry(t, database, dueTry) },
		processPatience, 50*time.Millisecond, "a transfer try outlived its manifest's window")
	require.Zero(t, answersOf(t, database, dueTry), "the answers of a swept try outlived it")
	require.True(t, holdsTry(t, database, openTry), "the sweep dropped a try still inside its window")
	require.Equal(t, 1, answersOf(t, database, openTry))

	// A window that closes while the process runs is retired by a later pass,
	// not only by the one at boot.
	later := seedVault(t, database, now.Add(-time.Hour), time.Now().UTC().Add(time.Second))

	require.Equal(t, "invited", stateOf(t, database, "vaults", "vault_id", later))
	awaitState(t, database, "vaults", "vault_id", later, "expired")

	require.NoError(t, running.wait(t))
}

func awaitState(t *testing.T, database *pgtest.Database, table, key, id, want string) {
	t.Helper()

	require.Eventually(t, func() bool { return stateOf(t, database, table, key, id) == want },
		processPatience, 50*time.Millisecond, "%s %s never became %s", table, id, want)
}

func stateOf(t *testing.T, database *pgtest.Database, table, key, id string) string {
	t.Helper()

	var state string

	require.NoError(t, database.Owner.QueryRow(context.WithoutCancel(t.Context()),
		"SELECT state FROM "+table+" WHERE "+key+" = $1", id).Scan(&state))

	return state
}

func seedVault(t *testing.T, database *pgtest.Database, received, expires time.Time) string {
	t.Helper()

	id := uuid.Must(uuid.NewV7())
	digest := sha256.Sum256(id[:])

	_, err := database.Owner.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical,
			received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		id, "sha256:"+hex.EncodeToString(digest[:]), []byte("manifest canonical"), received, expires)
	require.NoError(t, err)

	return id.String()
}

// seedTry stores a transfer try of a fresh account in the vault, its
// manifest window ending at expires, with one answer, and returns the
// account.
func seedTry(t *testing.T, database *pgtest.Database, vaultID string, expires time.Time) string {
	t.Helper()

	accountID, attemptID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	hash := "sha256:" + strings.Repeat("5", 64)

	_, err := database.Owner.Exec(t.Context(), `
		INSERT INTO transfer_tries (
			account_id, key_epoch, vault_id, attempt_id, manifest_canonical, manifest_hash,
			target_vault_hash, base_certificate_hash, base_key_epoch, role, own_seat,
			expires_at, admitted_at
		) VALUES ($1, 1, $2, $3, $4, $5, $5, $5, 0, 'new', 'seat-1', $6, $6)`,
		accountID, vaultID, attemptID, []byte("manifest canonical"), hash, expires)
	require.NoError(t, err)

	_, err = database.Owner.Exec(t.Context(), `
		INSERT INTO transfer_answers (
			account_id, key_epoch, attempt_id, seat, backup_hash, part_canonical, part_signature, stored_at
		) VALUES ($1, 1, $2, 'seat-2', $3, $4, $5, $6)`,
		accountID, attemptID, hash, []byte("part"), make([]byte, 64), expires)
	require.NoError(t, err)

	return accountID.String()
}

// holdsTry reports whether the node holds a try of the account.
func holdsTry(t *testing.T, database *pgtest.Database, accountID string) bool {
	t.Helper()

	var held bool

	require.NoError(t, database.Owner.QueryRow(context.WithoutCancel(t.Context()),
		"SELECT EXISTS (SELECT 1 FROM transfer_tries WHERE account_id = $1)", accountID).Scan(&held))

	return held
}

// answersOf counts the answers the node holds for tries of the account.
func answersOf(t *testing.T, database *pgtest.Database, accountID string) int {
	t.Helper()

	var count int

	require.NoError(t, database.Owner.QueryRow(context.WithoutCancel(t.Context()),
		"SELECT count(*) FROM transfer_answers WHERE account_id = $1", accountID).Scan(&count))

	return count
}

func seedAccount(t *testing.T, database *pgtest.Database, now time.Time) string {
	t.Helper()

	vaultID := seedVault(t, database, now, now.Add(24*time.Hour))
	accountID := uuid.Must(uuid.NewV7())

	tx, err := database.Owner.Begin(t.Context())
	require.NoError(t, err)

	_, err = tx.Exec(t.Context(), `
		INSERT INTO accounts (
			account_id, vault_id, address_format, chain_family, suite, key_epoch,
			state, manifest_canonical, account_manifest_hash, created_at, updated_at
		) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 0, 'provisioning', $3, $4, $5, $5)`,
		accountID, vaultID, []byte("manifest canonical"), strings.Repeat("a", 64), now)
	require.NoError(t, err)

	_, err = tx.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 0, 'preparing', $2, $2)`, accountID, now)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(t.Context()))

	return accountID.String()
}

func seedTransaction(
	t *testing.T, database *pgtest.Database, accountID, state string, received, expires time.Time,
) string {
	t.Helper()

	id := uuid.Must(uuid.NewV7())
	hash := "sha256:" + strings.Repeat("3", 64)

	if state == "approved" {
		_, err := database.Owner.Exec(t.Context(), `
			INSERT INTO transactions (
				intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes, intent_hash,
				view,
				decision, decision_source, decision_artifact_bytes, decision_artifact_hash, decided_at,
				received_at, expires_at, created_at, updated_at
			) VALUES ($1, $2, 0, 'transfer', 'eip155:11155111', 'approved', $3, $4,
				'{}'::jsonb, 'approved', 'manager', $5, $6, $7, $7, $8, $7, $7)`,
			id, accountID, []byte("exact intent"), hash, []byte("artifact"), "sha256:"+strings.Repeat("4", 64),
			received, expires)
		require.NoError(t, err)

		return id.String()
	}

	_, err := database.Owner.Exec(t.Context(), `
		INSERT INTO transactions (
			intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes, intent_hash,
			view, received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'transfer', 'eip155:11155111', $3, $4, $5,
			'{}'::jsonb, $6, $7, $6, $6)`,
		id, accountID, state, []byte("exact intent"), hash, received, expires)
	require.NoError(t, err)

	return id.String()
}
