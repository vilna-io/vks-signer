package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

// The statements the release before vault versions writes vaults with, as it
// ships them: the invitation's insert, the managers' decision and the
// deadline sweep.
const (
	previousVaultInsert = `INSERT INTO vaults (
    vault_id, vault_hash, state, manifest_canonical, received_at, expires_at, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT DO NOTHING
RETURNING *`
	previousVaultDecision = `UPDATE vaults
SET state = $2, decision = $3, decision_source = $4, decision_artifact_bytes = $5,
    decision_artifact_hash = $6, decided_at = $7, updated_at = $8
WHERE vault_id = $1`
	previousVaultExpireSweep = `UPDATE vaults
SET state = 'expired',
    updated_at = $1
WHERE vault_id IN (
    SELECT due.vault_id
    FROM vaults AS due
    WHERE due.state = 'invited'
      AND due.expires_at <= $1
    ORDER BY due.expires_at, due.vault_id
    LIMIT $2::bigint
    FOR UPDATE SKIP LOCKED
)`
)

// A database the previous release left -- vaults invited, accepted, rejected
// and expired, each written by that release's own statements -- migrates to
// this schema and reads through the vault version repositories as the same
// vaults: their states, the states the managers' list shows, a chain at the
// first version for the accepted one and none for the rest, every seat held,
// no restore mark, and key generation admitted on the accepted vault's first
// version only.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one connection per role.
func TestThePreviousReleasesVaultsReadThroughTheVersionRepositories(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	runTestMigration(t, testDB.databaseDSN, "down", "-all")
	runTestMigration(t, testDB.databaseDSN, "up", "24")

	now := repositoryTestTime()
	owner := testDB.owner

	seeded := map[string]*vault.Vault{}

	for _, state := range []vault.State{
		vault.StateInvited, vault.StateAccepted, vault.StateRejected, vault.StateExpired,
	} {
		vaultID := uuid.Must(uuid.NewV7())

		closes := now.Add(3 * time.Hour)
		if state == vault.StateExpired {
			closes = now.Add(time.Hour)
		}

		value := fakevault.New(ids.VaultID(vaultID), repositoryTestVaultManifest(vaultID), now, closes)
		_, err := owner.Exec(t.Context(), previousVaultInsert, vaultID, value.VaultHash, "invited",
			value.Manifest.Canonical(), now, closes, now, now)
		require.NoError(t, err)

		if state == vault.StateAccepted || state == vault.StateRejected {
			_, err = owner.Exec(t.Context(), previousVaultDecision, vaultID, string(state), string(state), "manager",
				[]byte("manager decision "+string(state)), hashValue(0x5a), now, now)
			require.NoError(t, err)
		}

		seeded[string(state)] = value
	}

	swept, err := owner.Exec(t.Context(), previousVaultExpireSweep, now.Add(2*time.Hour), 10)
	require.NoError(t, err)
	require.Equal(t, int64(1), swept.RowsAffected())

	runTestMigration(t, testDB.databaseDSN, "up")

	api := postgres.NewHandle(connectAsRole(t, testDB.adminDSN, testDB.name, apiRole))
	worker := postgres.NewHandle(connectAsRole(t, testDB.adminDSN, testDB.name, signerRole))
	apiVersions, workerVersions := postgres.NewVaultVersionRepo(api), postgres.NewVaultVersionRepo(worker)
	workerVaults := postgres.NewVaultRepo(worker)

	shown := map[string]vault.ShownState{
		string(vault.StateInvited): vault.ShownStatePending, string(vault.StateAccepted): vault.ShownStateAccepted,
		string(vault.StateRejected): vault.ShownStateRejected, string(vault.StateExpired): vault.ShownStateExpired,
	}

	for name, value := range seeded {
		state := vault.State(name)

		t.Run(name, func(t *testing.T) {
			require.NoError(t, postgres.NewManager(worker).Do(t.Context(), func(ctx context.Context) error {
				row, found, err := workerVaults.GetLockByVaultID(ctx, value.VaultID)
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, state, row.State)
				require.Equal(t, value.VaultHash, row.VaultHash)
				require.Zero(t, row.FinalSequence)
				require.Equal(t, vault.MembershipMember, row.Membership)
				require.False(t, row.RestoredFromBackup)

				memory, err := workerVersions.LoadMemory(ctx, value.VaultID)
				require.NoError(t, err)

				current, onChain := memory.CurrentFinal()
				require.Equal(t, state == vault.StateAccepted, onChain, "the chain of a %s vault", state)

				if onChain {
					require.Zero(t, current.Sequence)
					require.Equal(t, value.VaultHash, current.VaultHash)
				}

				require.Empty(t, memory.Versions)
				require.Empty(t, memory.Invitations)

				return nil
			}))

			current, isCurrent, err := apiVersions.CurrentFinal(t.Context(), value.VaultID)
			require.NoError(t, err)
			require.Equal(t, state == vault.StateAccepted,
				vault.AdmitsKeyGeneration(current, isCurrent, value.VaultHash), "key generation on a %s vault", state)

			membership, held, err := apiVersions.Membership(t.Context(), value.VaultID)
			require.NoError(t, err)
			require.True(t, held)
			require.Equal(t, vault.MembershipMember, membership)

			listed, err := apiVersions.CountInvitations(t.Context(), vault.InvitationQuery{
				Shown: []vault.ShownState{shown[name]}, InvitationID: null.Null[ids.InvitationID]{},
				VaultID: null.From(value.VaultID), Kind: null.Null[vault.InvitationKind]{}, Now: now,
			})
			require.NoError(t, err)
			require.Equal(t, int64(1), listed, "a %s vault is not listed as %s", state, shown[name])
		})
	}
}
