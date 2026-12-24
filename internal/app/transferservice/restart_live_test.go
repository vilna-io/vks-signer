package transferservice_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// snapshot is every row of the tables a transfer writes and of the one
// table of shares a restart quarantines, each row rendered whole, by table.
func (nd *node) snapshot(t *testing.T) map[string][]string {
	t.Helper()

	// The tables, with the order their rows are compared in.
	tables := map[string]string{
		"account_history":  "account_id, key_epoch",
		"transfer_tries":   "account_id, key_epoch",
		"transfer_answers": "account_id, key_epoch, seat",
		"key_material":     "account_id, key_epoch",
	}
	snapshot := make(map[string][]string, len(tables))

	for table, order := range tables {
		rows, err := nd.database.Owner.Query(t.Context(),
			"SELECT to_jsonb(row)::text FROM "+table+" AS row ORDER BY "+order)
		require.NoError(t, err)

		var rendered []string

		for rows.Next() {
			var value string
			require.NoError(t, rows.Scan(&value))

			rendered = append(rendered, value)
		}

		require.NoError(t, rows.Err())
		rows.Close()

		snapshot[table] = rendered
	}

	return snapshot
}

// A try and the rows that hang off it are complete when their unit commits,
// so a restart has nothing of them to repair: the reconciliation of native
// state and the quarantine of pending shares leave every transfer row as it
// was, and no share of a transfer is among the shares they quarantine.
func TestRestartLeavesTransferStateAlone(t *testing.T) {
	t.Parallel()

	made := newAdmittedTry(t)
	before := made.live.snapshot(t)

	for table, rows := range before {
		if table != "key_material" {
			require.NotEmptyf(t, rows, "the world holds no row of %s", table)
		}
	}

	handle := made.live.worker
	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      postgres.NewManager(handle),
		Accounts:     postgres.NewAccountRepo(handle),
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     postgres.NewCeremonyAttemptRepo(handle),
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(handle), made.live.self.Custodian),
		Identity:     made.live.self.Custodian,
		Now:          func() time.Time { return time.Now().UTC() },
	})

	require.NoError(t, ceremonies.ReconcileNativeState(t.Context()))
	require.NoError(t, ceremonies.QuarantinePendingMaterial(t.Context()))

	require.Equal(t, before, made.live.snapshot(t), "a restart changed the state of a transfer")
}
