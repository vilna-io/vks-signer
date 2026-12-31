package transferservice_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// snapshot is every row of the tables a transfer writes, of the node's
// acceptance rows (account_acceptances) and of the one table of shares a
// restart quarantines, each row rendered whole, by table.
func (nd *node) snapshot(t *testing.T) map[string][]string {
	t.Helper()

	return snapshotOf(t, nd.database.Owner)
}

// snapshotOf is snapshot over the database owner reaches.
func snapshotOf(t *testing.T, owner *pgx.Conn) map[string][]string {
	t.Helper()

	// The tables, with the order their rows are compared in.
	tables := map[string]string{
		"account_history":     "account_id, key_epoch",
		"account_acceptances": "account_id",
		"transfer_tries":      "account_id, key_epoch",
		"restored_shares":     "account_id",
		"key_material":        "account_id, key_epoch",
	}
	snapshot := make(map[string][]string, len(tables))

	for table, order := range tables {
		rows, err := owner.Query(t.Context(),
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
// was, the acceptance rows and the history of an account the node holds
// included, and no share of a transfer is among the shares they quarantine.
func TestRestartLeavesTransferStateAlone(t *testing.T) {
	t.Parallel()

	made := newAdmittedTry(t)
	held := made.live.holdCertified(t)
	require.Equal(t, transfer.RecordedStored,
		record(t, made.live.histories(t), held.ID, frameOf(held.Certificate)))

	before := made.live.snapshot(t)

	for table, rows := range before {
		if table != "restored_shares" {
			require.NotEmptyf(t, rows, "the world holds no row of %s", table)
		}
	}

	ceremonies := restartCeremonies(made.live.worker, made.live.self.Custodian)

	require.NoError(t, ceremonies.ReconcileNativeState(t.Context()))
	require.NoError(t, ceremonies.QuarantinePendingMaterial(t.Context()))

	require.Equal(t, before, made.live.snapshot(t), "a restart changed the state of a transfer")
}

// holdCertified stores on the node a vault of its own with three parties,
// itself among them, and an account certified and active in it.
func (nd *node) holdCertified(t *testing.T) backuptest.Account {
	t.Helper()

	holders := nd.all[:3]
	first := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	held := nd.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	backuptest.StoreNode(t, nd.database, nd.self, first, &held)

	return held
}

// restartCeremonies are the ceremonies a restart reconciles, over handle.
func restartCeremonies(handle postgres.Handle, custodian *keyprotector.SignerCustodian) *accountservice.Ceremonies {
	return accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      postgres.NewManager(handle),
		Accounts:     postgres.NewAccountRepo(handle),
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     postgres.NewCeremonyAttemptRepo(handle),
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(handle), custodian),
		Identity:     custodian,
		SelfTests:    postgres.NewSelfTestRepo(handle),
		LeftBehind:   postgres.NewTransactionRepo(handle),
		Now:          func() time.Time { return time.Now().UTC() },
	})
}
