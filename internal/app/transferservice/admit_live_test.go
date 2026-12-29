package transferservice_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A transfer is admitted on the node's own stored facts: the base it holds
// of the account, its memory of the vault, its settings and the tries it
// stored. Each test stores those facts through the fixture's builders and
// the product's repositories, sends the manifest a hub would, and reads the
// rows back.

// generousLimit is an account limit no test reaches unless it means to.
const generousLimit = 100

// transfers composes the service over the node's database under the signer
// process's role.
func (nd *node) transfers(t *testing.T) *transferservice.Transfers {
	t.Helper()

	return nd.transfersOf(t, nd.seams())
}

// transfersLocking is transfers with vaults as the vault locker of the
// storing unit.
func (nd *node) transfersLocking(t *testing.T, vaults transferservice.VaultLocker) *transferservice.Transfers {
	t.Helper()

	seams := nd.seams()
	seams.vaults = vaults

	return nd.transfersOf(t, seams)
}

// seams are the ports a test may watch: the units, the vault locker, the
// settings and the audit chain.
type seams struct {
	manager  transferservice.Manager
	vaults   transferservice.VaultLocker
	settings transferservice.Settings
	auditor  transferservice.Auditor
}

// seams are the node's own ports.
func (nd *node) seams() seams {
	return seams{
		manager:  postgres.NewManager(nd.worker),
		vaults:   postgres.NewVaultRepo(nd.worker),
		settings: postgres.NewSettingsRepo(nd.worker),
		auditor:  auditservice.NewChain(postgres.NewAuditEventRepo(nd.worker), nd.self.Custodian),
	}
}

// transfersOf composes the service over the node's database with the given
// seams.
func (nd *node) transfersOf(t *testing.T, with seams) *transferservice.Transfers {
	t.Helper()

	transfers, err := transferservice.NewTransfers(transferservice.TransfersParams{
		Manager:      with.manager,
		Vaults:       with.vaults,
		Versions:     postgres.NewVaultVersionRepo(nd.worker),
		Accounts:     postgres.NewAccountRepo(nd.worker),
		Materials:    postgres.NewMaterialRepo(nd.worker),
		Certificates: postgres.NewCertificateRepo(nd.worker),
		Acceptances:  postgres.NewAcceptanceRepo(nd.worker),
		Histories:    postgres.NewHistoryRepo(nd.worker),
		Recorder:     nd.histories(t),
		Tries:        postgres.NewTransferRepo(nd.worker),
		OwnShares:    postgres.NewOwnShareRepo(nd.worker),
		Restores:     postgres.NewTransferRepo(nd.worker),
		Copies:       postgres.NewBackupRepo(nd.worker),
		Keys:         postgres.NewRecoveryKeyRepo(nd.worker),
		Library:      nd.self.Backend,
		Custody:      nd.self.Custodian.Restore(),
		Settings:     with.settings,
		Auditor:      with.auditor,
		Audits:       postgres.NewAuditEventRepo(nd.worker),
		Signer:       nd.self.Custodian,
		Chains:       chains(nd.derived),
		Now:          func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)

	return transfers
}

// settle names the node and sets its account limit, as its managers do.
func (nd *node) settle(t *testing.T, maxAccounts int) {
	t.Helper()

	settings := postgres.NewSettingsRepo(postgres.NewHandle(nd.database.Pool(t, pgtest.Owner, 3)))

	name, err := domainsettings.ParseName("signer-01")
	require.NoError(t, err)
	require.NoError(t, settings.SetName(t.Context(), name, time.Now().UTC()))
	require.NoError(t, settings.SetMaxAccounts(t.Context(), maxAccounts, time.Now().UTC()))
}

// world is a node holding the base of one account and the target version a
// transfer of it names, final on the node.
type world struct {
	live    *node
	holders []backuptest.Party
	first   artifacts.VaultManifest
	account backuptest.Account
	target  artifacts.LineageEntry
}

func (w world) vaultID() ids.VaultID { return ids.VaultID(w.first.VaultID) }

// newHolderWorld is a node that joined a vault of others as the newcomer of
// its first successor, after the account was made: it holds the account's
// final certificate as history, and the successor is the target.
func newHolderWorld(t *testing.T) world {
	t.Helper()

	live, made := joinedNode(t, currentShape())
	require.Equal(t, transfer.RecordedStored,
		record(t, live.histories(t), made.account.ID, frameOf(made.account.Certificate)))
	live.settle(t, generousLimit)

	return world{live: live, holders: made.holders, first: made.first, account: made.account, target: made.joining}
}

// keptHolderWorld is a node that holds a seat in a vault's first version
// and the account made on it, active: the successor gives another holder's
// seat to a newcomer and is the target. The node, the vault and the account
// are the certified holder node built once per test binary, reopened for t;
// the successor is the test's own.
func keptHolderWorld(t *testing.T) world {
	t.Helper()

	certified := backuptest.CertifiedNode(t, backuptest.NodeVariant{
		Parties: partiesOfNode, Shape: backuptest.ShapeCurrent, Seat: backuptest.SeatHolder,
	})
	live := nodeOn(t, certified.Database, certified.Parties, certified.Self, currentShape())
	holders, first, made := certified.Holders, certified.First, certified.Account

	successor := backuptest.Successor(t, first, []backuptest.Party{holders[1], holders[2]}, live.all[3], holders[0].ID)
	backuptest.StoreFinalSuccessor(t, live.database, live.self, successor)
	live.settle(t, generousLimit)

	return world{live: live, holders: holders, first: first, account: made, target: successor}
}

// manifest is the account manifest of a transfer of the world's account to
// its target at keyEpoch, its window open.
func (w world) manifest(keyEpoch uint64) artifacts.AccountManifest {
	return transferManifest(w.account.Manifest, w.target.Manifest, keyEpoch)
}

func transferManifest(
	base artifacts.AccountManifest,
	target artifacts.VaultManifest,
	keyEpoch uint64,
) artifacts.AccountManifest {
	instant := time.Now().UTC()
	manifest := base
	manifest.VaultHash = target.Hash()
	manifest.KeyEpoch = keyEpoch
	manifest.CreatedAtUnixMs = instant.Add(-time.Minute).UnixMilli()
	manifest.ExpiresAtUnixMs = instant.Add(time.Hour).UnixMilli()

	return manifest
}

// manifestDoor is what the manifest door hands the service for manifest,
// under a fresh attempt, naming baseKeyEpoch.
func manifestDoor(manifest artifacts.AccountManifest, baseKeyEpoch uint64) transferservice.Admission {
	return transferservice.Admission{
		AccountID: ids.AccountID(manifest.AccountID), AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest: manifest.Canonical(), BaseKeyEpoch: null.From(baseKeyEpoch), Certificate: nil,
	}
}

// requestDoor is what the request door hands the shared admission for the
// same frame: no base key epoch, and no certificate beside it.
func requestDoor(a transferservice.Admission) transferservice.Admission {
	a.BaseKeyEpoch = null.Null[uint64]{}
	a.Certificate = nil

	return a
}

func admitManifest(t *testing.T, transfers *transferservice.Transfers, a transferservice.Admission) transfer.Outcome {
	t.Helper()

	outcome, err := transfers.AdmitManifest(t.Context(), a)
	require.NoError(t, err)

	return outcome
}

// requireRefused checks that outcome is the error frame for reason.
func requireRefused(t *testing.T, outcome transfer.Outcome, reason transfer.Reason) {
	t.Helper()

	require.NotNil(t, outcome.Refusal, "the frame was not refused")
	require.Equal(t, reason, outcome.Refusal.Reason)
	require.Equal(t, reason == transfer.ReasonExpired, outcome.Refusal.Expired)
	require.Nil(t, outcome.Part)
	require.Nil(t, outcome.Attestation)
	require.Nil(t, outcome.Acceptance)
}

// requireAnswersNothing checks that outcome sends no frame and names why.
func requireAnswersNothing(t *testing.T, outcome transfer.Outcome, silent transfer.Reason) {
	t.Helper()

	require.Equal(t, transfer.Outcome{Silent: silent}, outcome)
}

// try reads the node's try of the account when it is at the key epoch.
func (nd *node) try(t *testing.T, accountID ids.AccountID, keyEpoch uint64) (*transfer.Try, bool) {
	t.Helper()

	stored, found, err := postgres.NewTransferRepo(nd.worker).AccountTry(t.Context(), accountID)
	require.NoError(t, err)

	if !found || stored.KeyEpoch != keyEpoch {
		return nil, false
	}

	return stored, true
}

// tableCounts counts the rows of every table of the node's database.
func (nd *node) tableCounts(t *testing.T) map[string]int64 {
	t.Helper()

	rows, err := nd.database.Owner.Query(t.Context(),
		"SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")
	require.NoError(t, err)

	var tables []string

	for rows.Next() {
		var table string
		require.NoError(t, rows.Scan(&table))

		tables = append(tables, table)
	}

	require.NoError(t, rows.Err())
	rows.Close()

	counts := make(map[string]int64, len(tables))

	for _, table := range tables {
		var count int64
		require.NoError(t, nd.database.Owner.QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&count))

		counts[table] = count
	}

	return counts
}

// limitEvents counts the account-limit refusals on the node's audit chain
// filed under the vault.
func (nd *node) limitEvents(t *testing.T, vaultID ids.VaultID) int64 {
	t.Helper()

	var count int64
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM audit_events WHERE event_type = $1 AND vault_id = $2 AND account_id IS NULL",
		string(audit.EventTypeAccountRefusedMaxAccounts), vaultID.UUID()).Scan(&count))

	return count
}

// holdAccount stores an account like the given one, under a fresh id, in
// the vault of version and in state, as a key generation that started there
// leaves it.
func (nd *node) holdAccount(
	t *testing.T, like artifacts.AccountManifest, version artifacts.VaultManifest, state account.State,
) ids.AccountID {
	t.Helper()

	return nd.holdAccountAs(t, ids.AccountID(uuid.Must(uuid.NewV7())), like, version, state)
}

// holdAccountAs is holdAccount under accountID.
func (nd *node) holdAccountAs(
	t *testing.T, accountID ids.AccountID, like artifacts.AccountManifest, version artifacts.VaultManifest,
	state account.State,
) ids.AccountID {
	t.Helper()

	manifest := transferManifest(like, version, 0)
	manifest.AccountID = accountID.UUID()

	value, err := account.NewAccount(ids.VaultID(version.VaultID), manifest, time.Now().UTC())
	require.NoError(t, err)

	epoch := &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: 0, State: account.EpochStatePreparing,
		CreatedAt: value.CreatedAt, UpdatedAt: value.CreatedAt,
	}

	owner := postgres.NewHandle(nd.database.Fixtures(t))
	nd.inOwnerUnit(t, func(ctx context.Context) {
		created, _, createErr := postgres.NewAccountRepo(owner).Create(ctx, value, epoch)
		require.NoError(t, createErr)
		require.True(t, created)
	})

	if state != account.StateProvisioning {
		_, err = nd.database.Owner.Exec(t.Context(),
			"UPDATE accounts SET state = $2, failure_code = 'test_failure' WHERE account_id = $1",
			value.AccountID.UUID(), string(state))
		require.NoError(t, err)
	}

	return value.AccountID
}

// A holder that keeps its seat from the base's version to the target admits
// a try with role kept, starting from its active certificate, and answers
// with the key attestation it stored with the try.
func TestAKeptHolderAdmitsATryWithRoleKept(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	manifest := made.manifest(1)
	admission := manifestDoor(manifest, 0)

	outcome := admitManifest(t, made.live.transfers(t), admission)
	require.Nil(t, outcome.Refusal)
	require.NotNil(t, outcome.KeyAttestation, "a kept holder answered its manifest with no key attestation")

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)

	seat, seated := made.target.Manifest.SeatOf(made.live.self.ID.UUID())
	require.True(t, seated)

	require.Equal(t, transfer.RoleKept, stored.Role)
	require.Equal(t, seat, stored.OwnSeat)
	require.Equal(t, made.account.Certificate.Hash(), stored.BaseCertificateHash)
	require.Equal(t, uint64(0), stored.BaseKeyEpoch)
	require.Equal(t, admission.AttemptID, stored.AttemptID)
	require.Equal(t, manifest.Hash(), stored.ManifestHash)
	require.Equal(t, made.target.Manifest.Hash(), stored.TargetHash)
	require.Equal(t, made.vaultID(), stored.VaultID)
	require.True(t, stored.ExpiresAt.Equal(time.UnixMilli(manifest.ExpiresAtUnixMs)), "the try ends with the window")
	require.Nil(t, stored.Attestation)
}

// raiseMark raises the node's acceptance of the world's account to keyEpoch
// in one unit after the vault lock, as a writer of the row does, leaving its
// certificate rows as they are, and returns the row's bytes.
func (w world) raiseMark(t *testing.T, keyEpoch uint64) []byte {
	t.Helper()

	return raiseMarkOn(t, w.live.worker, w.vaultID(), w.account.ID, keyEpoch)
}

// raiseMarkOn raises the acceptance of accountID in vaultID to keyEpoch
// through worker, as raiseMark does, and returns the row's bytes.
func raiseMarkOn(
	t *testing.T, worker postgres.Handle, vaultID ids.VaultID, accountID ids.AccountID, keyEpoch uint64,
) []byte {
	t.Helper()

	signed := []byte(fmt.Sprintf("acceptance of %s at %d", accountID, keyEpoch))
	raised := false

	require.NoError(t, postgres.NewManager(worker).DoOutermost(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(worker).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		raised, err = postgres.NewAcceptanceRepo(worker).Raise(ctx, account.Acceptance{
			AccountID: accountID, VaultID: vaultID, KeyEpoch: keyEpoch,
			CertificateHash: artifact.Hash([]byte(fmt.Sprintf("certificate of %s at %d", accountID, keyEpoch))),
			Bytes:           signed, Hash: artifact.Hash(signed), AcceptedAt: time.Now().UTC(),
		})

		return err
	}))
	require.True(t, raised, "the mark was not raised")

	return signed
}

// The mark of an account the node holds is its acceptance row's key epoch,
// not the greatest epoch among its certificates: with the row raised above
// the only certificate, the window starts above the row. A node whose row
// stands at its certificate admits the window above the base as before.
func TestTheMarkIsReadFromTheAcceptanceRow(t *testing.T) {
	t.Parallel()

	t.Run("raised above the certificates", func(t *testing.T) {
		t.Parallel()

		made := keptHolderWorld(t)
		made.raiseMark(t, 5)
		transfers := made.live.transfers(t)

		for _, epoch := range []uint64{5, 22} {
			requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(epoch), 0)),
				transfer.ReasonEpochRefused)
		}

		for _, epoch := range []uint64{6, 21} {
			outcome := admitManifest(t, transfers, manifestDoor(made.manifest(epoch), 0))
			require.Nil(t, outcome.Refusal, "the key epoch %d was refused", epoch)
			require.NotNil(t, outcome.KeyAttestation)
		}
	})

	t.Run("at the certificate", func(t *testing.T) {
		t.Parallel()

		made := keptHolderWorld(t)
		transfers := made.live.transfers(t)

		row, found, err := postgres.NewAcceptanceRepo(made.live.worker).Get(t.Context(), made.account.ID)
		require.NoError(t, err)
		require.True(t, found, "the world stores no acceptance row")
		require.Zero(t, row.KeyEpoch, "the acceptance row does not stand at the certificate")

		for epoch := uint64(1); epoch <= account.TransferEpochWindow; epoch++ {
			outcome := admitManifest(t, transfers, manifestDoor(made.manifest(epoch), 0))
			require.Nil(t, outcome.Refusal, "the key epoch %d was refused", epoch)
		}

		requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(account.TransferEpochWindow+1), 0)),
			transfer.ReasonEpochRefused)
	})
}

// A node that holds only the account's history reads its mark from its
// acceptance row as well, though it holds no account row.
func TestANodeWithoutStateReadsItsMarkFromItsRowToo(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	made.raiseMark(t, 4)
	transfers := made.live.transfers(t)

	requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(4), 0)), transfer.ReasonEpochRefused)

	for _, epoch := range []uint64{5, 20} {
		requireAnswersNothing(t, admitManifest(t, transfers, manifestDoor(made.manifest(epoch), 0)), "")
	}

	requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(21), 0)), transfer.ReasonEpochRefused)
}

// A newcomer that holds only the account's history admits a try with role
// new, starting from the history row.
func TestANewHolderAdmitsATryFromItsHistory(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)

	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)), "")

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, transfer.RoleNew, stored.Role)
	require.Equal(t, made.account.Certificate.Hash(), stored.BaseCertificateHash)

	seat, seated := made.target.Manifest.SeatOf(made.live.self.ID.UUID())
	require.True(t, seated)
	require.Equal(t, seat, stored.OwnSeat)
}

// A manifest that reaches the node before the base it starts from, before
// its target version is final on the node, or while the node is still
// joining the vault, gets no answer and changes no row: the hub sends it
// again, and once the node holds the base or the version it lacked the same
// manifest is admitted.
func TestAManifestBeforeItsBaseOrItsVersionCostsNothing(t *testing.T) {
	t.Parallel()

	t.Run("before the base's certificate", func(t *testing.T) {
		t.Parallel()

		live, made := joinedNode(t, currentShape())
		live.settle(t, generousLimit)
		transfers := live.transfers(t)
		manifest := transferManifest(made.account.Manifest, made.joining.Manifest, 1)
		admission := manifestDoor(manifest, 0)
		before := live.tableCounts(t)

		requireAnswersNothing(t, admitManifest(t, transfers, admission), transfer.ReasonBaseNotYet)
		require.Equal(t, before, live.tableCounts(t))

		require.Equal(t, transfer.RecordedStored,
			record(t, live.histories(t), made.account.ID, frameOf(made.account.Certificate)))
		requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

		_, found := live.try(t, made.account.ID, 1)
		require.True(t, found)
	})

	t.Run("before the target version is final", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		next := backuptest.Successor(t, made.target.Manifest,
			[]backuptest.Party{made.holders[0], made.live.self}, made.live.others[3], made.holders[1].ID)
		transfers := made.live.transfers(t)
		admission := manifestDoor(transferManifest(made.account.Manifest, next.Manifest, 1), 0)
		before := made.live.tableCounts(t)

		requireAnswersNothing(t, admitManifest(t, transfers, admission), transfer.ReasonVersionNotYet)
		require.Equal(t, before, made.live.tableCounts(t))

		backuptest.StoreFinalSuccessor(t, made.live.database, made.live.self, next)
		requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

		_, found := made.live.try(t, made.account.ID, 1)
		require.True(t, found)
	})

	t.Run("while the target version is stored and not final", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		next := backuptest.Successor(t, made.target.Manifest,
			[]backuptest.Party{made.holders[0], made.live.self}, made.live.others[3], made.holders[1].ID)
		made.live.storeOffChain(t, next, vault.VersionStatusPending)
		admission := manifestDoor(transferManifest(made.account.Manifest, next.Manifest, 1), 0)
		before := made.live.tableCounts(t)

		requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), admission), transfer.ReasonVersionNotYet)
		require.Equal(t, before, made.live.tableCounts(t))
	})

	t.Run("while the node is still joining", func(t *testing.T) {
		t.Parallel()

		live := newNode(t, currentShape())
		made := live.vaultOfOthers(t)
		backuptest.StoreJoining(t, live.database, live.self, made.joining)
		live.settle(t, generousLimit)
		transfers := live.transfers(t)
		admission := manifestDoor(transferManifest(made.account.Manifest, made.joining.Manifest, 1), 0)
		before := live.tableCounts(t)

		// A joining node keeps no history yet, so the base is what it lacks
		// first.
		requireAnswersNothing(t, admitManifest(t, transfers, admission), transfer.ReasonBaseNotYet)
		require.Equal(t, before, live.tableCounts(t))
	})
}

// The same manifest under the same attempt, sent again, is a repeat: the
// stored try and every other row stay as they were.
func TestARepeatedManifestChangesNothing(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	transfers := made.live.transfers(t)
	admission := manifestDoor(made.manifest(1), 0)

	requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

	first, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)

	before := made.live.tableCounts(t)

	requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

	again, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, first, again)
	require.Equal(t, before, made.live.tableCounts(t))
}

// A try for the same account and key epoch under another attempt replaces
// the stored one, and the answers the old try stored go with it.
func TestAnotherAttemptReplacesTheTry(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	transfers := made.live.transfers(t)
	first := manifestDoor(made.manifest(1), 0)

	requireAnswersNothing(t, admitManifest(t, transfers, first), "")

	// An answer the old try stored, standing in as bytes nothing reads.
	owner := postgres.NewHandle(made.live.database.Fixtures(t))
	made.live.inOwnerUnit(t, func(ctx context.Context) {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, made.vaultID())
		require.NoError(t, err)

		stored, err := postgres.NewTransferRepo(owner).PutAnswer(ctx, transfer.Answer{
			AccountID: made.account.ID, KeyEpoch: 1, Seat: "seat-a", AttemptID: first.AttemptID,
			BackupHash: "sha256:" + hexOf("1"), Refusal: "", StoredAt: time.Now().UTC(),
			Part: transfer.Signed{Canonical: []byte("part"), IdentitySignature: bytes.Repeat([]byte{0x01}, 64)},
		})
		require.NoError(t, err)
		require.True(t, stored)
	})

	second := manifestDoor(made.manifest(1), 0)
	requireAnswersNothing(t, admitManifest(t, transfers, second), "")

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, second.AttemptID, stored.AttemptID)

	_, answered, err := postgres.NewTransferRepo(made.live.worker).Answer(t.Context(), made.account.ID, 1, "seat-a")
	require.NoError(t, err)
	require.False(t, answered, "the old try's answer outlived it")
}

// refusalCase is one manifest the node refuses with an error frame, on a
// node prepared for it.
type refusalCase struct {
	name   string
	reason transfer.Reason
	// signed is the refusal the request door signs instead, for the target
	// version and the node's seat in it.
	signed artifacts.RestoreRefusal
	// manifestOnly marks a refusal of what only the manifest door carries.
	manifestOnly bool
	prepare      func(t *testing.T) scenario
}

// scenario is one admission on a prepared node.
type scenario struct {
	live      *node
	admission transferservice.Admission
	// transfers is the service the admission runs through; nil for the
	// node's ordinary one.
	transfers *transferservice.Transfers
}

func (s scenario) service(t *testing.T) *transferservice.Transfers {
	t.Helper()

	if s.transfers != nil {
		return s.transfers
	}

	return s.live.transfers(t)
}

// refusalCases are the manifests a node refuses, each with the node
// prepared for it.
func refusalCases() []refusalCase {
	sending := func(made world, manifest artifacts.AccountManifest) scenario {
		return scenario{live: made.live, admission: manifestDoor(manifest, 0), transfers: nil}
	}

	return []refusalCase{
		{
			name: "a version the node left", reason: transfer.ReasonVersionNotCurrent,
			signed: artifacts.RestoreRefusalVersionNotCurrent,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				next := backuptest.Successor(t, made.target.Manifest,
					[]backuptest.Party{made.holders[0], made.live.self}, made.live.others[3], made.holders[1].ID)
				backuptest.StoreFinalSuccessor(t, made.live.database, made.live.self, next)

				return sending(made, made.manifest(1))
			},
		},
		{
			name: "a version the node withdrew", reason: transfer.ReasonVersionNotCurrent,
			signed: artifacts.RestoreRefusalVersionNotCurrent,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				live := newNode(t, currentShape())
				holders := live.all[:3]
				first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
				made := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
				backuptest.StoreNode(t, live.database, live.self, first, &made)
				live.settle(t, generousLimit)

				withdrawn := backuptest.Successor(t, first,
					[]backuptest.Party{holders[1], holders[2]}, live.all[3], holders[0].ID)
				live.storeOffChain(t, withdrawn, vault.VersionStatusWithdrawn)

				return scenario{
					live: live, admission: manifestDoor(transferManifest(made.Manifest, withdrawn.Manifest, 1), 0),
					transfers: nil,
				}
			},
		},
		{
			name: "a removed participant in the target", reason: transfer.ReasonVersionNotCurrent,
			signed: artifacts.RestoreRefusalVersionNotCurrent,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				conflicting := backuptest.Successor(t, made.first,
					[]backuptest.Party{made.holders[1], made.holders[2]}, made.live.others[3], made.holders[0].ID)
				backuptest.StoreConflict(t, made.live.database, made.live.self, conflicting)

				return sending(made, made.manifest(1))
			},
		},
		{
			// The node records itself removed by the version that took its
			// seat, so the target names a removed participant.
			name: "a node that gave its seat up", reason: transfer.ReasonVersionNotCurrent,
			signed: artifacts.RestoreRefusalVersionNotCurrent,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				removing := backuptest.Successor(t, made.target.Manifest,
					[]backuptest.Party{made.holders[0], made.holders[1]}, made.live.others[3], made.live.self.ID)
				backuptest.GiveUpSeat(t, made.live.database, made.live.self, removing)

				return sending(made, made.manifest(1))
			},
		},
		{
			name: "a vault restored from a backup", reason: transfer.ReasonRestoredVault,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				made.live.markRestored(t, made.vaultID())

				return sending(made, made.manifest(1))
			},
		},
		{
			name: "a target that is the base's own version", reason: transfer.ReasonVersionNotLater,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				live := newNode(t, currentShape())
				holders := live.all[:3]
				first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
				made := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
				backuptest.StoreNode(t, live.database, live.self, first, &made)
				live.settle(t, generousLimit)

				return scenario{
					live: live, admission: manifestDoor(transferManifest(made.Manifest, first, 1), 0), transfers: nil,
				}
			},
		},
		{
			name: "a key epoch past the window with no mark", reason: transfer.ReasonEpochRefused,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)

				return sending(made, made.manifest(account.TransferEpochWindow+1))
			},
		},
		{
			name: "a key epoch no column stores", reason: transfer.ReasonManifestInvalid,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)

				return sending(made, made.manifest(math.MaxInt64+1))
			},
		},
		{
			name: "a window longer than the bound", reason: transfer.ReasonManifestInvalid,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				manifest.ExpiresAtUnixMs = manifest.CreatedAtUnixMs + artifact.TransferMaxWindowMs + time.Hour.Milliseconds()

				return sending(made, manifest)
			},
		},
		{
			name: "a manifest created ahead of the node's clock", reason: transfer.ReasonManifestInvalid,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				manifest.CreatedAtUnixMs = time.Now().Add(time.Hour).UnixMilli()
				manifest.ExpiresAtUnixMs = manifest.CreatedAtUnixMs + time.Hour.Milliseconds()

				return sending(made, manifest)
			},
		},
		{
			// A deadline no stored timestamp holds is refused before the
			// storing unit, never as a failure of storage.
			name: "a deadline no timestamp holds", reason: transfer.ReasonManifestInvalid,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				manifest.ExpiresAtUnixMs = math.MaxInt64

				return sending(made, manifest)
			},
		},
		{
			name: "an elapsed window", reason: transfer.ReasonExpired,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				instant := time.Now().UTC()
				manifest.CreatedAtUnixMs = instant.Add(-2 * time.Hour).UnixMilli()
				manifest.ExpiresAtUnixMs = instant.Add(-time.Minute).UnixMilli()

				return sending(made, manifest)
			},
		},
		{
			name: "a base key epoch below the base's", reason: transfer.ReasonBaseEpochMismatch,
			manifestOnly: true,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				made.live.putHistory(t, historyOf(backuptest.Recertified(t, made.account, made.first, 1), made.first))

				return scenario{live: made.live, admission: manifestDoor(made.manifest(2), 0), transfers: nil}
			},
		},
		{
			name: "no settings", reason: transfer.ReasonNoSettings,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				live, made := joinedNode(t, currentShape())
				require.Equal(t, transfer.RecordedStored,
					record(t, live.histories(t), made.account.ID, frameOf(made.account.Certificate)))

				return scenario{
					live:      live,
					admission: manifestDoor(transferManifest(made.account.Manifest, made.joining.Manifest, 1), 0),
					transfers: nil,
				}
			},
		},
		{
			name: "an attempt id stored for another account", reason: transfer.ReasonAttemptReused,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				other := made.live.shape.certify(t, made.holders, made.first, chains(new(atomic.Int32)))
				require.Equal(t, transfer.RecordedStored,
					record(t, made.live.histories(t), other.ID, frameOf(other.Certificate)))

				taken := manifestDoor(transferManifest(other.Manifest, made.target.Manifest, 1), 0)
				requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), taken), "")

				reusing := manifestDoor(made.manifest(1), 0)
				reusing.AttemptID = taken.AttemptID

				return scenario{live: made.live, admission: reusing, transfers: nil}
			},
		},
		{
			name: "another address format", reason: transfer.ReasonAccountChanged,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				manifest.AddressFormat = protocol.AddressFormatTron
				require.NoError(t, manifest.Validate())

				return sending(made, manifest)
			},
		},
		{
			name: "another backend version", reason: transfer.ReasonAccountChanged,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				manifest := made.manifest(1)
				manifest.Protocol.BackendVersion += "+another"
				require.NoError(t, manifest.Validate())

				return sending(made, manifest)
			},
		},
		{
			name: "the final version of another vault", reason: transfer.ReasonManifestInvalid,
			prepare: func(t *testing.T) scenario {
				t.Helper()

				made := newHolderWorld(t)
				parties := []backuptest.Party{made.live.self, made.live.others[3], made.holders[0]}
				sortParties(parties)
				other := backuptest.FirstVersionV2(t, parties, backuptest.AnyTwo(parties))
				backuptest.StoreAccepted(t, made.live.database, made.live.self, other)

				return sending(made, transferManifest(made.account.Manifest, other, 1))
			},
		},
	}
}

// Every refusal is an error frame naming why, and leaves no try, no audit
// event and no other row behind.
func TestTransferAdmissionRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range refusalCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prepared := tc.prepare(t)
			before := prepared.live.tableCounts(t)

			requireRefused(t, admitManifest(t, prepared.service(t), prepared.admission), tc.reason)

			_, found := prepared.live.try(t, prepared.admission.AccountID, keyEpochOf(t, prepared.admission))
			require.False(t, found, "a refused manifest left a try")
			require.Equal(t, before, prepared.live.tableCounts(t), "a refused manifest changed a row")
		})
	}
}

// keyEpochOf is the key epoch the admission's manifest names, read within
// what a column stores.
func keyEpochOf(t *testing.T, a transferservice.Admission) uint64 {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(a.Manifest)
	require.NoError(t, err)

	return min(manifest.KeyEpoch, math.MaxInt64)
}

// A manifest whose account is not the base's is refused even when the frame
// names the base's account: neither door lets it through, and the shared
// admission keeps the comparison as its own defence.
func TestAdmitRefusesAManifestOfAnotherAccountThanItsBase(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	manifest := made.manifest(1)
	manifest.AccountID = uuid.Must(uuid.NewV7())

	admission := manifestDoor(manifest, 0)
	admission.AccountID = made.account.ID

	result, err := transferservice.Admit(t.Context(), made.live.transfers(t), requestDoor(admission))
	require.NoError(t, err)
	require.NotNil(t, result.Refusal)
	require.Equal(t, transfer.ReasonAccountChanged, result.Refusal.Reason)
}

// At the account limit a try of an account the node holds no row of is
// refused, and the refusal is recorded once per account and version however
// often the hub sends it, under fresh attempts, at other key epochs or
// through the other door. An account the node counts already is admitted at
// the limit.
func TestATryOverTheLimitIsRefusedAndAuditedOnce(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	transfers := made.live.transfers(t)
	counted := made.live.shape.certify(t, made.holders, made.first, chains(new(atomic.Int32)))
	require.Equal(t, transfer.RecordedStored,
		record(t, made.live.histories(t), counted.ID, frameOf(counted.Certificate)))
	requireAnswersNothing(t, admitManifest(t, transfers,
		manifestDoor(transferManifest(counted.Manifest, made.target.Manifest, 1), 0)), "")

	// The account counted through its try fills the limit.
	made.live.settle(t, 1)

	refused := manifestDoor(made.manifest(1), 0)
	requireRefused(t, admitManifest(t, transfers, refused), transfer.ReasonOverLimit)
	require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()))

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found)

	for range 5 {
		requireRefused(t, admitManifest(t, transfers, refused), transfer.ReasonOverLimit)
	}

	request, err := transferservice.Admit(t.Context(), transfers, requestDoor(refused))
	require.NoError(t, err)
	require.NotNil(t, request.Refusal)
	require.Equal(t, transfer.ReasonOverLimit, request.Refusal.Reason)

	for range 10 {
		requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(1), 0)), transfer.ReasonOverLimit)
	}

	require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()), "the same refusal was recorded again")

	requireRefused(t, admitManifest(t, transfers, manifestDoor(made.manifest(2), 0)), transfer.ReasonOverLimit)
	require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()),
		"another key epoch recorded the same refusal again")

	requireAnswersNothing(t, admitManifest(t, transfers,
		manifestDoor(transferManifest(counted.Manifest, made.target.Manifest, 2), 0)), "")

	_, found = made.live.try(t, counted.ID, 2)
	require.True(t, found, "an account counted already was refused at the limit")
}

// The account limit is judged again under the settings lock: a try the first
// look saw, deleted before the unit, no longer counts the account, and the
// next try is refused at the limit rather than stored uncounted.
func TestATryDeletedBeforeTheUnitIsCountedAgain(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	made.live.settle(t, 1)
	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)), "")

	// Another account fills the limit; this one stays counted through its try.
	made.live.holdAccount(t, made.account.Manifest, made.target.Manifest, account.StateProvisioning)

	owner := postgres.NewHandle(made.live.database.Fixtures(t))
	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(made.live.worker), once: sync.Once{},
		before: func() {
			made.live.inOwnerUnit(t, func(ctx context.Context) {
				_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, made.vaultID())
				require.NoError(t, err)
				require.NoError(t, postgres.NewTransferRepo(owner).DeleteTry(ctx, made.account.ID, 1))
			})
		},
	}

	requireRefused(t, admitManifest(t, made.live.transfersLocking(t, locker), manifestDoor(made.manifest(2), 0)),
		transfer.ReasonOverLimit)

	_, found := made.live.try(t, made.account.ID, 2)
	require.False(t, found)
}

// A conflict the node recorded on its chain does not stop a transfer to its
// own current final version.
func TestARecordedConflictDoesNotStopATransfer(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	conflicting := backuptest.Successor(t, made.first,
		[]backuptest.Party{made.holders[0], made.holders[1]}, made.live.others[3], made.holders[2].ID)
	backuptest.StoreConflict(t, made.live.database, made.live.self, conflicting)

	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)), "")

	_, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
}

// A version that becomes final between the first look and the storing unit
// makes the unit refuse: nothing is stored for a target the node has left.
func TestAVersionFinalBetweenJudgementAndStoreRefuses(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	next := backuptest.Successor(t, made.target.Manifest,
		[]backuptest.Party{made.holders[0], made.live.self}, made.live.others[3], made.holders[1].ID)
	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(made.live.worker), once: sync.Once{},
		before: func() { backuptest.StoreFinalSuccessor(t, made.live.database, made.live.self, next) },
	}

	requireRefused(t, admitManifest(t, made.live.transfersLocking(t, locker), manifestDoor(made.manifest(1), 0)),
		transfer.ReasonVersionMoved)

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found)
}

// countingManager counts the read-write units opened through it.
type countingManager struct {
	transferservice.Manager

	units atomic.Int32
}

func (m *countingManager) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	m.units.Add(1)

	return m.Manager.DoOutermost(ctx, fn)
}

// countingLocker counts the vault row locks taken through it.
type countingLocker struct {
	transferservice.VaultLocker

	locks atomic.Int32
}

func (l *countingLocker) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	l.locks.Add(1)

	return l.VaultLocker.GetLockByVaultID(ctx, vaultID)
}

// countingSettings counts the settings row locks taken through it.
type countingSettings struct {
	transferservice.Settings

	locks atomic.Int32
}

func (s *countingSettings) GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error) {
	s.locks.Add(1)

	return s.Settings.GetLockBySingleton(ctx)
}

// atTheLimit is a new holder world whose account limit another account of
// the vault fills.
func atTheLimit(t *testing.T) world {
	t.Helper()

	made := newHolderWorld(t)
	made.live.holdAccount(t, made.account.Manifest, made.target.Manifest, account.StateProvisioning)
	made.live.settle(t, 1)

	return made
}

// A manifest refused at the account limit is judged so on the read: the
// first delivery opens only the unit that records the refusal, and every
// redelivery of it answers from the read alone, with no unit and no row
// lock, and adds no event.
func TestARedeliveredRefusalAtTheLimitAnswersFromTheReadAlone(t *testing.T) {
	t.Parallel()

	made := atTheLimit(t)
	seams := made.live.seams()
	manager := &countingManager{Manager: seams.manager, units: atomic.Int32{}}
	vaults := &countingLocker{VaultLocker: seams.vaults, locks: atomic.Int32{}}
	settings := &countingSettings{Settings: seams.settings, locks: atomic.Int32{}}
	seams.manager, seams.vaults, seams.settings = manager, vaults, settings
	transfers := made.live.transfersOf(t, seams)
	admission := manifestDoor(made.manifest(1), 0)

	requireRefused(t, admitManifest(t, transfers, admission), transfer.ReasonOverLimit)
	require.Equal(t, int32(1), manager.units.Load(), "the first refusal opens only the unit that records it")
	require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()))

	for range 5 {
		requireRefused(t, admitManifest(t, transfers, admission), transfer.ReasonOverLimit)
	}

	require.Equal(t, int32(1), manager.units.Load(), "a redelivered refusal opened a unit")
	require.Zero(t, vaults.locks.Load(), "a refusal at the limit took the vault row lock")
	require.Zero(t, settings.locks.Load(), "a refusal at the limit took the settings row lock")
	require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()))
}

// failingAuditor fails every append.
type failingAuditor struct{}

var errAuditDown = errors.New("the audit chain is unavailable")

func (failingAuditor) AppendIfAbsent(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return nil, errAuditDown
}

// A refusal at the account limit the node cannot record still stands: the
// refusal is answered, and the audit fault travels beside it for the caller
// to report.
func TestARefusalAtTheLimitStandsWhenItCannotBeRecorded(t *testing.T) {
	t.Parallel()

	made := atTheLimit(t)
	seams := made.live.seams()
	seams.auditor = failingAuditor{}

	outcome, err := made.live.transfersOf(t, seams).AdmitManifest(t.Context(), manifestDoor(made.manifest(1), 0))
	require.ErrorIs(t, err, errAuditDown)
	requireRefused(t, outcome, transfer.ReasonOverLimit)
	require.Zero(t, made.live.limitEvents(t, made.vaultID()))
}

// An account row of the account that appears between the first look and the
// storing unit -- a key generation of it, admitted meanwhile -- makes the
// unit refuse: the try was judged for an account the node holds no row of.
func TestAnAccountRowBeforeTheUnitMovesTheVersion(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(made.live.worker), once: sync.Once{},
		before: func() {
			made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest,
				account.StateProvisioning)
		},
	}

	requireRefused(t, admitManifest(t, made.live.transfersLocking(t, locker), manifestDoor(made.manifest(1), 0)),
		transfer.ReasonVersionMoved)

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found)
}

// A manifest under the attempt id of the account's stored try, at another
// key epoch, names another manifest of the account, so it replaces the
// stored try as any other try of the account does: on the issuer and kept
// holder A the try goes with its answer and its self-test, on the new holder
// N with its self-test and its restored share, which no acceptance attests,
// and each node stores the try at the later key epoch under the same
// attempt. An attempt id the node stores for another account is refused
// with attempt_reused and stores nothing
// (TestTransferAdmissionRefusals, "an attempt id stored for another account").
func TestTheSameAttemptAtAnotherKeyEpochReplacesTheTry(t *testing.T) {
	t.Parallel()

	trial := newSelfTesting(t)
	accountID := trial.world.Account.ID

	for _, party := range []*transfertest.Party{trial.a, trial.n} {
		requireAdopted(t, admitTest(t, selfTestsOf(t, party, selfTestSeams{}),
			trial.requestFor(t, trial.quorums(t, party)[0], nil)))
		require.Equal(t, 1, selfTestRows(t, party), "party %s adopted no self-test", party.ID)
	}

	require.Positive(t, count(t, trial.a, "SELECT count(*) FROM transfer_answers"), "A stored no answer")

	_, found := restoredShareOf(t, trial.n, accountID)
	require.True(t, found, "N holds no restored share")

	later := trial.world.Manifest(2)

	for _, party := range []*transfertest.Party{trial.a, trial.n} {
		admission := manifestDoor(later, trial.world.Account.Certificate.KeyEpoch)
		admission.AttemptID = trial.try.attemptID
		require.Nil(t, admitManifest(t, trial.world.Transfers(t, party), admission).Refusal,
			"party %s refused the later manifest under the stored attempt", party.ID)

		stored := storedTry(t, party, accountID, 2)
		require.Equal(t, trial.try.attemptID, stored.AttemptID)
		require.Equal(t, later.Hash(), stored.ManifestHash)
		require.Equal(t, 1, tryRows(t, party), "party %s kept the replaced try", party.ID)
		require.Zero(t, selfTestRows(t, party), "party %s kept the replaced try's self-test", party.ID)
	}

	require.Zero(t, count(t, trial.a, "SELECT count(*) FROM transfer_answers"), "A kept the replaced try's answer")

	_, found = restoredShareOf(t, trial.n, accountID)
	require.False(t, found, "N kept the replaced try's restored share")
}

// versionRule is a node that joined a vault of others at its fourth
// version, after the account was made on the first, and holds the account's
// history at key epoch 0 under the first version, 5 under the second and 3
// under the third, stored by its owner. The certificate the node would take
// as the account's state is the one at 3, whose version is the latest of the
// three on its chain, though 5 is the greatest key epoch.
type versionRule struct {
	world

	at map[uint64]backuptest.Account
}

func versionRuleWorld(t *testing.T) versionRule {
	t.Helper()

	live := newNodeOf(t, currentShape(), 6)
	holders := live.others[:3]
	first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	made := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	second := backuptest.Successor(t, first, holders[:2], live.others[3], holders[2].ID)
	third := backuptest.Successor(t, second.Manifest, holders[:2], live.others[4], live.others[3].ID)
	fourth := backuptest.Successor(t, third.Manifest, holders[:2], live.self, live.others[4].ID)
	backuptest.StoreFinalSuccessor(t, live.database, live.self, fourth)
	live.settle(t, generousLimit)

	byEpoch := map[uint64]backuptest.Account{
		0: made,
		5: backuptest.Recertified(t, made, second.Manifest, 5),
		3: backuptest.Recertified(t, made, third.Manifest, 3),
	}
	for _, held := range byEpoch {
		live.putHistory(t, historyOf(held, held.Certificate.VaultManifest))
	}

	return versionRule{
		world: world{live: live, holders: holders, first: first, account: made, target: fourth},
		at:    byEpoch,
	}
}

// A node without the account's state starts a try from the history row it
// would take as the account's state by the version rule, not from the row
// of the greatest key epoch.
func TestTheBaseOfANodeWithoutStateIsTheCertificateItWouldTake(t *testing.T) {
	t.Parallel()

	made := versionRuleWorld(t)

	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(6), 3)), "")

	stored, found := made.live.try(t, made.account.ID, 6)
	require.True(t, found)
	require.Equal(t, made.at[3].Certificate.Hash(), stored.BaseCertificateHash)
	require.Equal(t, uint64(3), stored.BaseKeyEpoch)
	require.Equal(t, transfer.RoleNew, stored.Role)
}

// A manifest naming as its base a key epoch at which the node holds a
// certificate it does not take as the account's state is refused with the
// error frame, and stores nothing.
func TestAStatedBaseTheNodeHoldsButDoesNotTakeIsAMismatch(t *testing.T) {
	t.Parallel()

	made := versionRuleWorld(t)
	before := made.live.tableCounts(t)

	requireRefused(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(6), 5)),
		transfer.ReasonBaseEpochMismatch)
	require.Equal(t, before, made.live.tableCounts(t))
}

// A history row of a version that is not on the node's chain is no base:
// with no other row the manifest is answered with nothing and nothing is
// stored.
func TestAHistoryRowOffTheChainIsNotABase(t *testing.T) {
	t.Parallel()

	live := newNode(t, currentShape())
	made := live.joined(t)
	live.settle(t, generousLimit)

	sibling, _ := live.sibling(t, made)
	live.putHistory(t, historyOf(backuptest.Recertified(t, made.account, sibling.Manifest, 1), sibling.Manifest))

	before := live.tableCounts(t)
	admission := manifestDoor(transferManifest(made.account.Manifest, made.joining.Manifest, 2), 1)
	transfers := live.transfers(t)

	requireAnswersNothing(t, admitManifest(t, transfers, admission), transfer.ReasonBaseNotYet)

	result, err := transferservice.Admit(t.Context(), transfers, requestDoor(admission))
	require.NoError(t, err)
	require.Equal(t, transferservice.Admitted{Silent: transfer.ReasonBaseNotYet}, result)
	require.Equal(t, before, live.tableCounts(t))
}

// A failed account row, left by a key generation that never completed,
// does not hold the account: the node takes the base from its history,
// admits the try as the seat's new holder and counts the account against
// its limit, which refuses the try once another account fills it.
func TestAFailedAccountRowFallsThroughToTheHistory(t *testing.T) {
	t.Parallel()

	t.Run("admitted", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest, account.StateFailed)

		requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)), "")

		stored, found := made.live.try(t, made.account.ID, 1)
		require.True(t, found)
		require.Equal(t, transfer.RoleNew, stored.Role)
		require.Equal(t, made.account.Certificate.Hash(), stored.BaseCertificateHash)
	})

	t.Run("at the limit", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest, account.StateFailed)
		made.live.holdAccount(t, made.account.Manifest, made.target.Manifest, account.StateProvisioning)
		made.live.settle(t, 1)

		requireRefused(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)),
			transfer.ReasonOverLimit)
		require.Equal(t, int64(1), made.live.limitEvents(t, made.vaultID()))

		_, found := made.live.try(t, made.account.ID, 1)
		require.False(t, found)
	})
}

// A provisioning account row does not hold the account either, but counts
// it: at a limit the row itself fills, the try is admitted from the
// history, and the count stays where it was.
func TestAProvisioningAccountRowFallsThroughToTheHistory(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest,
		account.StateProvisioning)
	made.live.settle(t, 1)

	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0)), "")

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, transfer.RoleNew, stored.Role)
	require.Equal(t, made.account.Certificate.Hash(), stored.BaseCertificateHash)

	total, err := postgres.NewAccountRepo(made.live.worker).CountNonterminal(t.Context())
	require.NoError(t, err)
	require.Equal(t, int64(1), total, "the try counted the account a second time")
	require.Zero(t, made.live.limitEvents(t, made.vaultID()))
}

// An account row whose state moves between the first look and the storing
// unit -- a provisioning key generation that fails meanwhile -- makes the
// unit refuse: the try was judged on another row.
func TestARowWhoseStateMovedBetweenTheLooksIsVersionMoved(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	made.live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.target.Manifest,
		account.StateProvisioning)
	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(made.live.worker), once: sync.Once{},
		before: func() {
			_, err := made.live.database.Owner.Exec(t.Context(),
				"UPDATE accounts SET state = 'failed', failure_code = 'test_failure' WHERE account_id = $1",
				made.account.ID.UUID())
			require.NoError(t, err)
		},
	}

	requireRefused(t, admitManifest(t, made.live.transfersLocking(t, locker), manifestDoor(made.manifest(1), 0)),
		transfer.ReasonVersionMoved)

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found)
}

// An account the node signed an acceptance of above key epoch 0 stays
// counted without a row and without a try: at the limit it fills, a try of
// another account is refused and a try of this account is admitted.
func TestAnAcceptedAccountWithoutATryStaysCounted(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	other := made.live.shape.certify(t, made.holders, made.first, chains(new(atomic.Int32)))
	require.Equal(t, transfer.RecordedStored,
		record(t, made.live.histories(t), other.ID, frameOf(other.Certificate)))
	made.raiseMark(t, 2)
	made.live.settle(t, 1)
	transfers := made.live.transfers(t)

	requireRefused(t, admitManifest(t, transfers,
		manifestDoor(transferManifest(other.Manifest, made.target.Manifest, 1), 0)), transfer.ReasonOverLimit)

	requireAnswersNothing(t, admitManifest(t, transfers, manifestDoor(made.manifest(3), 0)), "")

	_, found := made.live.try(t, made.account.ID, 3)
	require.True(t, found, "an account its acceptance counts was refused at the limit")
}

// A manifest naming as its base a key epoch above the node's base, at which
// the node holds no certificate of the account, is answered with nothing
// and stores nothing: the base has not reached the node yet. Once the
// certificate at that epoch is in the history, the same frame is admitted.
func TestAStatedBaseAheadOfTheNodesIsAnsweredWithNothing(t *testing.T) {
	t.Parallel()

	t.Run("a kept holder", func(t *testing.T) {
		t.Parallel()

		made := keptHolderWorld(t)
		before := made.live.tableCounts(t)

		requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(4), 3)),
			transfer.ReasonBaseNotYet)
		require.Equal(t, before, made.live.tableCounts(t))
	})

	t.Run("a new holder", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		transfers := made.live.transfers(t)
		admission := manifestDoor(made.manifest(4), 3)
		before := made.live.tableCounts(t)

		requireAnswersNothing(t, admitManifest(t, transfers, admission), transfer.ReasonBaseNotYet)
		require.Equal(t, before, made.live.tableCounts(t))

		later := backuptest.Recertified(t, made.account, made.first, 3)
		made.live.putHistory(t, historyOf(later, made.first))

		requireAnswersNothing(t, admitManifest(t, transfers, admission), "")

		stored, found := made.live.try(t, made.account.ID, 4)
		require.True(t, found)
		require.Equal(t, later.Certificate.Hash(), stored.BaseCertificateHash)
	})
}

// A manifest naming as its base a key epoch below the base the node takes
// is refused with the error frame, and stores nothing.
func TestAStatedBaseBelowTheNodesIsAMismatch(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	made.live.putHistory(t, historyOf(backuptest.Recertified(t, made.account, made.first, 3), made.first))
	before := made.live.tableCounts(t)

	requireRefused(t, admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(4), 0)),
		transfer.ReasonBaseEpochMismatch)
	require.Equal(t, before, made.live.tableCounts(t))
}
