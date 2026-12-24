package transferservice_test

import (
	"bytes"
	"context"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The service runs against a real database under the signer process's own
// role, with the node's real custodian. Every vault and account comes from
// the backup fixture's builders; the two versions a node never reaches final
// (one withdrawn, one left pending at a depth its chain passed) are stored
// through the product's own version repository.

func migrations() string {
	return filepath.Join("..", "..", "..", "database", "postgres", "migrations")
}

// countingFamily is the EVM family, counting the addresses it derives: a
// certificate's verification derives its address, so a count of zero says
// nothing was verified.
type countingFamily struct {
	evm.Family

	derived *atomic.Int32
}

func (f countingFamily) DeriveAddress(account chain.Account) (string, error) {
	f.derived.Add(1)

	return f.Family.DeriveAddress(account)
}

// chains is the set the fixture's EVM account is certified under, counting
// the addresses it derives into derived.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func chains(derived *atomic.Int32) chain.Set {
	return chain.Set{protocol.FamilyEVM: countingFamily{Family: evm.Family{}, derived: derived}}
}

// shape is how the vaults and accounts a test stores are made: the first
// version of a vault, and the certificate of an account made on it.
type shape struct {
	first   func(*testing.T, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest
	certify func(*testing.T, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account
}

// currentShape is the shape the product makes a new vault and account in.
func currentShape() shape {
	return shape{first: backuptest.FirstVersionV2, certify: backuptest.CertifiedAccount}
}

// earlierShape is the shape an earlier build made them in.
func earlierShape() shape {
	return shape{first: backuptest.FirstVersion, certify: backuptest.CertifiedAccountV1}
}

// node is one signer's database and the parties around it: self is the
// node, others every other party, sorted by id.
type node struct {
	database *pgtest.Database
	worker   postgres.Handle
	self     backuptest.Party
	all      []backuptest.Party
	others   []backuptest.Party
	shape    shape
	derived  *atomic.Int32
}

func newNode(t *testing.T, made shape) *node {
	t.Helper()

	all := backuptest.NewParties(t, 5)
	self := all[1]

	database := pgtest.New(t, migrations())

	dsn, err := url.Parse(database.DSN)
	require.NoError(t, err)
	dsn.User = url.UserPassword("signer_dev_worker", "signer_dev_worker")

	config, err := pgxpool.ParseConfig(dsn.String())
	require.NoError(t, err)
	config.MaxConns = 4

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	others := slices.DeleteFunc(slices.Clone(all), func(party backuptest.Party) bool { return party.ID == self.ID })

	return &node{
		database: database, worker: postgres.NewHandle(pool), self: self, all: all, others: others, shape: made,
		derived: new(atomic.Int32),
	}
}

// histories composes the service over the node's database under the signer
// process's role.
func (nd *node) histories(t *testing.T) *transferservice.Histories {
	t.Helper()

	return nd.historiesLocking(t, postgres.NewVaultRepo(nd.worker))
}

// historiesLocking is histories with vaults as the vault locker.
func (nd *node) historiesLocking(t *testing.T, vaults transferservice.VaultLocker) *transferservice.Histories {
	t.Helper()

	histories, err := transferservice.NewHistories(transferservice.HistoriesParams{
		Manager:   postgres.NewManager(nd.worker),
		Vaults:    vaults,
		Versions:  postgres.NewVaultVersionRepo(nd.worker),
		Accounts:  postgres.NewAccountRepo(nd.worker),
		Histories: postgres.NewHistoryRepo(nd.worker),
		Signer:    nd.self.Custodian,
		Chains:    chains(nd.derived),
		Now:       func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)

	return histories
}

// vaultOfOthers is the first version of a vault three other parties hold,
// with an account certified on it, and the successor that gives the third
// holder's seat to the node.
type vaultOfOthers struct {
	holders []backuptest.Party
	first   artifacts.VaultManifest
	account backuptest.Account
	joining artifacts.LineageEntry
}

func (nd *node) vaultOfOthers(t *testing.T) vaultOfOthers {
	t.Helper()

	holders := nd.others[:3]
	first := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	account := nd.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	joining := backuptest.Successor(t, first, holders[:2], nd.self, holders[2].ID)

	return vaultOfOthers{holders: holders, first: first, account: account, joining: joining}
}

// joined is a vault of others the node joined as a newcomer, the account
// made before it joined.
func (nd *node) joined(t *testing.T) vaultOfOthers {
	t.Helper()

	made := nd.vaultOfOthers(t)
	backuptest.StoreFinalSuccessor(t, nd.database, nd.self, made.joining)

	return made
}

func (nd *node) markRestored(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	nd.inOwnerUnit(t, func(ctx context.Context) {
		vaults := postgres.NewVaultRepo(postgres.NewHandle(nd.database.Pool(t)))

		_, found, err := vaults.GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found)

		affected, err := vaults.SetRestoredFromBackup(ctx, vaultID, true, time.Now().UTC())
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// storeOffChain stores entry, a version of a vault the node joined that is
// not on its chain, in status, as the node stores a version it learned of
// and did not take.
func (nd *node) storeOffChain(t *testing.T, entry artifacts.LineageEntry, status vault.VersionStatus) {
	t.Helper()

	instant := time.Now().UTC().Truncate(time.Millisecond)
	manifest := entry.Manifest
	vaultID := ids.VaultID(manifest.VaultID)

	nd.inOwnerUnit(t, func(ctx context.Context) {
		handle := postgres.NewHandle(nd.database.Pool(t))
		versions := postgres.NewVaultVersionRepo(handle)

		_, found, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found)

		require.NoError(t, versions.InsertVersion(ctx, vault.Version{
			VaultID: vaultID, VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
			PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: vault.VersionStatusPending,
			BoundTo: "", Entry: nil, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
			ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: instant, StatusAt: instant,
		}))

		if status == vault.VersionStatusWithdrawn {
			moved, err := versions.SetVersionStatus(ctx, vaultID, manifest.Hash(), vault.VersionStatusWithdrawn,
				null.From(vault.WithdrawalCauseSiblingFinal), nil, instant)
			require.NoError(t, err)
			require.Equal(t, int64(1), moved)
		}
	})
}

func (nd *node) inOwnerUnit(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()

	owner := postgres.NewHandle(nd.database.Pool(t))
	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		fn(ctx)

		return nil
	}))
}

// storedRow is a history row as the table holds it.
type storedRow struct {
	accountID       uuid.UUID
	keyEpoch        int64
	certificateHash string
	file            []byte
}

// rows reads every history row of the node.
func (nd *node) rows(t *testing.T) []storedRow {
	t.Helper()

	rows, err := nd.database.Owner.Query(t.Context(),
		"SELECT account_id, key_epoch, certificate_hash, certificate_file FROM account_history ORDER BY account_id")
	require.NoError(t, err)

	defer rows.Close()

	var stored []storedRow

	for rows.Next() {
		var row storedRow
		require.NoError(t, rows.Scan(&row.accountID, &row.keyEpoch, &row.certificateHash, &row.file))

		stored = append(stored, row)
	}

	require.NoError(t, rows.Err())

	return stored
}

// frameOf is a certificate as a frame carries it, with every acceptance it
// holds.
func frameOf(certificate *artifacts.AccountCertificate) pairing.CertificateFrame {
	frame := pairing.CertificateFrame{Canonical: certificate.Canonical(), Acceptances: nil}

	for _, acceptance := range certificate.Acceptances {
		frame.Acceptances = append(frame.Acceptances, pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return frame
}

func record(
	t *testing.T, histories *transferservice.Histories, accountID ids.AccountID, frame pairing.CertificateFrame,
) transfer.Recorded {
	t.Helper()

	recorded, err := histories.Record(t.Context(), accountID, frame)
	require.NoError(t, err)

	return recorded
}

// A newcomer that joined a vault holds no state of the accounts made in it
// before it joined. The final certificate of such an account verifies
// against the node's chain and is kept as the account's history: Greatest
// reads it back, with the certificate and every acceptance in its file.
func TestAFinalCertificateOfAnAccountWithoutStateIsKeptAsHistory(t *testing.T) {
	t.Parallel()

	aFinalCertificateIsKeptAsHistory(t, currentShape())
}

// An account an earlier build made, in a first-layout vault with a
// first-layout certificate, is kept as history the same way.
func TestALayoutOneCertificateOfAnEarlierBuildIsKeptAsHistory(t *testing.T) {
	t.Parallel()

	aFinalCertificateIsKeptAsHistory(t, earlierShape())
}

func aFinalCertificateIsKeptAsHistory(t *testing.T, made shape) {
	t.Helper()

	live := newNode(t, made)
	vaultMade := live.joined(t)
	certificate := vaultMade.account.Certificate

	require.Equal(t, transfer.RecordedStored,
		record(t, live.histories(t), vaultMade.account.ID, frameOf(certificate)))

	stored, found, err := postgres.NewHistoryRepo(live.worker).Greatest(t.Context(), vaultMade.account.ID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vaultMade.account.ID, stored.AccountID)
	require.Equal(t, certificate.KeyEpoch, stored.KeyEpoch)
	require.Equal(t, ids.VaultID(vaultMade.first.VaultID), stored.VaultID)
	require.Equal(t, certificate.VaultHash, stored.VaultHash)
	require.Equal(t, certificate.Hash(), stored.CertificateHash)

	file, err := artifacts.DecodeAccountCertificateFile(stored.File)
	require.NoError(t, err)
	require.Equal(t, certificate.Hash(), file.Hash())
	require.Len(t, file.Acceptances, len(certificate.Acceptances))
}

// A certificate the hub sends again, as it does on every pass while a
// transfer is open, is a repeat: one row stays, with the bytes stored
// first, and a frame naming the stored certificate is answered without
// verifying it again.
func TestARepeatedCertificateChangesNothing(t *testing.T) {
	t.Parallel()

	live := newNode(t, currentShape())
	vaultMade := live.joined(t)
	histories := live.histories(t)
	frame := frameOf(vaultMade.account.Certificate)

	require.Equal(t, transfer.RecordedStored, record(t, histories, vaultMade.account.ID, frame))

	first := live.rows(t)
	require.Len(t, first, 1)

	live.derived.Store(0)

	// The same certificate with its acceptances in another order is the
	// same certificate: the hash leaves acceptances out.
	reordered := frame
	reordered.Acceptances = slices.Clone(frame.Acceptances)
	slices.Reverse(reordered.Acceptances)

	require.Equal(t, transfer.RecordedRepeated, record(t, histories, vaultMade.account.ID, reordered))
	require.Zero(t, live.derived.Load(), "a repeat is not verified again")
	require.Equal(t, first, live.rows(t), "the row stored first stays")
}

// The node answers not_yet, with no row, for a certificate it cannot judge
// yet: a newcomer whose vault has no final version for it, and a holder
// whose chain does not reach the certificate's version yet. Sent again once
// that version is final for the node, the same certificate is stored.
func TestHistoryWaitsWhenTheNodeCannotJudgeYet(t *testing.T) {
	t.Parallel()

	t.Run("a newcomer before its first final version", func(t *testing.T) {
		t.Parallel()

		live := newNode(t, currentShape())
		vaultMade := live.vaultOfOthers(t)
		backuptest.StoreJoining(t, live.database, live.self, vaultMade.joining)

		require.Equal(t, transfer.RecordedNotYet,
			record(t, live.histories(t), vaultMade.account.ID, frameOf(vaultMade.account.Certificate)))
		require.Empty(t, live.rows(t))
	})

	t.Run("a holder whose chain does not reach the version yet", func(t *testing.T) {
		t.Parallel()

		live := newNode(t, currentShape())
		vaultMade := live.joined(t)

		// The next version gives the first holder's seat to a fourth
		// party, and the account is made under it.
		kept := []backuptest.Party{vaultMade.holders[1], live.self}
		next := backuptest.Successor(t, vaultMade.joining.Manifest, kept, live.others[3], vaultMade.holders[0].ID)
		holders := []backuptest.Party{vaultMade.holders[1], live.self, live.others[3]}
		sortParties(holders)
		later := live.shape.certify(t, holders, next.Manifest, chains(new(atomic.Int32)))
		histories := live.histories(t)

		require.Equal(t, transfer.RecordedNotYet, record(t, histories, later.ID, frameOf(later.Certificate)))
		require.Empty(t, live.rows(t))

		backuptest.StoreFinalSuccessor(t, live.database, live.self, next)

		require.Equal(t, transfer.RecordedStored, record(t, histories, later.ID, frameOf(later.Certificate)))
		require.Len(t, live.rows(t), 1)
	})
}

// A certificate the node cannot anchor to what it verified itself is
// refused, and nothing is stored.
func TestHistoryRefusesWhatTheNodeCannotAnchor(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// prepare stores the node's state and returns the account id and
		// the frame the hub sends.
		prepare func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame)
	}{
		{
			name: "a draft without acceptances",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				frame := frameOf(made.account.Certificate)
				frame.Acceptances = nil

				return made.account.ID, frame
			},
		},
		{
			name: "one acceptance missing",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				frame := frameOf(made.account.Certificate)
				frame.Acceptances = frame.Acceptances[1:]

				return made.account.ID, frame
			},
		},
		{
			name: "an account other than the frame's",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)

				return ids.AccountID(uuid.Must(uuid.NewV7())), frameOf(made.account.Certificate)
			},
		},
		{
			name: "a version the node withdrew",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				sibling, account := live.sibling(t, made)
				live.storeOffChain(t, sibling, vault.VersionStatusWithdrawn)

				return account.ID, frameOf(account.Certificate)
			},
		},
		{
			name: "a version at a depth the node's chain passed",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				sibling, account := live.sibling(t, made)
				live.storeOffChain(t, sibling, vault.VersionStatusPending)

				return account.ID, frameOf(account.Certificate)
			},
		},
		{
			name: "a certificate above key epoch zero",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.vaultOfOthers(t)
				continuing := backuptest.ContinuingAccount(t, made.holders, made.first, chains(new(atomic.Int32)),
					1, made.account.Certificate.Hash())
				backuptest.StoreFinalSuccessor(t, live.database, live.self, made.joining)

				return continuing.ID, frameOf(continuing.Certificate)
			},
		},
		{
			name: "a node that gave its seat up",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				removing := backuptest.Successor(t, made.joining.Manifest, made.holders[:2], live.others[3], live.self.ID)
				backuptest.GiveUpSeat(t, live.database, live.self, removing)

				return made.account.ID, frameOf(made.account.Certificate)
			},
		},
		{
			name: "a vault restored from a backup",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.joined(t)
				live.markRestored(t, ids.VaultID(made.first.VaultID))

				return made.account.ID, frameOf(made.account.Certificate)
			},
		},
		{
			name: "a vault the node holds no row of",
			prepare: func(t *testing.T, live *node) (ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				made := live.vaultOfOthers(t)

				return made.account.ID, frameOf(made.account.Certificate)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live := newNode(t, currentShape())
			accountID, frame := tc.prepare(t, live)

			require.Equal(t, transfer.RecordedRefused, record(t, live.histories(t), accountID, frame))
			require.Empty(t, live.rows(t))
		})
	}
}

// sibling is a second version at the depth of the one the node joined,
// giving the same seat to another party, and an account certified under it
// by its holders. The node does not take it: its chain holds its own.
func (nd *node) sibling(t *testing.T, made vaultOfOthers) (artifacts.LineageEntry, backuptest.Account) {
	t.Helper()

	sibling := backuptest.Successor(t, made.first, made.holders[:2], nd.others[3], made.holders[2].ID)
	holders := []backuptest.Party{made.holders[0], made.holders[1], nd.others[3]}
	sortParties(holders)

	return sibling, nd.shape.certify(t, holders, sibling.Manifest, chains(new(atomic.Int32)))
}

// sortParties sorts parties by signer id, the order a version lists its
// participants in.
func sortParties(parties []backuptest.Party) {
	slices.SortFunc(parties, func(a, b backuptest.Party) int {
		left, right := a.ID.UUID(), b.ID.UUID()

		return bytes.Compare(left[:], right[:])
	})
}

// watchedLocker runs before ahead of the first vault lock taken through it:
// between the first judgement of a certificate and the unit that stores it.
type watchedLocker struct {
	transferservice.VaultLocker

	once   sync.Once
	before func()
}

func (l *watchedLocker) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	l.once.Do(l.before)

	return l.VaultLocker.GetLockByVaultID(ctx, vaultID)
}

// What changed between the first judgement and the unit that stores is
// judged again under the vault lock: a vault marked restored from a backup,
// or a seat given up, meanwhile refuses the certificate and stores nothing.
func TestTheVaultIsJudgedAgainUnderItsLock(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, nd *node, made vaultOfOthers) func()
	}{
		{
			name: "the vault is marked restored from a backup",
			change: func(t *testing.T, nd *node, made vaultOfOthers) func() {
				t.Helper()

				return func() { nd.markRestored(t, ids.VaultID(made.first.VaultID)) }
			},
		},
		{
			name: "the node gives its seat up",
			change: func(t *testing.T, nd *node, made vaultOfOthers) func() {
				t.Helper()

				removing := backuptest.Successor(t, made.joining.Manifest, made.holders[:2], nd.others[3], nd.self.ID)

				return func() { backuptest.GiveUpSeat(t, nd.database, nd.self, removing) }
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live := newNode(t, currentShape())
			made := live.joined(t)
			locker := &watchedLocker{
				VaultLocker: postgres.NewVaultRepo(live.worker), once: sync.Once{}, before: tc.change(t, live, made),
			}

			require.Equal(t, transfer.RecordedRefused,
				record(t, live.historiesLocking(t, locker), made.account.ID, frameOf(made.account.Certificate)))
			require.Empty(t, live.rows(t))
		})
	}
}

// A certificate of an epoch the account already has a row for, other than
// the one stored, is answered stored: the account has its row for the
// epoch, and the row stored first stays.
func TestADifferentCertificateOfAStoredEpochKeepsTheFirstRow(t *testing.T) {
	t.Parallel()

	live := newNode(t, currentShape())
	made := live.joined(t)
	vaultID := ids.VaultID(made.first.VaultID)

	// The row a first certificate of the epoch left, standing in as a
	// hash and bytes the service does not read back.
	first := transfer.History{
		AccountID: made.account.ID, KeyEpoch: 0, VaultID: vaultID, VaultHash: made.first.Hash(),
		CertificateHash: "sha256:" + strings.Repeat("ab", 32), File: []byte("the certificate stored first"),
		StoredAt: time.Now().UTC(),
	}
	live.inOwnerUnit(t, func(ctx context.Context) {
		handle := postgres.NewHandle(live.database.Pool(t))

		_, _, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)

		stored, err := postgres.NewHistoryRepo(handle).Put(ctx, first)
		require.NoError(t, err)
		require.True(t, stored)
	})

	before := live.rows(t)

	require.Equal(t, transfer.RecordedStored,
		record(t, live.histories(t), made.account.ID, frameOf(made.account.Certificate)))
	require.Equal(t, before, live.rows(t), "the row stored first stays")
}

// The certificate of an account the node holds is not history: the node
// takes it down the path of an account it holds, and stores no row.
func TestAHeldAccountsCertificateIsNotHistory(t *testing.T) {
	t.Parallel()

	live := newNode(t, currentShape())
	holders := live.all[:3]
	first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
	account := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	backuptest.StoreNode(t, live.database, live.self, first, &account)

	require.Equal(t, transfer.RecordedHeld, record(t, live.histories(t), account.ID, frameOf(account.Certificate)))
	require.Empty(t, live.rows(t))
}
