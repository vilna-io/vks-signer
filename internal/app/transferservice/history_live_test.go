package transferservice_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The service runs against a real database under the signer process's own
// role, with the node's real custodian. Every vault and account comes from
// the backup fixture's builders; the two versions a node never reaches final
// (one withdrawn, one left pending at a depth its chain passed) are stored
// through the product's own version repository.

// countingFamily is the EVM family, counting the addresses it derives: a
// certificate's verification derives its address, so a count of zero says
// nothing was verified.
type countingFamily struct {
	evm.Family

	derived *atomic.Int32
}

func (f countingFamily) DeriveAddress(key chain.Account) (string, error) {
	f.derived.Add(1)

	return f.Family.DeriveAddress(key)
}

// chains is the set the fixture's EVM account is certified under, counting
// the addresses it derives into derived.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func chains(derived *atomic.Int32) chain.Set {
	return chain.Set{protocol.FamilyEVM: countingFamily{Family: evm.Family{}, derived: derived}}
}

// shape is how the vaults and accounts a test stores are made: the first
// version of a vault, and the certificate of an account made on it, both as
// the built certified node of the same backuptest.Shape makes them.
type shape struct {
	first   func(pgtest.Setup, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest
	certify func(pgtest.Setup, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account
	built   backuptest.Shape
}

// currentShape is the shape the product makes a new vault and account in.
func currentShape() shape {
	return builtShape(backuptest.ShapeCurrent)
}

// earlierShape is the shape an earlier build made them in.
func earlierShape() shape {
	return builtShape(backuptest.ShapeEarlier)
}

// builtShape is the shape built names, its builders taken from it.
func builtShape(built backuptest.Shape) shape {
	return shape{first: built.FirstVersion, certify: built.Certify, built: built}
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

// partiesOfNode is how many parties there are around a node, the node
// among them.
const partiesOfNode = 5

func newNode(t *testing.T, made shape) *node {
	t.Helper()

	return newNodeOf(t, made, partiesOfNode)
}

// newNodeOf is newNode among parties parties, the node itself included.
func newNodeOf(t *testing.T, made shape, parties int) *node {
	t.Helper()

	all := backuptest.NewParties(t, parties)

	return nodeOn(t, pgtest.Clone(t), all, all[1], made)
}

// nodeOn is the node self over database, among all, whose vaults and
// accounts are made in made.
func nodeOn(
	t *testing.T, database *pgtest.Database, all []backuptest.Party, self backuptest.Party, made shape,
) *node {
	t.Helper()

	pool := database.Pool(t, pgtest.Worker, 4)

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
	certified := nd.shape.certify(t, holders, first, chains(new(atomic.Int32)))
	joining := backuptest.Successor(t, first, holders[:2], nd.self, holders[2].ID)

	return vaultOfOthers{holders: holders, first: first, account: certified, joining: joining}
}

// joined is a vault of others the node joined as a newcomer, the account
// made before it joined.
func (nd *node) joined(t *testing.T) vaultOfOthers {
	t.Helper()

	made := nd.vaultOfOthers(t)
	backuptest.StoreFinalSuccessor(t, nd.database, nd.self, made.joining)

	return made
}

// joinedNode is a node that holds one vault of others it joined as a
// newcomer, the account made in made before it joined, as joined stores
// it: the certified node built once per test binary, reopened for t.
func joinedNode(t *testing.T, made shape) (*node, vaultOfOthers) {
	t.Helper()

	certified := backuptest.CertifiedNode(t, backuptest.NodeVariant{
		Parties: partiesOfNode, Shape: made.built, Seat: backuptest.SeatNewcomer,
	})
	live := nodeOn(t, certified.Database, certified.Parties, certified.Self, made)

	return live, vaultOfOthers{
		holders: certified.Holders, first: certified.First, account: certified.Account, joining: *certified.Joining,
	}
}

func (nd *node) markRestored(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	nd.inOwnerUnit(t, func(ctx context.Context) {
		vaults := postgres.NewVaultRepo(postgres.NewHandle(nd.database.Fixtures(t)))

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
		handle := postgres.NewHandle(nd.database.Fixtures(t))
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

	owner := postgres.NewHandle(nd.database.Fixtures(t))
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
// against the node's chain and is kept as the account's history: ByHash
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

	live, vaultMade := joinedNode(t, made)
	certificate := vaultMade.account.Certificate

	require.Equal(t, transfer.RecordedStored,
		record(t, live.histories(t), vaultMade.account.ID, frameOf(certificate)))

	stored, found, err := postgres.NewHistoryRepo(live.worker).ByHash(t.Context(), vaultMade.account.ID,
		certificate.Hash())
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

	live, vaultMade := joinedNode(t, currentShape())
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
		// prepare makes the node and its state and returns the account id
		// and the frame the hub sends.
		prepare func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame)
	}{
		{
			name: "a draft without acceptances",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live, made := joinedNode(t, currentShape())
				frame := frameOf(made.account.Certificate)
				frame.Acceptances = nil

				return live, made.account.ID, frame
			},
		},
		{
			name: "one acceptance missing",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live, made := joinedNode(t, currentShape())
				frame := frameOf(made.account.Certificate)
				frame.Acceptances = frame.Acceptances[1:]

				return live, made.account.ID, frame
			},
		},
		{
			name: "an account other than the frame's",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live, made := joinedNode(t, currentShape())

				return live, ids.AccountID(uuid.Must(uuid.NewV7())), frameOf(made.account.Certificate)
			},
		},
		{
			name: "a version the node withdrew",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live := newNode(t, currentShape())
				made := live.joined(t)
				sibling, account := live.sibling(t, made)
				live.storeOffChain(t, sibling, vault.VersionStatusWithdrawn)

				return live, account.ID, frameOf(account.Certificate)
			},
		},
		{
			name: "a version at a depth the node's chain passed",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live := newNode(t, currentShape())
				made := live.joined(t)
				sibling, account := live.sibling(t, made)
				live.storeOffChain(t, sibling, vault.VersionStatusPending)

				return live, account.ID, frameOf(account.Certificate)
			},
		},
		{
			name: "a node that gave its seat up",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live, made := joinedNode(t, currentShape())
				removing := backuptest.Successor(t, made.joining.Manifest, made.holders[:2], live.others[3], live.self.ID)
				backuptest.GiveUpSeat(t, live.database, live.self, removing)

				return live, made.account.ID, frameOf(made.account.Certificate)
			},
		},
		{
			name: "a vault restored from a backup",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live, made := joinedNode(t, currentShape())
				live.markRestored(t, ids.VaultID(made.first.VaultID))

				return live, made.account.ID, frameOf(made.account.Certificate)
			},
		},
		{
			name: "a vault the node holds no row of",
			prepare: func(t *testing.T) (*node, ids.AccountID, pairing.CertificateFrame) {
				t.Helper()

				live := newNode(t, currentShape())
				made := live.vaultOfOthers(t)

				return live, made.account.ID, frameOf(made.account.Certificate)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live, accountID, frame := tc.prepare(t)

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

			live, made := joinedNode(t, currentShape())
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

	live, made := joinedNode(t, currentShape())
	vaultID := ids.VaultID(made.first.VaultID)

	// The row a first certificate of the epoch left, standing in as a
	// hash and bytes the service does not read back.
	first := transfer.History{
		AccountID: made.account.ID, KeyEpoch: 0, VaultID: vaultID, VaultHash: made.first.Hash(),
		CertificateHash: "sha256:" + strings.Repeat("ab", 32), File: []byte("the certificate stored first"),
		StoredAt: time.Now().UTC(),
	}
	live.putHistory(t, first)

	before := live.rows(t)

	require.Equal(t, transfer.RecordedStored,
		record(t, live.histories(t), made.account.ID, frameOf(made.account.Certificate)))
	require.Equal(t, before, live.rows(t), "the row stored first stays")
}

// A kept holder's own complete certificate, the base of a transfer of an
// account the node holds, is kept as history like any other: ByHash
// reads the row with the complete file, every acceptance included, and
// States its one place.
func TestAHeldAccountsCompleteCertificateIsKeptAsHistory(t *testing.T) {
	t.Parallel()

	for name, made := range map[string]shape{"second layout": currentShape(), "first layout": earlierShape()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newNode(t, made)
			holders := live.all[:3]
			first := live.shape.first(t, holders, backuptest.AnyTwo(holders))
			held := live.shape.certify(t, holders, first, chains(new(atomic.Int32)))
			backuptest.StoreNode(t, live.database, live.self, first, &held)
			certificate := held.Certificate

			require.Equal(t, transfer.RecordedStored, record(t, live.histories(t), held.ID, frameOf(certificate)))

			repo := postgres.NewHistoryRepo(live.worker)

			byHash, found, err := repo.ByHash(t.Context(), held.ID, certificate.Hash())
			require.NoError(t, err)
			require.True(t, found)

			states, err := repo.States(t.Context(), held.ID)
			require.NoError(t, err)
			require.Equal(t, []transfer.HistoryState{{
				KeyEpoch: certificate.KeyEpoch, VaultID: ids.VaultID(first.VaultID), VaultHash: certificate.VaultHash,
				CertificateHash: certificate.Hash(),
			}}, states)

			require.Equal(t, certificate.KeyEpoch, byHash.KeyEpoch)
			require.Equal(t, ids.VaultID(first.VaultID), byHash.VaultID)
			require.Equal(t, certificate.Hash(), byHash.CertificateHash)
			require.Equal(t, certificate.EncodeFile(), byHash.File)

			file, err := artifacts.DecodeAccountCertificateFile(byHash.File)
			require.NoError(t, err)
			require.Len(t, file.Acceptances, len(certificate.Acceptances))
		})
	}
}

// acceptedAgain is certificate as a frame carries it, every acceptance signed
// again by its party a millisecond later: the same certificate with another
// valid set of acceptances.
func acceptedAgain(
	t *testing.T, parties []backuptest.Party, certificate *artifacts.AccountCertificate,
) pairing.CertificateFrame {
	t.Helper()

	frame := pairing.CertificateFrame{Canonical: certificate.Canonical(), Acceptances: nil}

	for _, acceptance := range certificate.Acceptances {
		index := slices.IndexFunc(parties, func(party backuptest.Party) bool {
			return party.ID.UUID() == acceptance.SignerID
		})
		require.GreaterOrEqual(t, index, 0, "no party signed acceptance of %s", acceptance.SignerID)

		again := *acceptance
		again.CreatedAtUnixMs++
		again.IdentitySignature = nil

		signature, err := parties[index].Custodian.SignCertificateAcceptance(
			t.Context(), domainsigner.CertificateAcceptanceCanonical(again.Canonical()))
		require.NoError(t, err)

		frame.Acceptances = append(frame.Acceptances, pairing.SignedArtifact{
			Canonical: again.Canonical(), IdentitySignature: signature,
		})
	}

	return frame
}

// The same certificate delivered again with another valid set of
// acceptances is a repeat: its hash leaves the acceptances out, and the file
// stored first stays.
func TestARedeliveredCertificateWritesNoSecondRow(t *testing.T) {
	t.Parallel()

	live, made := joinedNode(t, currentShape())
	histories := live.histories(t)

	require.Equal(t, transfer.RecordedStored,
		record(t, histories, made.account.ID, frameOf(made.account.Certificate)))

	first := live.rows(t)
	again := acceptedAgain(t, made.holders, made.account.Certificate)
	require.NotEqual(t, frameOf(made.account.Certificate), again)

	require.Equal(t, transfer.RecordedRepeated, record(t, histories, made.account.ID, again))
	require.Equal(t, first, live.rows(t), "the file stored first stays")
}

// putHistory stores history as the node's history row, in one unit after
// the lock of its vault.
func (nd *node) putHistory(t *testing.T, history transfer.History) {
	t.Helper()

	nd.inOwnerUnit(t, func(ctx context.Context) {
		handle := postgres.NewHandle(nd.database.Fixtures(t))

		_, _, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, history.VaultID)
		require.NoError(t, err)

		stored, err := postgres.NewHistoryRepo(handle).Put(ctx, history)
		require.NoError(t, err)
		require.True(t, stored)
	})
}

// historyOf is the history row of later, an account certified under
// version.
func historyOf(later backuptest.Account, version artifacts.VaultManifest) transfer.History {
	return transfer.History{
		AccountID: later.ID, KeyEpoch: later.Certificate.KeyEpoch, VaultID: ids.VaultID(version.VaultID),
		VaultHash: version.Hash(), CertificateHash: later.Certificate.Hash(), File: later.Certificate.EncodeFile(),
		StoredAt: time.Now().UTC(),
	}
}

// A certificate the account has a row of is a repeat whatever the epoch of
// the account's greatest row: with rows at key epochs 0 and 1, the
// certificate of epoch 0 sent again is answered without verifying it.
func TestARepeatIsFoundByItsHashAtAnyEpoch(t *testing.T) {
	t.Parallel()

	live, made := joinedNode(t, currentShape())
	histories := live.histories(t)
	frame := frameOf(made.account.Certificate)

	require.Equal(t, transfer.RecordedStored, record(t, histories, made.account.ID, frame))
	live.putHistory(t, historyOf(backuptest.Recertified(t, made.account, made.first, 1), made.first))

	before := live.rows(t)
	live.derived.Store(0)

	require.Equal(t, transfer.RecordedRepeated, record(t, histories, made.account.ID, frame))
	require.Zero(t, live.derived.Load(), "a repeat is not verified again")
	require.Equal(t, before, live.rows(t))
}

// A node without the account's state starts a try from the history row it
// would take as the account's state, here the later of two on one version,
// and a node that holds the account from its active certificate, though it
// holds a history row of the account at a greater key epoch.
func TestTheBaseIsTheStateTheNodeWouldTake(t *testing.T) {
	t.Parallel()

	t.Run("without state", func(t *testing.T) {
		t.Parallel()

		made := newHolderWorld(t)
		later := backuptest.Recertified(t, made.account, made.first, 1)
		made.live.putHistory(t, historyOf(later, made.first))

		requireAnswersNothing(t,
			admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(2), 1)), "")

		stored, found := made.live.try(t, made.account.ID, 2)
		require.True(t, found)
		require.Equal(t, later.Certificate.Hash(), stored.BaseCertificateHash)
		require.Equal(t, uint64(1), stored.BaseKeyEpoch)
	})

	t.Run("held", func(t *testing.T) {
		t.Parallel()

		made := keptHolderWorld(t)
		require.Equal(t, transfer.RecordedStored,
			record(t, made.live.histories(t), made.account.ID, frameOf(made.account.Certificate)))
		made.live.putHistory(t, historyOf(backuptest.Recertified(t, made.account, made.first, 1), made.first))

		outcome := admitManifest(t, made.live.transfers(t), manifestDoor(made.manifest(1), 0))
		require.Nil(t, outcome.Refusal)

		stored, found := made.live.try(t, made.account.ID, 1)
		require.True(t, found)
		require.Equal(t, made.account.Certificate.Hash(), stored.BaseCertificateHash)
		require.Equal(t, uint64(0), stored.BaseKeyEpoch)
	})
}

// An account row that appears between the first judgement and the unit
// that stores changes nothing: the certificate is stored as history.
func TestAnAccountRowAppearingMeanwhileStoresItsHistory(t *testing.T) {
	t.Parallel()

	live, made := joinedNode(t, currentShape())
	locker := &watchedLocker{
		VaultLocker: postgres.NewVaultRepo(live.worker), once: sync.Once{},
		before: func() {
			live.holdAccountAs(t, made.account.ID, made.account.Manifest, made.first, account.StateProvisioning)
		},
	}

	require.Equal(t, transfer.RecordedStored,
		record(t, live.historiesLocking(t, locker), made.account.ID, frameOf(made.account.Certificate)))
	require.Len(t, live.rows(t), 1)

	_, held, err := postgres.NewAccountRepo(live.worker).GetByAccountID(t.Context(), made.account.ID)
	require.NoError(t, err)
	require.True(t, held, "the account row did not appear")
}

// A certificate that continues another is kept as history only when it
// continues its predecessor. A node that holds the predecessor in the
// account's history checks the certificate against it: one whose key
// differs from the predecessor's passes every check of its own and is
// refused, with no row, while the honest final certificate is stored. A
// node that does not hold the predecessor verifies the certificate on its
// own and stores it.
func TestTheHistoryRefusesACertificateThatDoesNotContinueItsPredecessor(t *testing.T) {
	t.Parallel()

	t.Run("with the predecessor in history", func(t *testing.T) {
		t.Parallel()

		made := newAccepting(t, transfertest.LayoutTwo)
		final := made.finalOf(t)
		forged := made.world.FinalUnderAnotherKey(t, made.draft)
		base := made.world.Account.Certificate

		require.True(t, forged.Verify(transfertest.Chains()).OK(), "vks-core refuses the forged certificate on its own")
		require.False(t, artifacts.VerifySuccessor(base, forged, transfertest.Chains()).OK(),
			"the forged certificate continues its base")

		histories := made.world.Histories(t, made.kept)
		require.Equal(t, transfer.RecordedRefused, record(t, histories, made.world.Account.ID, frameOf(forged)))
		requireNoHistory(t, made.kept, made.world.Account.ID, forged.Hash())

		require.Equal(t, transfer.RecordedStored, record(t, histories, made.world.Account.ID, frameOf(final)))
	})

	t.Run("without the predecessor in history", func(t *testing.T) {
		t.Parallel()

		live := newNode(t, currentShape())
		made := live.vaultOfOthers(t)
		continuing := backuptest.ContinuingAccount(t, made.holders, made.first, chains(new(atomic.Int32)),
			1, made.account.Certificate.Hash())
		backuptest.StoreFinalSuccessor(t, live.database, live.self, made.joining)

		require.Equal(t, transfer.RecordedStored, record(t, live.histories(t), continuing.ID,
			frameOf(continuing.Certificate)))

		stored, found, err := postgres.NewHistoryRepo(live.worker).ByHash(t.Context(), continuing.ID,
			continuing.Certificate.Hash())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, uint64(1), stored.KeyEpoch)
	})
}

// requireNoHistory fails the test when party's history of accountID holds
// the certificate with hash.
func requireNoHistory(t *testing.T, party *transfertest.Party, accountID ids.AccountID, hash string) {
	t.Helper()

	_, found, err := postgres.NewHistoryRepo(party.Worker).ByHash(t.Context(), accountID, hash)
	require.NoError(t, err)
	require.False(t, found, "the history holds the refused certificate")
}

// finalOf is the honest final certificate of the draft, assembled by the
// world from the acceptance every holder of the current version answered
// the draft with.
func (a accepting) finalOf(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	complete := a.completeOf(t)
	acceptances := make([]artifact.Signed, 0, len(complete.Acceptances))

	for _, acceptance := range complete.Acceptances {
		acceptances = append(acceptances, artifact.Signed{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return a.world.Final(t, a.draft, acceptances...)
}
