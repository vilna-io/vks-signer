package transferservice_test

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
)

// The admission over real storage, as the signer worker's login: what only
// the database can show, namely that the rows a refusal must not touch stay
// as they were, that the writes of an admission satisfy the table's own
// rules, and that the inputs the judgement needs are read from the chain the
// node stores as the product stores it.

// liveWorld is a vault of five parties: the first version held by a, b and
// c under two of three; the second gives c's seat to n; the third gives n's
// seat to m. An account made under the first version stands at key epoch 0
// there, and one made under the second version stands at key epoch 0 there.
type liveWorld struct {
	a, b, c, n, m worldtest.Party
	first         artifacts.VaultManifest
	second        artifacts.LineageEntry
	third         artifacts.LineageEntry
	account       *artifacts.AccountCertificate
	laterAccount  *artifacts.AccountCertificate
}

func newLiveWorld(t *testing.T) liveWorld {
	t.Helper()

	parties := worldtest.NewParties(t, 5)
	live := liveWorld{a: parties[0], b: parties[1], c: parties[2], n: parties[3], m: parties[4]}
	holders := []worldtest.Party{live.a, live.b, live.c}

	live.first = worldtest.FirstVersion(t, holders, worldtest.AnyTwo(holders))
	live.second = worldtest.Successor(t, live.first, []worldtest.Party{live.a, live.b}, live.n, live.c.ID)
	live.third = worldtest.Successor(t, live.second.Manifest, []worldtest.Party{live.a, live.b}, live.m, live.n.ID)
	live.account = certificateUnder(live.first, ids.AccountID(uuid.New()))
	live.laterAccount = certificateUnder(live.second.Manifest, ids.AccountID(uuid.New()))

	return live
}

// certificateUnder is an account's final certificate at key epoch 0 under
// version, as the node stores it. Its signatures are not the subject here:
// the node verified a certificate before it stored it, and the admission
// reads what it stored.
func certificateUnder(version artifacts.VaultManifest, accountID ids.AccountID) *artifacts.AccountCertificate {
	now := time.Now().UTC()
	manifest := artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: accountID.UUID(), VaultHash: version.Hash(),
		AddressFormat: protocol.AddressFormatEVM, Suite: protocol.SuiteCBMPCEcdsaMPACv1, KeyEpoch: 0,
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}

	return &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: accountID.UUID(),
		VaultManifest: version, VaultHash: version.Hash(), AccountManifest: manifest,
		AccountManifestHash: manifest.Hash(), KeyEpoch: 0, DKGAttemptID: uuid.New(),
		PublicKey: append([]byte{0x02}, bytes.Repeat([]byte{0x09}, 32)...), Address: "0x0a0b0c0d",
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
	}
}

// liveNode is one node's database and the admission over it.
type liveNode struct {
	self     worldtest.Party
	database *pgtest.Database
	fixtures *pgxpool.Pool
	handle   postgres.Handle
	service  *transferservice.Transfers
}

// newLiveNode is self's node over db, with vaults standing in for the vault
// row lock when it is not nil.
func newLiveNode(
	t *testing.T, db *pgtest.Database, self worldtest.Party, vaults transferservice.VaultLocker,
) *liveNode {
	t.Helper()

	handle := postgres.NewHandle(db.Pool(t, pgtest.Worker, 3))
	node := &liveNode{self: self, database: db, fixtures: db.Fixtures(t), handle: handle}

	if vaults == nil {
		vaults = postgres.NewVaultRepo(handle)
	}

	node.service = transferservice.New(transferservice.Params{
		Manager: postgres.NewManager(handle), Vaults: vaults, Versions: postgres.NewVaultVersionRepo(handle),
		Settings: postgres.NewSettingsRepo(handle), Accounts: postgres.NewAccountRepo(handle),
		Epochs: postgres.NewEpochRepo(handle), Shares: postgres.NewKeyShareRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle), Counts: postgres.NewCountRepo(handle),
		Runs: postgres.NewCeremonyAttemptRepo(handle), Transactions: postgres.NewTransactionRepo(handle),
		ShareReader: signer.ProvideTransferShareReader(
			signer.ProvideMaterialCustody(self.Custodian), signer.ProvideMPCBackend(self.Backend)),
		Identity: self.Custodian, Signer: self.Custodian, Descriptors: self.Backend, Chains: testChains,
		Auditor: auditservice.NewChain(postgres.NewAuditEventRepo(handle), self.Custodian),
		Now:     func() time.Time { return time.Now().UTC() },
	})

	fixtures := postgres.NewSettingsRepo(postgres.NewHandle(node.fixtures))
	name, err := domainsettings.ParseName("signer-01")
	require.NoError(t, err)
	require.NoError(t, fixtures.SetName(t.Context(), name, time.Now().UTC()))
	require.NoError(t, fixtures.SetMaxAccounts(t.Context(), 10, time.Now().UTC()))

	return node
}

// stayer is a's node: it holds the first version and the second, the
// account active at key epoch 0 with its share, and the final certificate.
func stayer(t *testing.T, live liveWorld, vaults transferservice.VaultLocker) *liveNode {
	t.Helper()

	db := pgtest.Clone(t)
	worldtest.StoreAccepted(t, db, live.a, live.first)
	worldtest.StoreFinalSuccessor(t, db, live.a, live.second)

	node := newLiveNode(t, db, live.a, vaults)
	node.storeFinal(t, live.account)
	node.storeActiveAccount(t, live.account)
	node.storeShare(t, ids.AccountID(live.account.AccountID), 0, account.MaterialStateActive)

	return node
}

// newcomer is self's node after it joined the vault at entry, holding the
// final certificate base and no row of its account.
func newcomer(
	t *testing.T, self worldtest.Party, entry artifacts.LineageEntry, base *artifacts.AccountCertificate,
) *liveNode {
	t.Helper()

	db := pgtest.Clone(t)
	worldtest.StoreFinalSuccessor(t, db, self, entry)

	node := newLiveNode(t, db, self, nil)
	node.storeFinal(t, base)

	return node
}

// storeActiveAccount stores the node's row of the certificate's account,
// active at the certificate's key epoch, with its epoch row, in one unit: the
// two rows reference each other.
func (n *liveNode) storeActiveAccount(t *testing.T, certificate *artifacts.AccountCertificate) {
	t.Helper()

	manifest := certificate.AccountManifest
	family, ok := manifest.Family()
	require.True(t, ok)

	unit, err := n.fixtures.Begin(t.Context())
	require.NoError(t, err)

	defer func() { _ = unit.Rollback(t.Context()) }()

	_, err = unit.Exec(t.Context(), `INSERT INTO accounts (account_id, vault_id, address_format, chain_family, suite,
		key_epoch, state, manifest_canonical, account_manifest_hash, public_key, address, active_certificate_hash,
		created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, $10, $11, now(), now())`,
		certificate.AccountID, certificate.VaultManifest.VaultID, string(manifest.AddressFormat), string(family),
		string(manifest.Suite), int64(certificate.KeyEpoch), manifest.Canonical(), account.ManifestHash(manifest),
		certificate.PublicKey, certificate.Address, certificate.Hash())
	require.NoError(t, err)

	_, err = unit.Exec(t.Context(), `INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, $2, 'active', now(), now())`, certificate.AccountID, int64(certificate.KeyEpoch))
	require.NoError(t, err)
	require.NoError(t, unit.Commit(t.Context()))
}

func (n *liveNode) exec(t *testing.T, statement string, arguments ...any) {
	t.Helper()

	_, err := n.fixtures.Exec(t.Context(), statement, arguments...)
	require.NoError(t, err)
}

func (n *liveNode) count(t *testing.T, query string, arguments ...any) int {
	t.Helper()

	var count int
	require.NoError(t, n.fixtures.QueryRow(t.Context(), query, arguments...).Scan(&count))

	return count
}

// storeFinal stores certificate as a final the node holds without an
// acceptance of it, with the statement the node signed that it stored it.
func (n *liveNode) storeFinal(t *testing.T, certificate *artifacts.AccountCertificate) {
	t.Helper()

	handle := postgres.NewHandle(n.fixtures)
	row := finalRow(certificate, time.Now().UTC())

	statement, err := n.self.Custodian.SignCertificateStored(t.Context(), artifacts.CertificateStored{
		AccountID: certificate.AccountID, KeyEpoch: certificate.KeyEpoch, CertificateHash: certificate.Hash(),
		CreatedAtUnixMs: row.StoredAt.UnixMilli(),
	})
	require.NoError(t, err)

	row.Stored = &account.SignedArtifact{Canonical: statement.Canonical, Signature: statement.IdentitySignature}

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		stored, err := postgres.NewCertificateRepo(handle).PutFinal(ctx, row)
		require.NoError(t, err)
		require.True(t, stored, "the final certificate was not stored")

		return nil
	}))
}

// storeShare stores a share of the account at keyEpoch in state, with its
// epoch row when it is above 0, and the sealed bytes it stored.
func (n *liveNode) storeShare(
	t *testing.T,
	accountID ids.AccountID,
	keyEpoch int64,
	state account.MaterialState,
) []byte {
	t.Helper()

	if keyEpoch > 0 {
		n.exec(t, `INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, $2, 'attested', now(), now())`, accountID.UUID(), keyEpoch)
	}

	sealed := []byte(fmt.Sprintf("the sealed share at key epoch %d", keyEpoch))
	inserted, err := postgres.NewKeyShareRepo(postgres.NewHandle(n.fixtures)).Insert(t.Context(), &account.Material{
		AccountID: accountID, KeyEpoch: keyEpoch, State: state, AttemptID: ids.AttemptID(uuid.New()),
		SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
		PublicKey: append([]byte{0x02}, bytes.Repeat([]byte{0x09}, 32)...), OwnPublicShare: []byte{0x02, 0x01},
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	require.True(t, inserted, "the share at key epoch %d was not stored", keyEpoch)

	return sealed
}

// sealedAt reports whether the node holds a share of the account at keyEpoch
// in state whose sealed bytes are sealed.
func (n *liveNode) sealedAt(
	t *testing.T, accountID ids.AccountID, keyEpoch int64, state account.MaterialState, sealed []byte,
) bool {
	t.Helper()

	share, found, err := postgres.NewKeyShareRepo(n.handle).Get(t.Context(), accountID, keyEpoch)
	require.NoError(t, err)

	return found && share.State == state && bytes.Equal(share.SealedBytes, sealed)
}

// rows are the row counts of every table an admission writes.
type rows struct{ runs, epochs, accounts, shares, counts int }

func (n *liveNode) rows(t *testing.T) rows {
	t.Helper()

	return rows{
		runs:     n.count(t, `SELECT count(*) FROM ceremony_attempts`),
		epochs:   n.count(t, `SELECT count(*) FROM account_epochs`),
		accounts: n.count(t, `SELECT count(*) FROM accounts`),
		shares:   n.count(t, `SELECT count(*) FROM key_material`),
		counts:   n.count(t, `SELECT count(*) FROM account_counts`),
	}
}

// epochState is the state of the account's epoch row at keyEpoch.
func (n *liveNode) epochState(t *testing.T, accountID ids.AccountID, keyEpoch int64) account.EpochState {
	t.Helper()

	epoch, found, err := postgres.NewEpochRepo(n.handle).GetByAccountIDAndKeyEpoch(t.Context(), accountID, keyEpoch)
	require.NoError(t, err)
	require.True(t, found, "no epoch row at key epoch %d", keyEpoch)

	return epoch.State
}

// run is the node's run under attemptID.
func (n *liveNode) run(t *testing.T, attemptID ids.AttemptID) *account.Attempt {
	t.Helper()

	run, found, err := postgres.NewCeremonyAttemptRepo(n.handle).GetByAttemptID(t.Context(), attemptID)
	require.NoError(t, err)
	require.True(t, found)

	return run
}

// succeed records the run as one that stored its pending share at its key
// epoch, as a run does once it attested its key.
func (n *liveNode) succeed(t *testing.T, run *account.Attempt) []byte {
	t.Helper()

	n.exec(t, `UPDATE ceremony_attempts SET state = 'succeeded', started_at = now(), ended_at = now(),
		response_bytes = '\x01', response_hash = $2 WHERE attempt_id = $1`,
		run.AttemptID.UUID(), artifact.Hash([]byte{0x01}))
	n.exec(t, `UPDATE account_epochs SET state = 'attested' WHERE account_id = $1 AND key_epoch = $2`,
		run.AccountID.UUID(), run.KeyEpoch)

	sealed := []byte("the pending share of a run")
	inserted, err := postgres.NewKeyShareRepo(postgres.NewHandle(n.fixtures)).Insert(t.Context(), &account.Material{
		AccountID: run.AccountID, KeyEpoch: run.KeyEpoch, State: account.MaterialStatePending,
		AttemptID: run.AttemptID, SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
		PublicKey: []byte{0x02, 0x09}, OwnPublicShare: []byte{0x02, 0x01}, Suite: protocol.SuiteCBMPCEcdsaMPACv1,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	require.True(t, inserted, "the run's pending share was not stored")

	return sealed
}

// changeOf is a change of base's account at keyEpoch under entry, from the
// base at key epoch 0, run by a and b.
func (w liveWorld) changeOf(
	base *artifacts.AccountCertificate, entry artifacts.LineageEntry, keyEpoch uint64,
) transfer.ChangeFrame {
	now := time.Now().UTC()
	manifest := base.AccountManifest
	manifest.VaultHash, manifest.KeyEpoch = entry.Manifest.Hash(), keyEpoch
	manifest.CreatedAtUnixMs, manifest.ExpiresAtUnixMs = now.Add(-time.Minute).
		UnixMilli(),
		now.Add(time.Hour).
			UnixMilli()

	quorum := []ids.SignerID{w.a.ID, w.b.ID}
	slices.SortFunc(quorum, func(x, y ids.SignerID) int { return x.Compare(y) })

	return transfer.ChangeFrame{
		AccountID: ids.AccountID(base.AccountID), AttemptID: ids.AttemptID(uuid.New()),
		Manifest: manifest.Canonical(), Decoded: &manifest, KeyEpoch: keyEpoch, BaseKeyEpoch: 0,
		Quorum: quorum, StartsAtUnixMs: now.UnixMilli(), DeadlineUnixMs: now.Add(30 * time.Minute).UnixMilli(),
	}
}

func (n *liveNode) admit(t *testing.T, frame transfer.ChangeFrame) transfer.Admitted {
	t.Helper()

	admitted, err := n.service.AdmitChange(t.Context(), frame)
	require.NoError(t, err)

	return admitted
}

func TestAManifestRefusedAtTheFirstReadStoresNothing(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)
	before := node.rows(t)

	frame := live.changeOf(live.account, live.second, 1)
	frame.BaseKeyEpoch = 7

	admitted := node.admit(t, frame)

	require.Equal(t, transfer.ReasonBaseNotYet, admitted.Decision.Reason)
	require.Equal(t, before, node.rows(t))
}

// countSpender spends the account's run count before it takes the vault row
// lock, in a unit of its own: between the first judgement and the second.
type countSpender struct {
	*postgres.VaultRepo

	node      *liveNode
	accountID ids.AccountID
}

func (c countSpender) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	_, err := c.node.fixtures.Exec(ctx, `UPDATE account_counts SET runs = 32 WHERE account_id = $1`, c.accountID.UUID())
	if err != nil {
		return nil, false, err
	}

	return c.VaultRepo.GetLockByVaultID(ctx, vaultID)
}

func TestAManifestRefusedUnderTheLocksStoresNothing(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	accountID := ids.AccountID(live.account.AccountID)
	spender := &countSpender{node: nil, accountID: accountID}
	node := stayer(t, live, spender)
	spender.VaultRepo, spender.node = postgres.NewVaultRepo(node.handle), node
	node.exec(t, `INSERT INTO account_counts (account_id, runs, runs_expire_at, self_tests, self_tests_expire_at,
		acceptances, acceptances_expire_at, updated_at) VALUES ($1, 31, now() + interval '1 day', 0, now(), 0, now(), now())`,
		accountID.UUID())
	before := node.rows(t)

	admitted := node.admit(t, live.changeOf(live.account, live.second, 1))

	require.Equal(t, transfer.ReasonRunLimit, admitted.Decision.Reason)
	require.Equal(t, before, node.rows(t))
	require.Equal(t, 32, node.count(t, `SELECT runs FROM account_counts WHERE account_id = $1`, accountID.UUID()))
}

// A node new to the account holds it provisioning from its first admission,
// at the run's key epoch, with the base's public key and address, and counts
// it once under the account limit across two runs: under a limit of one
// account, the second run is admitted only because the account the first
// one holds is not counted again.
func TestANewHolderIsProvisioningFromAdmission(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := newcomer(t, live.n, live.second, live.account)
	fixtures := postgres.NewSettingsRepo(postgres.NewHandle(node.fixtures))
	require.NoError(t, fixtures.SetMaxAccounts(t.Context(), 1, time.Now().UTC()))

	accountID := ids.AccountID(live.account.AccountID)
	counted := func() int64 {
		count, err := postgres.NewAccountRepo(node.handle).CountNonterminal(t.Context())
		require.NoError(t, err)

		return count
	}

	for _, keyEpoch := range []uint64{1, 2} {
		admitted := node.admit(t, live.changeOf(live.account, live.second, keyEpoch))
		require.True(t, admitted.Decision.Admitted(), "key epoch %d: %s", keyEpoch, admitted.Decision.Reason)
		require.Equal(t, transfer.RoleNew, admitted.Decision.Role)

		held, found, err := postgres.NewAccountRepo(node.handle).GetByAccountID(t.Context(), accountID)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, account.StateProvisioning, held.State)
		require.Equal(t, int64(keyEpoch), held.KeyEpoch)
		require.Equal(t, live.account.Address, held.Address.Val)
		require.True(t, bytes.Equal(live.account.PublicKey, held.PublicKey), "the row does not hold the base's key")
		require.Equal(t, int64(1), counted())
		require.Equal(t, account.EpochStatePreparing, node.epochState(t, accountID, int64(keyEpoch)))
	}
}

// A run admitted again at the same key epoch under another attempt erases
// the pending share of the earlier run, sets the epoch row back to
// preparing, and leaves the active share as it was.
func TestARetryAtTheSameKeyEpochErasesThePendingShareAndResetsTheEpoch(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)
	accountID := ids.AccountID(live.account.AccountID)
	active := node.count(t, `SELECT count(*) FROM key_material WHERE state = 'active'`)

	first := node.admit(t, live.changeOf(live.account, live.second, 1))
	require.True(t, first.Decision.Admitted())

	pending := node.succeed(t, first.Run)
	require.True(t, node.sealedAt(t, accountID, 1, account.MaterialStatePending, pending))

	retry := node.admit(t, live.changeOf(live.account, live.second, 1))
	require.True(t, retry.Decision.Admitted())

	require.False(t, node.sealedAt(t, accountID, 1, account.MaterialStatePending, pending), "the pending share stayed")
	require.Equal(t, 0, node.count(t, `SELECT count(*) FROM key_material WHERE state = 'pending'`))
	require.Equal(t, active, node.count(t, `SELECT count(*) FROM key_material WHERE state = 'active'`))
	require.Equal(t, account.EpochStatePreparing, node.epochState(t, accountID, 1))
}

// A run at another key epoch erases the account's pending share and no
// accepted one: the share the node accepted at key epoch 2 and its active
// share stay byte for byte.
func TestARunAtAnotherKeyEpochErasesEveryPendingShareAndNoAcceptedOne(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)
	accountID := ids.AccountID(live.account.AccountID)

	first := node.admit(t, live.changeOf(live.account, live.second, 1))
	require.True(t, first.Decision.Admitted())

	pending := node.succeed(t, first.Run)
	accepted := node.storeShare(t, accountID, 2, account.MaterialStateAccepted)
	acceptance := []byte("this node's acceptance at key epoch 2")
	fixtures := postgres.NewHandle(node.fixtures)

	require.NoError(t, postgres.NewManager(fixtures).Do(t.Context(), func(ctx context.Context) error {
		stored, err := postgres.NewCertificateRepo(fixtures).PutAcceptance(ctx, &account.CertificateRow{
			AccountID: accountID, KeyEpoch: 2, VaultID: ids.VaultID(live.first.VaultID),
			VaultHash: live.second.Manifest.Hash(), CertificateHash: artifact.Hash([]byte("the certificate at 2")),
			Acceptance: &account.SignedBytes{Bytes: acceptance, Hash: artifact.Hash(acceptance)},
			AcceptedAt: time.Now().UTC(),
		})
		require.NoError(t, err)
		require.True(t, stored, "the acceptance at key epoch 2 was not stored")

		return nil
	}))

	active, found, err := postgres.NewKeyShareRepo(node.handle).Get(t.Context(), accountID, 0)
	require.NoError(t, err)
	require.True(t, found)

	admitted := node.admit(t, live.changeOf(live.account, live.second, 3))
	require.True(t, admitted.Decision.Admitted(), "%s", admitted.Decision.Reason)

	require.False(t, node.sealedAt(t, accountID, 1, account.MaterialStatePending, pending), "the pending share stayed")
	require.True(t, node.sealedAt(t, accountID, 2, account.MaterialStateAccepted, accepted), "the accepted share moved")
	require.True(t, node.sealedAt(t, accountID, 0, account.MaterialStateActive, active.SealedBytes),
		"the active share moved")
}

// A run of another attempt ends the account's live run as replaced, in a
// form the table's lifecycle rule holds, and names it.
func TestARunOfAnotherAttemptEndsTheLiveRun(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)

	first := node.admit(t, live.changeOf(live.account, live.second, 1))
	require.True(t, first.Decision.Admitted())
	require.Nil(t, first.Replaced)

	second := node.admit(t, live.changeOf(live.account, live.second, 2))
	require.True(t, second.Decision.Admitted())
	require.NotNil(t, second.Replaced)
	require.Equal(t, first.Run.AttemptID, *second.Replaced)

	ended := node.run(t, first.Run.AttemptID)
	require.Equal(t, account.AttemptStateFailed, ended.State)
	require.Equal(t, string(account.AttemptFailureReplaced), ended.ErrorCode.Val)
	require.True(t, ended.StartedAt.Valid)
	require.True(t, ended.EndedAt.Valid)
	require.Equal(t, account.AttemptStatePending, node.run(t, second.Run.AttemptID).State)
}

// lockCounter counts the units that reach the vault row lock.
type lockCounter struct {
	*postgres.VaultRepo

	locks *atomic.Int64
}

func (c lockCounter) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	c.locks.Add(1)

	return c.VaultRepo.GetLockByVaultID(ctx, vaultID)
}

// A run count spent within its window, as the first read finds it, refuses
// the run before any unit: no vault row is locked and nothing is stored.
func TestASpentRunCountAtTheFirstReadStoresNothing(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	counter := &lockCounter{VaultRepo: nil, locks: &atomic.Int64{}}
	node := stayer(t, live, counter)
	counter.VaultRepo = postgres.NewVaultRepo(node.handle)
	node.exec(t, `INSERT INTO account_counts (account_id, runs, runs_expire_at, self_tests, self_tests_expire_at,
		acceptances, acceptances_expire_at, updated_at) VALUES ($1, 32, now() + interval '1 day', 0, now(), 0, now(), now())`,
		live.account.AccountID)
	before := node.rows(t)

	admitted := node.admit(t, live.changeOf(live.account, live.second, 1))

	require.Equal(t, transfer.OutcomeRefused, admitted.Decision.Outcome)
	require.Equal(t, transfer.ReasonRunLimit, admitted.Decision.Reason)
	require.Zero(t, counter.locks.Load(), "a refusal at the first read opened a unit")
	require.Equal(t, before, node.rows(t))
}

// The attempt id of a run that ended names that run: another request under
// it is refused and stores nothing, and the same request repeats the ended
// run.
func TestAnAttemptIDOfAnEndedRunIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)

	frame := live.changeOf(live.account, live.second, 1)
	require.True(t, node.admit(t, frame).Decision.Admitted())
	require.True(t, node.admit(t, live.changeOf(live.account, live.second, 2)).Decision.Admitted())

	before := node.rows(t)
	reused := live.changeOf(live.account, live.second, 3)
	reused.AttemptID = frame.AttemptID

	refused := node.admit(t, reused)
	require.Equal(t, transfer.ReasonAttemptReused, refused.Decision.Reason)
	require.Equal(t, before, node.rows(t))

	repeated := node.admit(t, frame)
	require.Equal(t, transfer.OutcomeRepeat, repeated.Decision.Outcome)
	require.Equal(t, account.AttemptStateFailed, repeated.Run.State)
	require.Equal(t, before, node.rows(t))
}

// A node that joined its vault at the third version is admitted to a change
// whose base certificate stands under the second: the base's version is a
// final version of the chain the node stores, below its current one, though
// the node never held it.
func TestAHolderThatJoinedAtTheThirdVersionIsAdmittedOnABaseUnderTheSecond(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := newcomer(t, live.m, live.third, live.laterAccount)

	admitted := node.admit(t, live.changeOf(live.laterAccount, live.third, 1))

	require.True(t, admitted.Decision.Admitted(), "%s", admitted.Decision.Reason)
	require.Equal(t, transfer.RoleNew, admitted.Decision.Role)
}
