package backupservice_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The service runs against a real database under the signer process's own
// role, with a real library backend and the node's real custodian. Every
// vault comes from the backup fixture's builders, but for one row the
// product never writes (unexpectedRow).

// chains is the set the fixture's EVM account is certified under.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func chains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

// shape is how the vaults and accounts a test stores are made: the first
// version of a vault, and the certificate of an account made on it. built
// names the same shape among the certified nodes built once per binary.
type shape struct {
	first   func(pgtest.Setup, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest
	certify func(pgtest.Setup, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account
	built   backuptest.Shape
}

// currentShape is the shape the product makes a new vault and a new account
// in: a first version that names seats, a certificate of the second layout.
func currentShape() shape {
	return shape{first: backuptest.FirstVersionV2, certify: backuptest.CertifiedAccount, built: backuptest.ShapeCurrent}
}

// earlierShape is the shape an earlier build made them in: a first-layout
// first version, a certificate of the first layout.
func earlierShape() shape {
	return shape{first: backuptest.FirstVersion, certify: backuptest.CertifiedAccountV1, built: backuptest.ShapeEarlier}
}

// mixedShape is an account this build certifies in a vault an earlier
// build made: a first-layout first version, a certificate of the second
// layout.
func mixedShape() shape {
	return shape{first: backuptest.FirstVersion, certify: backuptest.CertifiedAccount, built: backuptest.ShapeMixed}
}

// node is one signer's database and the parties around it: self is the
// node, all holds every party sorted by id (self among them) and others
// every party but self, in the same order. shape is how the vaults and
// accounts it stores are made.
type node struct {
	database *pgtest.Database
	owner    postgres.Handle
	worker   postgres.Handle
	self     backuptest.Party
	all      []backuptest.Party
	others   []backuptest.Party
	shape    shape
}

// newNode is a node whose vaults and accounts are made in the current shape.
func newNode(t *testing.T) *node {
	t.Helper()

	return newNodeIn(t, currentShape())
}

// partiesOfNode is how many parties there are around a node, the node
// among them.
const partiesOfNode = 5

// newNodeIn is a node whose vaults and accounts are made in made.
func newNodeIn(t *testing.T, made shape) *node {
	t.Helper()

	all := backuptest.NewParties(t, partiesOfNode)

	return nodeOn(t, pgtest.Clone(t), all, all[1], made)
}

// nodeOn is the node self over database, among all, whose vaults and
// accounts are made in made.
func nodeOn(
	t *testing.T, database *pgtest.Database, all []backuptest.Party, self backuptest.Party, made shape,
) *node {
	t.Helper()

	owner := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	pool := database.Pool(t, pgtest.Worker, 4)

	others := make([]backuptest.Party, 0, len(all)-1)
	for _, party := range all {
		if party.ID != self.ID {
			others = append(others, party)
		}
	}

	live := &node{
		database: database, owner: owner, worker: postgres.NewHandle(pool), self: self, all: all, others: others,
		shape: made,
	}

	return live
}

// ── what the node's database holds ───────────────────────────────────────

// certified stores a two-of-three first version held by the node and two
// others, accepted, with one certified account active on it.
func (nd *node) certified(t *testing.T) artifacts.VaultManifest {
	t.Helper()

	holders := nd.all[:3]
	version := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	account := nd.shape.certify(t, holders, version, chains())

	backuptest.StoreNode(t, nd.database, nd.self, version, &account)

	return version
}

// joined stores a vault the node joined as a newcomer: three others hold its
// first version, and the node takes the third one's seat in the next.
func (nd *node) joined(t *testing.T) artifacts.LineageEntry {
	t.Helper()

	holders := nd.others[:3]
	first := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	entry := backuptest.Successor(t, first, holders[:2], nd.self, holders[2].ID)

	backuptest.StoreFinalSuccessor(t, nd.database, nd.self, entry)

	return entry
}

// replaced stores a vault the node joined and then gave its seat up in: a
// later version gives the seat to another party.
func (nd *node) replaced(t *testing.T) ids.VaultID {
	t.Helper()

	entry := nd.joined(t)
	nd.replaceSeat(t, entry)

	return ids.VaultID(entry.Manifest.VaultID)
}

// replaceSeat has the vault the node joined through entry give the node's
// seat to another party, in a version that becomes final for the node.
func (nd *node) replaceSeat(t *testing.T, entry artifacts.LineageEntry) {
	t.Helper()

	backuptest.StoreFinalSuccessor(t, nd.database, nd.self, nd.removing(t, entry))
}

// removing is a version following entry, the vault the node joined, that
// gives the node's seat to another party.
func (nd *node) removing(t *testing.T, entry artifacts.LineageEntry) artifacts.LineageEntry {
	t.Helper()

	return backuptest.Successor(t, entry.Manifest, nd.others[:2], nd.others[3], nd.self.ID)
}

// seatGivenUp stores a vault the node joined and then gave its seat up in
// while its current final version still seats it, as the node does on a
// conflicting final version that removes it: only its membership says so.
func (nd *node) seatGivenUp(t *testing.T) ids.VaultID {
	t.Helper()

	entry := nd.joined(t)
	backuptest.GiveUpSeat(t, nd.database, nd.self, nd.removing(t, entry))

	return ids.VaultID(entry.Manifest.VaultID)
}

// restored stores a vault the node joined, marked as restored from a backup.
func (nd *node) restored(t *testing.T) ids.VaultID {
	t.Helper()

	vaultID := ids.VaultID(nd.joined(t).Manifest.VaultID)
	nd.markRestored(t, vaultID)

	return vaultID
}

func (nd *node) markRestored(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	nd.inOwnerUnit(t, func(ctx context.Context) {
		vaults := postgres.NewVaultRepo(nd.owner)

		_, found, err := vaults.GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found)

		affected, err := vaults.SetRestoredFromBackup(ctx, vaultID, true, time.Now().UTC())
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)
	})
}

// unexpectedRow stores a vault the node joined, then records its depth one
// past the final versions it holds, so the node reads no current final
// version of it. The product never writes such a row; the service must
// neither panic on it nor issue it a key.
func (nd *node) unexpectedRow(t *testing.T) ids.VaultID {
	t.Helper()

	vaultID := ids.VaultID(nd.joined(t).Manifest.VaultID)

	_, err := nd.database.Owner.Exec(t.Context(),
		"UPDATE vaults SET final_sequence = final_sequence + 1 WHERE vault_id = $1", vaultID.UUID())
	require.NoError(t, err)

	return vaultID
}

// firstVersion stores, with store (a backuptest first-version builder), the
// first version of a vault held by the node and two others.
func (nd *node) firstVersion(
	t *testing.T, store func(*testing.T, *pgtest.Database, backuptest.Party, artifacts.VaultManifest),
) ids.VaultID {
	t.Helper()

	holders := nd.all[:3]
	version := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	store(t, nd.database, nd.self, version)

	return ids.VaultID(version.VaultID)
}

// joining stores a vault the node is still joining: a proposal giving the
// node a seat of a vault three others hold, its managers undecided.
func (nd *node) joining(t *testing.T) ids.VaultID {
	t.Helper()

	holders := nd.others[:3]
	first := nd.shape.first(t, holders, backuptest.AnyTwo(holders))
	entry := backuptest.Successor(t, first, holders[:2], nd.self, holders[2].ID)

	backuptest.StoreJoining(t, nd.database, nd.self, entry)

	return ids.VaultID(first.VaultID)
}

func (nd *node) inOwnerUnit(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()

	require.NoError(t, postgres.NewManager(nd.owner).Do(t.Context(), func(ctx context.Context) error {
		fn(ctx)

		return nil
	}))
}

// storedKeys reads every recovery key row of the node.
func (nd *node) storedKeys(t *testing.T) []storedKey {
	t.Helper()

	rows, err := nd.database.Owner.Query(t.Context(),
		"SELECT vault_id, issue, announcement_canonical FROM recovery_keys ORDER BY vault_id, issue")
	require.NoError(t, err)

	defer rows.Close()

	var stored []storedKey

	for rows.Next() {
		var key storedKey
		require.NoError(t, rows.Scan(&key.vaultID, &key.issue, &key.announcement))

		stored = append(stored, key)
	}

	require.NoError(t, rows.Err())

	return stored
}

type storedKey struct {
	vaultID      [16]byte
	issue        int64
	announcement []byte
}

// issuedEvents reads the payload hash of every recovery_key_issued event of
// the vault.
func (nd *node) issuedEvents(t *testing.T, vaultID ids.VaultID) []string {
	t.Helper()

	rows, err := nd.database.Owner.Query(t.Context(), `
		SELECT event_payload_hash FROM audit_events
		WHERE event_type = 'recovery_key_issued' AND vault_id = $1 AND account_id IS NULL
		ORDER BY sequence`, vaultID.UUID())
	require.NoError(t, err)

	defer rows.Close()

	var hashes []string

	for rows.Next() {
		var hash string
		require.NoError(t, rows.Scan(&hash))

		hashes = append(hashes, hash)
	}

	require.NoError(t, rows.Err())

	return hashes
}

// ── the service ──────────────────────────────────────────────────────────

// keysOption changes what node.keys composes.
type keysOption func(*backupservice.KeysParams)

// keys composes the service over the node's database under the signer
// process's role, with the node's own backend and custodian.
func (nd *node) keys(t *testing.T, options ...keysOption) *backupservice.Keys {
	t.Helper()

	params := backupservice.KeysParams{
		Manager:  postgres.NewManager(nd.worker),
		Vaults:   postgres.NewVaultRepo(nd.worker),
		Versions: postgres.NewVaultVersionRepo(nd.worker),
		Keys:     postgres.NewRecoveryKeyRepo(nd.worker),
		Library:  nd.self.Backend,
		Custody:  custody{custodian: nd.self.Custodian},
		Signer:   nd.self.Custodian,
		Auditor:  auditservice.NewChain(postgres.NewAuditEventRepo(nd.worker), nd.self.Custodian),
		Now:      func() time.Time { return time.Now().UTC() },
	}

	for _, option := range options {
		option(&params)
	}

	keys, err := backupservice.NewKeys(params)
	require.NoError(t, err)

	return keys
}

// custody is the node's recovery and material custodians under the port's
// names, as the signer process composes them.
type custody struct {
	custodian *keyprotector.SignerCustodian
}

func (c custody) SealRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return c.custodian.Recovery().Seal(ctx, binding, plaintext)
}

func (c custody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	return c.custodian.Material().Open(ctx, binding, sealed)
}

// watchedManager counts the units and consistent reads open through it.
type watchedManager struct {
	backupservice.Manager

	open atomic.Int32
}

func (m *watchedManager) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	return m.Manager.DoOutermost(ctx, func(ctx context.Context) error {
		m.open.Add(1)
		defer m.open.Add(-1)

		return fn(ctx)
	})
}

func (m *watchedManager) DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error {
	return m.Manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		m.open.Add(1)
		defer m.open.Add(-1)

		return fn(ctx)
	})
}

// watchedLibrary counts the recovery keys generated through it and keeps
// every private key it handed out, so a test can see what became of them.
// Its before hook, when set, runs ahead of each generation.
type watchedLibrary struct {
	backupservice.Library

	mu        sync.Mutex
	generated []*secret.Buf
	before    func()
}

func (l *watchedLibrary) GenerateRecoveryKey(ctx context.Context) ([]byte, *secret.Buf, error) {
	if l.before != nil {
		l.before()
	}

	public, private, err := l.Library.GenerateRecoveryKey(ctx)

	l.mu.Lock()
	defer l.mu.Unlock()

	if private != nil {
		l.generated = append(l.generated, private)
	}

	return public, private, err
}

func (l *watchedLibrary) calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.generated)
}

func (l *watchedLibrary) keys() []*secret.Buf {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]*secret.Buf(nil), l.generated...)
}

// watchedCustody runs its before hook ahead of each seal, and seal in place
// of sealing, each when set.
type watchedCustody struct {
	backupservice.Custody

	before func(plaintext *secret.Buf)
	seal   func(plaintext *secret.Buf) (secret.Sealed, error)
}

func (c *watchedCustody) SealRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	if c.before != nil {
		c.before(plaintext)
	}

	if c.seal != nil {
		return c.seal(plaintext)
	}

	return c.Custody.SealRecoveryKey(ctx, binding, plaintext)
}

// watchedSigner counts the announcements signed through it; it runs its
// before hook ahead of each, and sign in place of signing, each when set.
type watchedSigner struct {
	backupservice.Signer

	signed atomic.Int32
	before func(vaultID ids.VaultID)
	sign   func() (artifact.Signed, error)
}

func (s *watchedSigner) SignRecoveryKey(
	ctx context.Context, vaultID ids.VaultID, issue uint64, held []uint64, publicKey []byte, createdAtUnixMs int64,
) (artifact.Signed, error) {
	s.signed.Add(1)

	if s.before != nil {
		s.before(vaultID)
	}

	if s.sign != nil {
		return s.sign()
	}

	return s.Signer.SignRecoveryKey(ctx, vaultID, issue, held, publicKey, createdAtUnixMs)
}

// listingStore lists every vault row of the node as without a key, so the
// service's own judgement, not the store's filter, decides each one.
type listingStore struct {
	backupservice.KeyStore

	database *pgtest.Database
}

func (s listingStore) VaultsWithoutKey(ctx context.Context, after ids.VaultID, limit int32) ([]ids.VaultID, error) {
	rows, err := s.database.Owner.Query(ctx,
		"SELECT vault_id FROM vaults WHERE vault_id > $1 ORDER BY vault_id LIMIT $2", after.UUID(), limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	var listed []ids.VaultID

	for rows.Next() {
		var id uuid.UUID

		err = rows.Scan(&id)
		if err != nil {
			return nil, err
		}

		listed = append(listed, ids.VaultID(id))
	}

	return listed, rows.Err()
}

// failingCustody refuses to seal the recovery key of the vaults in failing
// and records the vault of every seal it was asked for.
type failingCustody struct {
	backupservice.Custody

	mu      sync.Mutex
	failing map[ids.VaultID]bool
	asked   []ids.VaultID
}

var errSealRefused = errors.New("the custodian refused to seal")

func (c *failingCustody) SealRecoveryKey(
	ctx context.Context, binding domainsigner.RecoveryKeyBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	c.mu.Lock()
	c.asked = append(c.asked, binding.VaultID)
	failing := c.failing[binding.VaultID]
	c.mu.Unlock()

	if failing {
		return secret.Sealed{}, errSealRefused
	}

	return c.Custody.SealRecoveryKey(ctx, binding, plaintext)
}

// takeAsked returns the vaults asked for since the last call.
func (c *failingCustody) takeAsked() []ids.VaultID {
	c.mu.Lock()
	defer c.mu.Unlock()

	asked := c.asked
	c.asked = nil

	return asked
}

// failingVersions counts the memory reads through it and, for the vault
// failAt, runs fail first and answers its error when it has one.
type failingVersions struct {
	backupservice.Versions

	failAt ids.VaultID
	fail   func() error
	reads  int
}

func (v *failingVersions) LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
	v.reads++

	if vaultID == v.failAt {
		err := v.fail()
		if err != nil {
			return vault.Memory{}, err
		}
	}

	return v.Versions.LoadMemory(ctx, vaultID)
}

// requireAnnounced checks that key is the node's first recovery key of the
// vault and that its announcement says so under the node's identity.
func requireAnnounced(t *testing.T, self backuptest.Party, vaultID ids.VaultID, key backup.OwnKey) {
	t.Helper()

	require.Equal(t, vaultID, key.VaultID)
	require.Equal(t, uint64(1), key.Issue)

	announced, err := artifacts.DecodeRecoveryKey(key.Announcement.Canonical)
	require.NoError(t, err)

	announced.IdentitySignature = key.Announcement.IdentitySignature
	require.NoError(t, announced.Verify(self.Identity.IdentityPublicKey))

	require.Equal(t, vaultID.UUID(), announced.VaultID)
	require.Equal(t, self.ID.UUID(), announced.SignerID)
	require.Equal(t, uint64(1), announced.Issue)
	require.Equal(t, []uint64{1}, announced.HeldIssues)
	require.Equal(t, key.PublicKey, announced.PublicKey)
	require.Equal(t, key.CreatedAt.UnixMilli(), announced.CreatedAtUnixMs)
}

// requireZeroed checks that every private key the library handed out was
// zeroed.
func requireZeroed(t *testing.T, keys []*secret.Buf) {
	t.Helper()

	require.NotEmpty(t, keys, "no recovery key was generated")

	for _, key := range keys {
		require.NotZero(t, key.Len(), "an emptied buffer would pass this trivially")
		require.True(t, allZero(key.Bytes()), "a recovery private key outlived the call that generated it")
	}
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}

	return true
}
