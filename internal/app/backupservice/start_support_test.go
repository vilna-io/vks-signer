package backupservice_test

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// ── the clock ────────────────────────────────────────────────────────────

// clock is the node's clock as a test sets it, in whole milliseconds.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func newClock() *clock {
	return &clock{mu: sync.Mutex{}, at: time.Now().UTC().Truncate(time.Millisecond)}
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.at
}

func (c *clock) advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.at = c.at.Add(by)
}

// ── the service ──────────────────────────────────────────────────────────

// accountReader is the node's account, share and certificate repositories
// under the port's names, as the signer process composes them.
type accountReader struct {
	accounts     *postgres.AccountRepo
	materials    *postgres.MaterialRepo
	certificates *postgres.CertificateRepo
}

func newAccountReader(handle postgres.Handle) accountReader {
	return accountReader{
		accounts:     postgres.NewAccountRepo(handle),
		materials:    postgres.NewMaterialRepo(handle),
		certificates: postgres.NewCertificateRepo(handle),
	}
}

func (r accountReader) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	return r.accounts.GetByAccountID(ctx, accountID)
}

func (r accountReader) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	return r.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

func (r accountReader) Certificate(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Certificate, bool, error) {
	return r.certificates.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

// historySwitch keeps every certificate it is handed as history, as the
// switch of a node that takes no state from it does: the round is then
// judged as without a switch. The node's rows are written by the fixture,
// never by a switch here.
type historySwitch struct{}

func (historySwitch) Take(context.Context, ids.AccountID, pairing.CertificateFrame) (transfer.Switched, error) {
	return transfer.Switched{Outcome: transfer.SwitchOutcomeHistory, Acceptance: nil, Refusal: nil}, nil
}

// roundsOption changes what node.rounds composes.
type roundsOption func(*backupservice.RoundsParams)

// rounds composes the service over the node's database under the signer
// process's role, with the node's own backend and custodian.
func (nd *node) rounds(t *testing.T, now func() time.Time, options ...roundsOption) *backupservice.Rounds {
	t.Helper()

	params := backupservice.RoundsParams{
		Manager:   postgres.NewManager(nd.worker),
		Vaults:    postgres.NewVaultRepo(nd.worker),
		Versions:  postgres.NewVaultVersionRepo(nd.worker),
		Keys:      postgres.NewRecoveryKeyRepo(nd.worker),
		Backups:   postgres.NewBackupRepo(nd.worker),
		Copies:    postgres.NewBackupRepo(nd.worker),
		Results:   postgres.NewBackupRepo(nd.worker),
		Inventory: postgres.NewBackupRepo(nd.worker),
		Accounts:  newAccountReader(nd.worker),
		Library:   nd.self.Backend,
		Custody:   custody{custodian: nd.self.Custodian},
		Signer:    nd.self.Custodian,
		Auditor:   auditservice.NewChain(postgres.NewAuditEventRepo(nd.worker), nd.self.Custodian),
		Switches:  historySwitch{},
		Chains:    chains(),
		Now:       now,
	}

	for _, option := range options {
		option(&params)
	}

	rounds, err := backupservice.NewRounds(params)
	require.NoError(t, err)

	return rounds
}

// ── the world a round starts in ──────────────────────────────────────────

// world is a node holding a seat in a vault, with its own recovery key
// issued, and the other holders' announcements of their keys. first is the
// vault's first version, current the node's current final version and
// members its holders, the node among them.
type world struct {
	*node

	clock     *clock
	first     artifacts.VaultManifest
	account   backuptest.Account
	vaultID   ids.VaultID
	own       backup.OwnKey
	current   artifacts.VaultManifest
	members   []backuptest.Party
	announced map[ids.SignerID]pairing.SignedArtifact
	// certificate is the certificate frame each frame carries: nil for a
	// node that holds the account.
	certificate *pairing.CertificateFrame
	minted      int
}

// newWorld is the node B of a two-of-three vault {A, B, C} holding the
// vault's certified account, with its recovery key issued, all of it made
// in the current shape.
func newWorld(t *testing.T) *world {
	t.Helper()

	return newWorldIn(t, currentShape())
}

// newWorldIn is newWorld's node with the vault and the account made in
// made. The parties, the vault and the account come from the certified
// node built once per test binary; the node's recovery key and the other
// holders' announcements are the test's own.
func newWorldIn(t *testing.T, made shape) *world {
	t.Helper()

	certified := backuptest.CertifiedNode(t, backuptest.NodeVariant{
		Parties: partiesOfNode, Shape: made.built, Seat: backuptest.SeatHolder,
	})
	base := nodeOn(t, certified.Database, certified.Parties, certified.Self, made)

	built := &world{
		node: base, clock: newClock(), first: certified.First, account: certified.Account,
		vaultID: ids.VaultID(certified.First.VaultID), current: certified.First,
		members: slices.Clone(certified.Holders), announced: map[ids.SignerID]pairing.SignedArtifact{},
	}

	built.own = built.issueOwnKey(t)

	for _, party := range certified.Holders {
		if party.ID != base.self.ID {
			built.announced[party.ID] = built.announce(t, party, built.vaultID, 1,
				backuptest.RecoveryPublicKey(t, party))
		}
	}

	return built
}

// newNewcomerWorld is the node D of a vault whose first version {A, B, C}
// holds a certified account, seated in the next version in C's place: a
// holder that does not hold the account. Its frames carry the account's
// certificate. The vault and the account are made in the current shape.
func newNewcomerWorld(t *testing.T) *world {
	t.Helper()

	return newNewcomerWorldIn(t, currentShape())
}

// newNewcomerWorldIn is newNewcomerWorld's node with the vault and the
// account made in made, from the certified node built once per test binary
// as newWorldIn's is.
func newNewcomerWorldIn(t *testing.T, made shape) *world {
	t.Helper()

	certified := backuptest.CertifiedNode(t, backuptest.NodeVariant{
		Parties: partiesOfNode, Shape: made.built, Seat: backuptest.SeatNewcomer,
	})
	base := nodeOn(t, certified.Database, certified.Parties, certified.Self, made)
	holders := certified.Holders

	built := &world{
		node: base, clock: newClock(), first: certified.First, account: certified.Account,
		vaultID: ids.VaultID(certified.First.VaultID), current: certified.Joining.Manifest,
		members:     []backuptest.Party{holders[0], holders[1], base.self},
		announced:   map[ids.SignerID]pairing.SignedArtifact{},
		certificate: certificateFrame(certified.Account.Certificate),
	}

	built.own = built.issueOwnKey(t)

	for _, party := range holders[:2] {
		built.announced[party.ID] = built.announce(t, party, built.vaultID, 1, backuptest.RecoveryPublicKey(t, party))
	}

	return built
}

// succeed makes the vault's next version, C's seat given to D, final for the
// node, and announces D's recovery key.
func (w *world) succeed(t *testing.T) {
	t.Helper()

	alice, carol, dave := w.all[0], w.all[2], w.all[3]
	entry := backuptest.Successor(t, w.first, []backuptest.Party{alice, w.self}, dave, carol.ID)

	backuptest.StoreFinalSuccessor(t, w.database, w.self, entry)

	w.current = entry.Manifest
	w.members = []backuptest.Party{alice, w.self, dave}
	delete(w.announced, carol.ID)
	w.announced[dave.ID] = w.announce(t, dave, w.vaultID, 1, backuptest.RecoveryPublicKey(t, dave))
}

// issueOwnKey runs the node's key pass and returns its key of the vault.
func (w *world) issueOwnKey(t *testing.T) backup.OwnKey {
	t.Helper()

	issued, err := w.keys(t).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)

	index := slices.IndexFunc(issued, func(key backup.OwnKey) bool { return key.VaultID == w.vaultID })
	require.GreaterOrEqual(t, index, 0, "the node issued no key of the vault")

	return issued[index]
}

// announce is party's announcement of issue of its key in the vault,
// holding every issue up to it.
func (w *world) announce(
	t *testing.T, party backuptest.Party, vaultID ids.VaultID, issue uint64, publicKey []byte,
) pairing.SignedArtifact {
	t.Helper()

	held := make([]uint64, 0, issue)
	for number := uint64(1); number <= issue; number++ {
		held = append(held, number)
	}

	return backuptest.Announce(t, party, vaultID, issue, held, publicKey, w.clock.now())
}

// ownAnnouncement is the node's own announcement as a frame carries it.
func (w *world) ownAnnouncement() pairing.SignedArtifact {
	return pairing.SignedArtifact{
		Canonical: w.own.Announcement.Canonical, IdentitySignature: w.own.Announcement.IdentitySignature,
	}
}

// roundID mints a round id after every one minted before, at the clock.
func (w *world) roundID(t *testing.T) ids.RoundID {
	t.Helper()

	w.minted++

	return backuptest.RoundID(t, w.clock.now().Add(time.Duration(w.minted)*time.Millisecond))
}

// keysWith is every member's current announcement, the node's own first,
// with replace in place of the members it names.
func (w *world) keysWith(replace map[ids.SignerID]pairing.SignedArtifact) []pairing.SignedArtifact {
	keys := []pairing.SignedArtifact{w.ownAnnouncement()}

	for _, member := range w.members {
		if member.ID == w.self.ID {
			continue
		}

		if replaced, ok := replace[member.ID]; ok {
			keys = append(keys, replaced)

			continue
		}

		keys = append(keys, w.announced[member.ID])
	}

	return keys
}

// frame is an honest round start under the node's current final version.
func (w *world) frame(t *testing.T) pairing.BackupFrame {
	t.Helper()

	return w.frameWith(t, w.keysWith(nil))
}

func (w *world) frameWith(t *testing.T, keys []pairing.SignedArtifact) pairing.BackupFrame {
	t.Helper()

	return pairing.BackupFrame{
		Class: pairing.BackupClassRoundStart, AccountID: w.account.ID, RoundID: w.roundID(t),
		VaultHash: w.current.Hash(), VaultID: ids.VaultID{}, KeySetHash: "",
		RecoveryKeys: keys, Certificate: w.certificate, Backups: nil, Attestations: nil,
	}
}

// certificateFrame is certificate as a frame carries it.
func certificateFrame(certificate *artifacts.AccountCertificate) *pairing.CertificateFrame {
	frame := &pairing.CertificateFrame{Canonical: certificate.Canonical(), Acceptances: nil}

	for _, acceptance := range certificate.Acceptances {
		frame.Acceptances = append(frame.Acceptances, pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return frame
}

// keySet is the set the node builds from the frame's keys under its current
// version, built here the same way.
func (w *world) keySet(t *testing.T, frame pairing.BackupFrame) artifacts.RecoveryKeySet {
	t.Helper()

	return backuptest.KeySet(t, w.current, w.all, frame.RecoveryKeys)
}

// start runs Start with the service composed with options, at the world's
// clock.
func (w *world) start(t *testing.T, frame pairing.BackupFrame, options ...roundsOption) backup.Outcome {
	t.Helper()

	outcome, err := w.rounds(t, w.clock.now, options...).Start(t.Context(), frame)
	require.NoError(t, err)

	return outcome
}

// requirePublished checks that the node took part and answered its copy.
func requirePublished(t *testing.T, outcome backup.Outcome) {
	t.Helper()

	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)
	require.Empty(t, outcome.Reason)
	require.NotNil(t, outcome.Answer)
}

// requireNoCopy checks that the node took part without a copy of its own.
func requireNoCopy(t *testing.T, outcome backup.Outcome) {
	t.Helper()

	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)
	require.Empty(t, outcome.Reason)
	require.Nil(t, outcome.Answer)
}

func requireRefused(t *testing.T, outcome backup.Outcome, reason backup.Refusal) {
	t.Helper()

	require.True(t, outcome.Refused)
	require.Equal(t, reason, outcome.Reason)
	require.Nil(t, outcome.Answer)
}

// ── what the node's database holds ───────────────────────────────────────

// count runs a count query on the node's database as its owner.
func (nd *node) count(t *testing.T, query string, args ...any) int {
	t.Helper()

	var n int
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(), query, args...).Scan(&n))

	return n
}

// backupRows is how many rows the node holds of rounds, their keys, account
// records and seen announcements.
func (nd *node) backupRows(t *testing.T) [4]int {
	t.Helper()

	return [4]int{
		nd.count(t, "SELECT count(*) FROM backup_accounts"),
		nd.count(t, "SELECT count(*) FROM backup_rounds"),
		nd.count(t, "SELECT count(*) FROM backup_round_keys"),
		nd.count(t, "SELECT count(*) FROM recovery_keys_seen"),
	}
}

// eventsOf is how many audit events of eventType the node holds.
func (nd *node) eventsOf(t *testing.T, eventType string) int {
	t.Helper()

	return nd.count(t, "SELECT count(*) FROM audit_events WHERE event_type = $1", eventType)
}

func (nd *node) read(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()

	require.NoError(t, postgres.NewManager(nd.owner).DoConsistentRead(t.Context(), func(ctx context.Context) error {
		fn(ctx)

		return nil
	}))
}

func (nd *node) storedRound(t *testing.T, accountID ids.AccountID, roundID ids.RoundID) (backup.Round, bool) {
	t.Helper()

	var (
		round backup.Round
		found bool
	)

	nd.read(t, func(ctx context.Context) {
		var err error

		round, found, err = postgres.NewBackupRepo(nd.owner).Round(ctx, accountID, roundID)
		require.NoError(t, err)
	})

	return round, found
}

func (nd *node) backupRecord(t *testing.T, accountID ids.AccountID) (backup.AccountRounds, bool) {
	t.Helper()

	var (
		record backup.AccountRounds
		found  bool
	)

	nd.read(t, func(ctx context.Context) {
		var err error

		record, found, err = postgres.NewBackupRepo(nd.owner).Account(ctx, accountID)
		require.NoError(t, err)
	})

	return record, found
}

// inVaultUnit runs fn in a unit of the node's owner that locks the vault row
// first, as every backup unit of the product does.
func (w *world) inVaultUnit(t *testing.T, fn func(ctx context.Context, store *postgres.BackupRepo)) {
	t.Helper()

	w.inOwnerUnit(t, func(ctx context.Context) {
		_, found, err := postgres.NewVaultRepo(w.owner).GetLockByVaultID(ctx, w.vaultID)
		require.NoError(t, err)
		require.True(t, found)

		fn(ctx, postgres.NewBackupRepo(w.owner))
	})
}

// attest moves a started round of the node to attested, through the
// product's repository, with the node's own signed attestation of its own
// copy, as the node's attestation does.
func (w *world) attest(t *testing.T, roundID ids.RoundID) {
	t.Helper()

	round, found := w.storedRound(t, w.account.ID, roundID)
	require.True(t, found)
	require.NotNil(t, round.OwnCopy)

	copied, err := artifacts.DecodeShareBackup(round.OwnCopy.Canonical)
	require.NoError(t, err)

	signed, err := w.self.Custodian.SignBackupAttestation(t.Context(), artifacts.BackupAttestation{
		Version: 0, VaultID: w.vaultID.UUID(), AccountID: w.account.ID.UUID(), VaultHash: round.VaultHash,
		KeySetHash: round.KeySet.Hash(), RoundID: roundID.UUID(), SignerID: w.self.ID.UUID(),
		Backups:         []artifacts.BackupRef{{Seat: copied.Seat, BackupHash: copied.Hash()}},
		CreatedAtUnixMs: w.clock.now().UnixMilli(), IdentitySignature: nil,
	})
	require.NoError(t, err)

	w.inVaultUnit(t, func(ctx context.Context, store *postgres.BackupRepo) {
		require.NoError(t, store.RecordAttestation(ctx, w.account.ID, roundID,
			backup.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature},
			nil, w.clock.now()))
	})
}

// confirm moves an attested round of the node to confirmed with its own
// attestation as the result, and makes it the account's newest confirmed
// round, through the product's repository.
func (w *world) confirm(t *testing.T, roundID ids.RoundID) {
	t.Helper()

	round, found := w.storedRound(t, w.account.ID, roundID)
	require.True(t, found)
	require.NotNil(t, round.Attestation)

	w.inVaultUnit(t, func(ctx context.Context, store *postgres.BackupRepo) {
		require.NoError(t, store.Confirm(ctx, w.account.ID, roundID, []backup.SignedAttestation{{
			Canonical: round.Attestation.Canonical, IdentitySignature: round.Attestation.IdentitySignature,
			IdentityPublicKey: w.self.Identity.IdentityPublicKey,
		}}, w.clock.now()))

		record, recorded, err := store.Account(ctx, w.account.ID)
		require.NoError(t, err)
		require.True(t, recorded)

		record.ConfirmedRoundID = null.From(roundID)
		record.ConfirmedTarget = null.From(round.Target().Key())
		require.NoError(t, store.PutAccount(ctx, record, w.clock.now()))
	})
}

// ── doubles ──────────────────────────────────────────────────────────────

// shareLibrary counts the shares encrypted through it and keeps every share
// it was handed, so a test can see what became of them. before runs ahead of
// each encryption and fail, when set, is returned in place of it.
type shareLibrary struct {
	backupservice.Library

	mu     sync.Mutex
	shares []*secret.Buf
	before func()
	fail   error
}

func (l *shareLibrary) EncryptShare(
	ctx context.Context, req mpc.EncryptShareRequest, material mpc.Material,
) (mpc.EncryptedShare, error) {
	l.mu.Lock()
	l.shares = append(l.shares, material)
	l.mu.Unlock()

	if l.before != nil {
		l.before()
	}

	if l.fail != nil {
		return mpc.EncryptedShare{}, l.fail
	}

	return l.Library.EncryptShare(ctx, req, material)
}

func (l *shareLibrary) calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.shares)
}

func (l *shareLibrary) handed() []*secret.Buf {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.shares)
}

// copySigner counts the copies signed through it; before runs ahead of each
// and fail, when set, is returned in place of signing.
type copySigner struct {
	backupservice.Signer

	signed atomic.Int32
	before func()
	fail   error
}

func (s *copySigner) SignShareBackup(ctx context.Context, value artifacts.ShareBackup) (artifact.Signed, error) {
	s.signed.Add(1)

	if s.before != nil {
		s.before()
	}

	if s.fail != nil {
		return artifact.Signed{}, s.fail
	}

	return s.Signer.SignShareBackup(ctx, value)
}

// shareCustody runs before ahead of each share it opens.
type shareCustody struct {
	backupservice.Custody

	before func()
}

func (c *shareCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	if c.before != nil {
		c.before()
	}

	return c.Custody.OpenMaterial(ctx, binding, sealed)
}

// changedAccounts reads the node's accounts, shares and certificates, with
// change applied to each it reads; certificate, when set, answers in place
// of the stored certificate, and gone, when set and true, answers that the
// node holds no account.
type changedAccounts struct {
	backupservice.AccountReader

	gone        func() bool
	account     func(*account.Account)
	material    func(*account.Material)
	certificate func() (*account.Certificate, bool)
}

func (r changedAccounts) Certificate(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Certificate, bool, error) {
	if r.certificate != nil {
		stored, found := r.certificate()

		return stored, found, nil
	}

	return r.AccountReader.Certificate(ctx, accountID, keyEpoch)
}

// changedVersions reads the node's vault memory with change applied to each
// memory it reads.
type changedVersions struct {
	backupservice.Versions

	change func(*vault.Memory)
}

func (v changedVersions) LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
	memory, err := v.Versions.LoadMemory(ctx, vaultID)
	if err == nil {
		v.change(&memory)
	}

	return memory, err
}

// signedOf is a frame's signed pairs as the artifact package takes them.
func signedOf(pairs []pairing.SignedArtifact) []artifact.Signed {
	signed := make([]artifact.Signed, 0, len(pairs))
	for _, pair := range pairs {
		signed = append(signed, artifact.Signed{Canonical: pair.Canonical, IdentitySignature: pair.IdentitySignature})
	}

	return signed
}

// roundsSnapshot is every round row of the node with its state.
func (nd *node) roundsSnapshot(t *testing.T) string {
	t.Helper()

	var snapshot string
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(), `
		SELECT coalesce(string_agg(account_id::text || ' ' || round_id::text || ' ' || state, ',' ORDER BY round_id), '')
		FROM backup_rounds`).Scan(&snapshot))

	return snapshot
}

// seenSnapshot is every recorded announcement of the node, apart from when
// a conflict was recorded against it.
func (nd *node) seenSnapshot(t *testing.T) string {
	t.Helper()

	var snapshot string
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(), `
		SELECT coalesce(string_agg(md5(signer_id::text || issue::text || encode(public_key, 'hex') ||
			held_issues::text || encode(announcement_canonical, 'hex') || encode(announcement_signature, 'hex') ||
			raised_at::text), ',' ORDER BY signer_id), '')
		FROM recovery_keys_seen`).Scan(&snapshot))

	return snapshot
}

func (r changedAccounts) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	if r.gone != nil && r.gone() {
		return nil, false, nil
	}

	held, found, err := r.AccountReader.GetByAccountID(ctx, accountID)
	if found && r.account != nil {
		r.account(held)
	}

	return held, found, err
}

func (r changedAccounts) Material(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Material, bool, error) {
	material, found, err := r.AccountReader.Material(ctx, accountID, keyEpoch)
	if found && r.material != nil {
		r.material(material)
	}

	return material, found, err
}

// movingCertificate reads the node's accounts and certificates as stored
// until moved is set, and from then on answers the node's own account with
// another active certificate of the vault. An account's certificate is
// written once in this build, so the move between the first look and the
// unit is made in the reader the service is composed with.
func (w *world) movingCertificate(t *testing.T, moved *atomic.Bool) roundsOption {
	t.Helper()

	other := w.otherAccount(t).Certificate

	return func(p *backupservice.RoundsParams) {
		stored, found, err := p.Accounts.Certificate(t.Context(), w.account.ID, 0)
		require.NoError(t, err)
		require.True(t, found)

		otherRow := *stored
		otherRow.CertificateBytes, otherRow.CertificateHash = other.Canonical(), other.Hash()

		p.Accounts = changedAccounts{
			AccountReader: p.Accounts,
			account: func(held *account.Account) {
				if moved.Load() {
					held.ActiveCertificateHash = null.From(other.Hash())
				}
			},
			certificate: func() (*account.Certificate, bool) {
				if moved.Load() {
					return &otherRow, true
				}

				return stored, true
			},
		}
	}
}

// vanishingAccount reads the node's accounts as stored until gone is set,
// and from then on answers that the node holds no account. Accounts are not
// deleted in this build, so the account goes between the first look and the
// unit in the reader the service is composed with.
func vanishingAccount(gone *atomic.Bool) roundsOption {
	return func(p *backupservice.RoundsParams) {
		p.Accounts = changedAccounts{AccountReader: p.Accounts, gone: gone.Load}
	}
}
