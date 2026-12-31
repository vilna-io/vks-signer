package vaultservice_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

// The roster every manifest fixture carries. The identity's own signer
// (0…0a1) is one of its three participants, in the ascending order the core
// manifest Validate demands; the other two exist so the roster is real and
// the access rule has someone to cover.
func testSignerID() uuid.UUID  { return uuid.MustParse("01993c3c-0000-7000-8000-0000000000a1") }
func testPeerOneID() uuid.UUID { return uuid.MustParse("01993c3c-0000-7000-8000-0000000000b1") }
func testPeerTwoID() uuid.UUID { return uuid.MustParse("01993c3c-0000-7000-8000-0000000000c1") }

// testNow is the instant every decision test decides at. It is fixed so that
// DecidedAtUnixMs — a field the signature stands over — is a value the test
// can rebuild rather than one it has to read back from the result.
func testNow() time.Time {
	return time.Date(2026, time.September, 2, 12, 0, 0, 0, time.UTC)
}

// testFingerprint builds one distinct sha256-shaped fingerprint per key of
// per participant. Distinctness across both kinds and all participants is
// what the core roster validation demands, and a repeating pattern byte keeps
// the fixtures readable in a failure message.
func testFingerprint(seed byte) coreidentity.Fingerprint {
	return coreidentity.Fingerprint("sha256:" + strings.Repeat(fmt.Sprintf("%02x", seed), 32))
}

// testManifest is a manifest this signer is a participant in, under a rule
// every participant is required by — a vault this signer can neither be
// excluded from signing nor tricked into storing on somebody else's behalf.
func testManifest() artifacts.VaultManifest {
	received := testNow().Add(-time.Hour)

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion,
		VaultID: uuid.MustParse("01993c3c-0000-7000-8000-000000000101"),
		Change:  artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			{
				SignerID:                 testSignerID(),
				Seat:                     artifacts.NewSeat(testSignerID()),
				IdentityKeyFingerprint:   testFingerprint(0x11),
				EncryptionKeyFingerprint: testFingerprint(0x21),
			},
			{
				SignerID:                 testPeerOneID(),
				Seat:                     artifacts.NewSeat(testPeerOneID()),
				IdentityKeyFingerprint:   testFingerprint(0x12),
				EncryptionKeyFingerprint: testFingerprint(0x22),
			},
			{
				SignerID:                 testPeerTwoID(),
				Seat:                     artifacts.NewSeat(testPeerTwoID()),
				IdentityKeyFingerprint:   testFingerprint(0x13),
				EncryptionKeyFingerprint: testFingerprint(0x23),
			},
		},
		AccessRule: accessrule.Rule{
			Required: []accessrule.SignerID{testSignerID(), testPeerOneID(), testPeerTwoID()},
		},
		CreatedAtUnixMs: received.UnixMilli(),
		ExpiresAtUnixMs: testNow().Add(time.Hour).UnixMilli(),
	}
}

// invitedVault is a stored, undecided vault built from testManifest — the row
// every decide test starts from.
func invitedVault(t *testing.T) *vault.Vault {
	t.Helper()

	manifest := testManifest()

	return fakevault.New(
		ids.VaultID(manifest.VaultID),
		manifest,
		time.UnixMilli(manifest.CreatedAtUnixMs).UTC(),
		time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
	)
}

// ── the transaction boundary ─────────────────────────────────────────────

// testManager models the two properties a unit test needs from a real
// transaction: work done inside a Do is visible to the rest of that Do, and
// work done inside a Do that FAILS is undone. The first is what lets the
// service read its own write back; the second is what makes "an audit failure
// rolls the decision back" a property a fake can demonstrate at all.
type testManager struct {
	inTransaction       bool
	doCalls             int
	consistentReadCalls int
	onRollback          []func()
	// skipCallback makes Do report success without ever running what it was
	// handed -- a transaction manager breaking its own contract, for the one
	// test that checks a caller does not trust "err == nil" to mean its
	// closure's output was actually set.
	skipCallback bool
}

func (m *testManager) Do(ctx context.Context, fn func(context.Context) error) error {
	m.doCalls++

	if m.skipCallback && m.doCalls > 1 {
		return nil
	}

	m.inTransaction = true
	m.onRollback = nil

	defer func() { m.inTransaction = false }()

	err := fn(ctx)
	if err != nil {
		for _, rollback := range slices.Backward(m.onRollback) {
			rollback()
		}

		m.onRollback = nil

		return err
	}

	m.onRollback = nil

	return nil
}

func (m *testManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	m.consistentReadCalls++

	return fn(ctx)
}

func (m *testManager) undoOnFailure(rollback func()) {
	m.onRollback = append(m.onRollback, rollback)
}

// testClock is a wall clock a test moves by hand. It is a pointer receiver
// because the interesting case is a clock that advances DURING the call under
// test.
type testClock struct{ instant time.Time }

func newTestClock() *testClock { return &testClock{instant: testNow()} }

func (c *testClock) Now() time.Time { return c.instant }

func (c *testClock) advance(by time.Duration) { c.instant = c.instant.Add(by) }

// ── the repository ───────────────────────────────────────────────────────

type testRepository struct {
	selectedStates []vault.State
	countedStates  []vault.State
	manager        *testManager
	item           *vault.Vault
	// locked, when set, is what GetLockByVaultID answers instead of item: it
	// is how a test moves the row between the read that produced a signature
	// and the lock that commits it.
	locked        *vault.Vault
	lockedErr     error
	updated       *vault.Vault
	updateCalls   int
	insertCalls   int
	selectCalls   int
	total         int64
	pager         paging.PagerSQL
	updateAffects int64
}

func (r *testRepository) Insert(_ context.Context, value *vault.Vault) (bool, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("vault insert must run inside the application transaction")
	}

	r.insertCalls++

	if r.item != nil {
		// resolveInsertConflict, as the real repository does inside Insert:
		// the same identity re-announced with identical immutable input
		// converges; the same identity with anything else moved is a
		// conflict the worker classifies by code, not a silent duplicate.
		if r.item.VaultID == value.VaultID && r.item.SameImmutableInput(value) {
			return false, nil
		}

		return false, werr.Wrapf(errorz.VaultImmutableMismatch, "vault insert collided with a persisted vault")
	}

	r.item = value.Clone()

	return true, nil
}

// GetByVaultID reads the row as it stands: the row the lock found, once a
// test moved it there.
func (r *testRepository) GetByVaultID(_ context.Context, _ ids.VaultID) (*vault.Vault, bool, error) {
	if r.locked != nil {
		return r.locked.Clone(), true, nil
	}

	return r.item.Clone(), r.item.Clone() != nil, nil
}

func (r *testRepository) GetByVaultHash(
	_ context.Context,
	vaultHash string,
) (*vault.Vault, bool, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("vault lookup must run inside the application transaction")
	}

	if r.item == nil || r.item.VaultHash != vaultHash {
		return nil, false, nil
	}

	return r.item.Clone(), r.item.Clone() != nil, nil
}

func (r *testRepository) GetLockByVaultID(
	_ context.Context,
	_ ids.VaultID,
) (*vault.Vault, bool, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("the decision lock must be taken inside the application transaction")
	}

	if r.lockedErr != nil {
		return nil, false, r.lockedErr
	}

	if r.locked != nil {
		return r.locked.Clone(), r.locked.Clone() != nil, nil
	}

	return r.item.Clone(), r.item.Clone() != nil, nil
}

func (r *testRepository) UpdateDecision(_ context.Context, value *vault.Vault) (int64, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("the decision write must run inside the application transaction")
	}

	r.updateCalls++

	// Applied immediately and undone on failure, exactly as the row would be:
	// the service reads its own write back inside the same transaction.
	previous, previousUpdated := r.item, r.updated
	r.item, r.updated = value.Clone(), value.Clone()

	if r.manager != nil {
		r.manager.undoOnFailure(func() { r.item, r.updated = previous, previousUpdated })
	}

	if r.updateAffects != 0 {
		return r.updateAffects, nil
	}

	return 1, nil
}

func (r *testRepository) SelectAll(
	_ context.Context,
	pager paging.PagerSQL, states ...vault.State,
) ([]*vault.Vault, error) {
	r.selectCalls++
	r.selectedStates = states
	r.pager = pager

	return nil, nil
}

func (r *testRepository) Count(_ context.Context, states ...vault.State) (int64, error) {
	r.countedStates = states

	return r.total, nil
}

// ── the identity capability ──────────────────────────────────────────────

// testIdentity is a real Ed25519 identity, not a stub returning a constant.
// The point of the decision tests is which bytes the signature stands over,
// and a constant signature could not tell a correct canonical body from a
// wrong one.
type testIdentity struct {
	manager   *testManager
	signerID  ids.SignerID
	public    coreidentity.PublicKey
	private   coreidentity.PrivateKey
	signCalls int
	signErr   error
	// onSign runs while the signature is being produced. It is how a test
	// makes the world move under a decision that is already in flight.
	onSign func()
	// emptySignature makes the custodian answer with no signature at all: a
	// container is non-empty whatever it holds, so nothing downstream would
	// notice the missing half.
	emptySignature bool
	metadataOn     error
}

func newTestIdentity(t *testing.T, manager *testManager) *testIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	return &testIdentity{
		manager:  manager,
		signerID: ids.SignerID(testSignerID()),
		public:   coreidentity.PublicKey(public),
		private:  coreidentity.PrivateKey(private),
	}
}

func (i *testIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	if i.metadataOn != nil {
		return domainsigner.Identity{}, i.metadataOn
	}

	// The fingerprints are the fixture's own, not derived from i.public, and
	// they are the two testManifest pins on this signer's roster entry: the
	// manifest and the identity in these tests describe ONE signer, which is
	// what the announcement gate compares. A real identity derives both from
	// its keys (keyprotector's custodian does), and no test here is about that
	// derivation -- the hostile cases below bend the MANIFEST's fingerprints,
	// which is the untrusted half.
	return domainsigner.Identity{
		SignerID:              i.signerID,
		PartyName:             artifacts.PartyName(i.signerID.UUID()),
		IdentityPublicKey:     i.public,
		IdentityFingerprint:   testFingerprint(0x11),
		EncryptionFingerprint: testFingerprint(0x21),
	}, nil
}

func (i *testIdentity) SignVaultDecisionCanonical(
	_ context.Context,
	value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	if i.manager != nil && i.manager.inTransaction {
		panic("a decision must be signed outside the database transaction")
	}

	i.signCalls++

	if i.onSign != nil {
		i.onSign()
	}

	if i.signErr != nil {
		return nil, i.signErr
	}

	if i.emptySignature {
		return nil, nil
	}

	return coreidentity.Sign(i.private, canonical.DomainVaultAcceptance, value)
}

// ── the audit chain ──────────────────────────────────────────────────────

type testAuditor struct {
	manager *testManager
	appends []auditAppend
	err     error
}

type auditAppend struct {
	eventType   audit.EventType
	payloadHash string
	occurredAt  time.Time
}

func (a *testAuditor) Append(
	_ context.Context,
	_ audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	if a.manager != nil && !a.manager.inTransaction {
		panic("the decision audit event must be appended inside the application transaction")
	}

	if a.err != nil {
		return nil, a.err
	}

	a.appends = append(a.appends, auditAppend{
		eventType: eventType, payloadHash: payloadHash, occurredAt: occurredAt,
	})

	if a.manager != nil {
		previous := a.appends[:len(a.appends)-1]
		a.manager.undoOnFailure(func() { a.appends = previous })
	}

	return &audit.Event{EventType: eventType, EventPayloadHash: payloadHash}, nil
}

var errTestDouble = errors.New("a test double refused")

// requireHashShape holds a stored artifact hash to the one form the schema's
// CHECK constraint accepts.
func requireHashShape(t *testing.T, hash string) {
	t.Helper()

	require.True(t, strings.HasPrefix(hash, "sha256:"))
	require.Len(t, hash, 71)
}

func (a *testAuditor) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	event audit.EventType,
	hash string,
	now time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	value, err := a.Append(ctx, subject, event, hash, now)
	if value != nil {
		value.ActorKind = audit.ActorKindHuman
		value.Actor = &actor
	}

	return value, err
}
