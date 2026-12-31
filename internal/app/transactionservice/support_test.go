package transactionservice_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain/evm"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

const (
	testAccountManifestHash = "sha256:" +
		"2222222222222222222222222222222222222222222222222222222222222222"
	testOtherIntentHash = "sha256:" +
		"4444444444444444444444444444444444444444444444444444444444444445"
)

// testNow is the instant every decision test decides at. It is fixed so that
// DecidedAtUnixMs — a field the signature stands over — is a value the test
// can rebuild rather than one it has to read back from the result.
func testNow() time.Time {
	return time.Date(2026, time.September, 2, 12, 0, 0, 0, time.UTC)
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
}

func (m *testManager) Do(ctx context.Context, fn func(context.Context) error) error {
	m.doCalls++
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
	selectedStates []transactiondomain.State
	countedStates  []transactiondomain.State
	manager        *testManager
	item           *transactiondomain.Transaction
	// locked, when set, is what GetLockByIntentID answers instead of item: it
	// is how a test moves the row between the read that produced a signature
	// and the lock that commits it.
	locked        *transactiondomain.Transaction
	updated       *transactiondomain.Transaction
	updateCalls   int
	insertCalls   int
	selectCalls   int
	total         int64
	pager         paging.PagerSQL
	updateAffects int64
}

// Insert models repository outcomes: different immutable input under an
// existing identifier is a typed conflict, identical input is a no-op duplicate,
// and a new identifier creates a row.
func (r *testRepository) Insert(_ context.Context, value *transactiondomain.Transaction) (bool, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("the intent insert must run inside the application transaction")
	}

	r.insertCalls++

	if r.item != nil && r.item.IntentID == value.IntentID {
		if r.item.SameImmutableInput(value) {
			return false, nil
		}

		// Models the real intent adapter's own raise form
		// (postgres/transaction.go's Insert), which workers/announcementresponder's
		// conflicting() now classifies via errors.Is against
		// errorz.TransactionImmutableMismatch.
		return false, werr.Wrapf(
			errorz.TransactionImmutableMismatch,
			"transaction intent conflicts with persisted input",
		)
	}

	r.item = value.Clone()

	return true, nil
}

// GetByIntentID answers on the IDENTIFIER, the way the row is keyed. The
// double holds one transaction, and answering it for any identifier would let
// a test read one intent's row while asking about another -- which is what
// the announce path's record lookup does on every announcement.
func (r *testRepository) GetByIntentID(
	_ context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	if r.item == nil || r.item.IntentID != intentID {
		return nil, false, nil
	}

	return r.item.Clone(), r.item.Clone() != nil, nil
}

func (r *testRepository) GetLockByIntentID(
	context.Context,
	ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	if r.manager != nil && !r.manager.inTransaction {
		panic("the decision lock must be taken inside the application transaction")
	}

	if r.locked != nil {
		return r.locked.Clone(), r.locked.Clone() != nil, nil
	}

	return r.item.Clone(), r.item.Clone() != nil, nil
}

func (r *testRepository) UpdateDecision(
	_ context.Context,
	value *transactiondomain.Transaction,
) (int64, error) {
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

// UpdateSigningAttempt and UpdateResult round out AnnouncementRepository, which
// Announcements needs beyond the manager's own Repository. Neither is
// exercised by a unit test yet, and neither gets a working body to stand in
// for one: UpdateSigningAttempt's whole point in production is the
// compare-and-set against `previous`, and a fake that silently accepted any
// value would prove nothing about it the day a test finally reaches it. The
// tree's own convention for an unexercised double is a refusal —
// unusedPorts in transport/announcementresponder/worker_test.go is the worked example.
func (*testRepository) UpdateSigningAttempt(
	context.Context,
	*transactiondomain.Transaction,
	ids.AttemptID,
) (int64, error) {
	panic("not exercised — see support_test.go")
}

func (*testRepository) UpdateResult(
	context.Context, *transactiondomain.Transaction, ids.AttemptID,
) (int64, error) {
	panic("not exercised — see support_test.go")
}

func (r *testRepository) SelectAll(
	_ context.Context,
	pager paging.PagerSQL, states ...transactiondomain.State,
) ([]*transactiondomain.Transaction, error) {
	r.selectCalls++
	r.selectedStates = states
	r.pager = pager

	return nil, nil
}

func (r *testRepository) Count(_ context.Context, states ...transactiondomain.State) (int64, error) {
	r.countedStates = states

	return r.total, nil
}

// ── the identity capability ──────────────────────────────────────────────

// testIdentity is a real Ed25519 identity, not a stub returning a constant:
// these tests are about which bytes the signature stands over.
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
		signerID: ids.SignerID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000a1")),
		public:   coreidentity.PublicKey(public),
		private:  coreidentity.PrivateKey(private),
	}
}

func (i *testIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	if i.metadataOn != nil {
		return domainsigner.Identity{}, i.metadataOn
	}

	return domainsigner.Identity{
		SignerID:          i.signerID,
		PartyName:         artifacts.PartyName(i.signerID.UUID()),
		IdentityPublicKey: i.public,
	}, nil
}

func (i *testIdentity) SignTransactionDecisionCanonical(
	_ context.Context,
	value domainsigner.TransactionDecisionCanonical,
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

	return coreidentity.Sign(i.private, canonical.DomainTransactionApproval, value)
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

// ── fixtures ─────────────────────────────────────────────────────────────

// testAccountID is the account axis every fixture shares: the intent names it,
// the row stores it and the account the describe step reads carries it.
func testAccountID() ids.AccountID {
	return ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000202"))
}

// pendingIntent supplies canonical bytes that reach the chain-family view.
// The test registers a fake Solana family, which the production binary does
// not link, to avoid collisions with real family registrations.
func pendingIntent(t *testing.T) artifacts.TransactionIntent {
	t.Helper()

	return artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.MustParse("01993c3c-0000-7000-8000-000000000201"),
		AccountID:           testAccountID().UUID(),
		AccountManifestHash: testAccountManifestHash,
		KeyEpoch:            5,
		ChainGID:            "solana:devnet",
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             []byte("UNSIGNED-SOLANA-PAYLOAD"),
		CreatedAtUnixMs:     testNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}
}

func pendingTransaction(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	received := testNow().Add(-time.Hour)
	intent := pendingIntent(t)

	return &transactiondomain.Transaction{
		IntentID:  ids.IntentID(uuid.MustParse("01993c3c-0000-7000-8000-000000000201")),
		AccountID: testAccountID(),
		// Deliberately not 1 and not 0: the epoch is signed into the approval
		// and checked under the commit's lock, and a fixture that seeded the
		// same zero on both sides of the comparison would let an adapter
		// hard-code it.
		KeyEpoch:    5,
		Kind:        evm.ActionTransfer.Kind(),
		ChainGID:    "solana:devnet",
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: intent.Canonical(),
		IntentHash:  intent.Hash(),
		ReceivedAt:  received,
		ExpiresAt:   testNow().Add(time.Hour),
		CreatedAt:   received,
		UpdatedAt:   received,
	}
}

// ── the account the describe step reads ──────────────────────────────────

// testAccounts answers the one read the describe step makes.
type testAccounts struct {
	value *account.Account
	err   error
}

func (a *testAccounts) GetByAccountID(
	context.Context,
	ids.AccountID,
) (*account.Account, bool, error) {
	return a.value, a.value != nil, a.err
}

// GetShareLock rounds out AnnouncementAccounts; only the unit that ends a
// signing attempt takes it, and the live tests are where that unit runs.
func (*testAccounts) GetShareLock(context.Context, ids.AccountID) (*account.Account, bool, error) {
	panic("not exercised — see live PostgreSQL coverage")
}

// describedAccount is the account row behind the fixture intent's axis: the
// suite the ceremony would run and the key the DKG would publish. The fake
// family ignores both, but the describe step builds the seam's account from
// the format and the key before it resolves — chain.NewAccount validates the
// pair — so the key is a real on-curve point and the row still states both,
// so a fixture that drifts from the intent's own account id fails loudly
// rather than subtly.
func describedAccount() *account.Account {
	return &account.Account{
		AccountID:     testAccountID(),
		State:         account.StateActive,
		AddressFormat: protocol.AddressFormatEVM,
		Suite:         protocol.SuiteCBMPCEcdsaMPACv1,
		PublicKey:     generatorPoint(),
	}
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

func (*testRepository) UpdateParticipation(
	context.Context,
	*transactiondomain.Transaction,
	ids.AttemptID,
) (int64, error) {
	panic("not exercised — see live PostgreSQL coverage")
}

func (*testRepository) GetBySigningAttempt(
	context.Context, ids.AttemptID,
) (*transactiondomain.Transaction, bool, error) {
	panic("not exercised — see live PostgreSQL coverage")
}

func (*testRepository) UpdateFailure(
	context.Context, *transactiondomain.Transaction, transactiondomain.State,
) (int64, error) {
	panic("not exercised — see live PostgreSQL coverage")
}
