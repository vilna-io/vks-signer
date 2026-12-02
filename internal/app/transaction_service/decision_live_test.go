package transaction_service_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

// Atomicity is the one property a fake transaction cannot demonstrate, so
// these four tests run against a real database — including its lifecycle
// CHECK constraints, which are a second, independent statement of what a
// decided row must carry.

func TestTransactionDecisionAndItsAuditEventCommitTogether(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	pending := live.seedPending(t)

	decided, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	stored := live.read(t, pending.IntentID)
	require.Equal(t, transactiondomain.StateApproved, stored.State)
	require.Equal(t, transactiondomain.DecisionSourceManager, stored.Decision.Source)
	require.Equal(t, decided.Item.DecisionArtifactHash, stored.Decision.ArtifactHash,
		"the decision answered a hash the row does not carry")
	require.NotEmpty(t, stored.Decision.ArtifactBytes,
		"the committed decision stored no signed artifact")

	events := live.auditEvents(t)
	require.Len(t, events, 1)
	require.Equal(t, string(audit.EventTransactionDecided), events[0].EventType)
	require.Equal(t, stored.Decision.ArtifactHash, events[0].EventPayloadHash)
}

func TestAFailingAuditAppendLeavesTheTransactionUndecided(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, func(inner transactionservice.AuditAppender) transactionservice.AuditAppender {
		return poisonedAuditor{inner: inner}
	}, testNow)
	pending := live.seedPending(t)

	_, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.ErrorIs(t, err, errTestDouble)

	stored := live.read(t, pending.IntentID)
	require.Equal(t, transactiondomain.StatePendingDecision, stored.State)
	require.Nil(t, stored.Decision)
	require.Empty(t, live.auditEvents(t), "a rolled-back decision left a link in the chain")
}

func TestARepeatedTransactionDecisionWritesNoSecondAuditEvent(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	pending := live.seedPending(t)

	first, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionRejected),
	})
	require.NoError(t, err)

	second, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionRejected),
	})
	require.NoError(t, err)

	require.Equal(t, first.Item.DecisionArtifactHash, second.Item.DecisionArtifactHash)
	require.Equal(t, first.Item.DecidedAt.UTC(), second.Item.DecidedAt.UTC())
	require.Equal(t, live.read(t, pending.IntentID).Decision.ArtifactBytes,
		mustArtifactBytes(t, live, pending.IntentID),
		"the repeat rewrote the stored artifact")
	require.Len(t, live.auditEvents(t), 1)
	require.Equal(t, 1, live.identity.signCalls, "a repeat produced a second signature")
}

func TestAConflictingTransactionDecisionLeavesTheStoredArtifactUntouched(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	pending := live.seedPending(t)

	approved, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	_, err = live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionRejected),
	})
	require.ErrorIs(t, err, transactiondomain.ErrDecisionConflict)

	stored := live.read(t, pending.IntentID)
	require.Equal(t, transactiondomain.StateApproved, stored.State)
	require.Equal(t, approved.Item.DecisionArtifactHash, stored.Decision.ArtifactHash,
		"the conflicting decision replaced the stored artifact")
	require.Len(t, live.auditEvents(t), 1)
}

// One decision, read three ways, rendered identically — the transaction twin
// of the invitation test, and the reason it is repeated rather than shared:
// this projection decodes the intent out of stored canonical bytes as well, so
// it has a second way to disagree with itself.
func TestTheFirstTransactionDecisionRendersIdenticallyToEveryLaterRead(t *testing.T) {
	t.Parallel()

	// Not UTC, and aligned to neither a millisecond nor a microsecond: this is
	// the shape of what time.Now hands the service in production, where the
	// process clock is local and nanosecond-precise. A test clock that already
	// returned UTC whole milliseconds would hide everything decisionInstant is
	// for.
	//
	// A fixed offset rather than time.Local, because time.Local is whatever
	// the machine running the test happens to be: on a UTC developer or CI
	// machine this test would silently stop proving the zone half.
	instant := testNow().Add(123_456_789 * time.Nanosecond).
		In(time.FixedZone("VKSTEST", 3*60*60))
	live := newLiveTransactions(t, nil, func() time.Time { return instant })
	pending := live.seedPending(t)

	first, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	repeated, err := live.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: pending.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	reread := live.read(t, pending.IntentID)

	require.Equal(t, time.UTC, reread.Decision.DecidedAt.Location(),
		"a decoded decision time is not in UTC — the storage adapter's scan location was lost")

	require.Equal(t, first.Item, repeated.Item,
		"the repeat of a committed decision renders differently from the decision itself")
	require.Equal(t, first.Item, view.NewTransaction(reread),
		"a plain read renders differently from the decision that produced the row")

	signed, err := artifact.Decode(reread.Decision.ArtifactBytes)
	require.NoError(t, err)

	approval, err := artifacts.DecodeTransactionApproval(signed.Canonical)
	require.NoError(t, err)
	require.Equal(t, first.Item.DecidedAt.UnixMilli(), approval.DecidedAtUnixMs)
	require.Zero(t, first.Item.DecidedAt.Nanosecond()%int(time.Millisecond),
		"the stored decision time carries sub-millisecond precision the artifact cannot")
	require.Equal(t, instant.Truncate(time.Millisecond).UnixMilli(), approval.DecidedAtUnixMs)
	require.Equal(t, uint64(pending.KeyEpoch), approval.KeyEpoch)
}

// mustArtifactBytes reads the stored signed decision straight off the row.
// The manager's view publishes the artifact's HASH and not its bytes by
// design, so a test about the bytes staying untouched asks the repository.
func mustArtifactBytes(t *testing.T, live *liveTransactions, intentID ids.IntentID) []byte {
	t.Helper()

	return live.read(t, intentID).Decision.ArtifactBytes
}

// ── the live fixture ──────────────────────────────────────────────────────

type liveTransactions struct {
	service  *managementFixture
	manager  *postgres.Manager
	repo     *postgres.TransactionRepo
	handle   *postgres.Database
	pool     *pgxpool.Pool
	audit    *auditservice.Service
	identity *liveIdentity
}

func newLiveTransactions(
	t *testing.T,
	wrap func(transactionservice.AuditAppender) transactionservice.AuditAppender,
	now transactionservice.Clock,
) *liveTransactions {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	pool := database.Pool(t)
	handle := postgres.NewDatabase(pool)

	identity := seedLiveIdentity(t, handle)
	manager := postgres.NewManager(handle)
	auditor := auditservice.New(manager, postgres.NewAuditEventRepo(handle), identity, auditservice.NewRespMapper())
	repo := postgres.NewTransactionRepo(handle)

	var appender transactionservice.AuditAppender = auditor
	if wrap != nil {
		appender = wrap(appender)
	}

	live := &liveTransactions{
		service: testNew(t,
			appender, transactionservice.NewDomainMapper(), identity,
			manager, repo, transactionservice.NewRespMapper(), now),
		manager:  manager,
		repo:     repo,
		handle:   handle,
		pool:     pool,
		audit:    auditor,
		identity: identity,
	}

	authorizer, principal := businessPrincipal(t, handle, manager, "fixture-owner")
	secured, err := live.service.withAuthorizer(authorizer)
	require.NoError(t, err)
	live.service.Service = secured
	live.service.principal = principal
	live.seedAccountAxis(t)

	return live
}

// seedAccountAxis satisfies the two account-axis obligations every live
// transaction here has: the transactions table's own foreign key (an intent
// always belongs to one account epoch) and the describe step's account read
// (an intent is rendered from the suite of the account it names).
//
// The seeding mirrors the admission's own write shape — vault row, account
// row and first epoch together inside one manager.Do — because the by-account
// repository speaks only inside a transaction. The vault is seeded in the
// invited state for the same reason the ceremony live tests state: nothing on
// this path reads past the row's existence.
func (l *liveTransactions) seedAccountAxis(t *testing.T) {
	t.Helper()

	value := pendingTransaction(t)
	now := testNow()

	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     value.AccountID.UUID(),
		VaultHash:     artifact.Hash([]byte("the vault this account lives in")),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		KeyEpoch:        uint64(value.KeyEpoch),
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}

	record, err := account.New(ids.VaultIDFromUUID(uuid.Must(uuid.NewV7())), manifest, now)
	require.NoError(t, err)

	epoch := &account.Epoch{
		AccountID: value.AccountID,
		KeyEpoch:  value.KeyEpoch,
		State:     account.EpochStatePreparing,
		CreatedAt: now,
		UpdatedAt: now,
	}

	foundation := &vault.Vault{
		VaultID:    record.VaultID,
		State:      vault.StateInvited,
		VaultHash:  manifest.VaultHash,
		ReceivedAt: now,
		ExpiresAt:  now.Add(time.Hour),
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	err = l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, vaultErr := postgres.NewVaultRepo(l.handle).Insert(ctx, foundation)
		if vaultErr != nil {
			return vaultErr
		}

		inserted, insertErr := postgres.NewAccountRepo(l.handle).Create(ctx, record, epoch)
		if insertErr != nil {
			return insertErr
		}

		if !inserted {
			require.Fail(t, "the seeded account insert matched an existing row")
		}

		return nil
	})
	require.NoError(t, err)

	// The describe step builds the seam's account from the row's format and
	// key before it resolves, and an admission row carries no key until the
	// certificate activation writes one — so the seeded row gets the key the
	// intent's account must have for the resolve to answer. The raw UPDATE is
	// this file's own convention for a mutation no application path offers in
	// this shape (expire, forgeApprovalArtifact).
	_, err = l.pool.Exec(t.Context(),
		"UPDATE accounts SET public_key = $2 WHERE account_id = $1",
		value.AccountID.UUID(), generatorPoint())
	require.NoError(t, err)
}

func (l *liveTransactions) seedPending(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	value := pendingTransaction(t)

	err := l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := l.repo.Insert(ctx, value)

		return insertErr
	})
	require.NoError(t, err)

	return value
}

func (l *liveTransactions) read(t *testing.T, intentID ids.IntentID) *transactiondomain.Transaction {
	t.Helper()

	value, err := l.repo.GetByIntentID(t.Context(), intentID)
	require.NoError(t, err)
	require.NotNil(t, value)

	return value
}

func (l *liveTransactions) auditEvents(t *testing.T) []view.AuditEvent {
	t.Helper()

	dto := auditservice.ListDTO{}
	pager, err := dto.Pagination.Build()
	require.NoError(t, err)
	values, err := postgres.NewAuditEventRepo(l.handle).SelectAll(t.Context(), pager.ToPagerSQL())
	require.NoError(t, err)
	items := make([]view.AuditEvent, 0, len(values))
	for _, value := range values {
		items = append(items, view.NewAuditEvent(value))
	}

	return items
}

// poisonedAuditor appends for real and then refuses, so what the rollback
// test proves is that BOTH writes disappear rather than that the second never
// happened.
type poisonedAuditor struct {
	inner transactionservice.AuditAppender
}

func (p poisonedAuditor) Append(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	_, err := p.inner.Append(ctx, subject, eventType, payloadHash, occurredAt)
	if err != nil {
		return nil, err
	}

	return nil, errTestDouble
}

// liveIdentity is one real Ed25519 identity serving both signing domains the
// decision transaction uses: the transaction approval and the audit link.
type liveIdentity struct {
	metadata  domainsigner.Identity
	private   coreidentity.PrivateKey
	signCalls int
}

func (i *liveIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.metadata, nil
}

func (i *liveIdentity) SignTransactionDecisionCanonical(
	_ context.Context, value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	i.signCalls++

	return coreidentity.Sign(i.private, canonical.DomainTransactionApproval, value)
}

func (i *liveIdentity) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	return coreidentity.Sign(i.private, canonical.DomainAuditEvent, value)
}

func seedLiveIdentity(t *testing.T, handle *postgres.Database) *liveIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerIDFromUUID(uuid.Must(uuid.NewV7()))
	sealed := secret.Sealed{
		KDFVersion: 1,
		WrappedDEK: []byte{0x01},
		DEKNonce:   []byte{0x02},
		Nonce:      []byte{0x03},
		Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID:            signerID,
		PartyName:           ids.PartyName(signerID),
		IdentityPublicKey:   coreidentity.PublicKey(public),
		EncryptionPublicKey: encryption.PublicKey().Bytes(),
		SealedIdentityKey:   sealed,
		SealedEncryptionKey: sealed,
		CreatedAtUnixMs:     time.Now().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	return &liveIdentity{
		metadata: domainsigner.Identity{
			SignerID:            signerID,
			PartyName:           ids.PartyName(signerID),
			IdentityPublicKey:   coreidentity.PublicKey(public),
			IdentityFingerprint: coreidentity.PublicKey(public).Fingerprint(),
		},
		private: coreidentity.PrivateKey(private),
	}
}

func (p poisonedAuditor) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	event audit.EventType,
	hash string,
	now time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	value, err := p.Append(ctx, subject, event, hash, now)
	if value != nil {
		value.ActorKind = audit.ActorHuman
		value.Actor = &actor
	}

	return value, err
}
