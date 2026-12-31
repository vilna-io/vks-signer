package auditservice_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The first event of a signer's life opens the chain: sequence zero, no
// predecessor. That emptiness is what makes the head identifiable, and the
// schema refuses any other shape for sequence zero.
func TestAppendOpensTheChainWithoutAPredecessor(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)

	event, err := appendix.service.Append(
		t.Context(), audit.Subject{}, audit.EventTypeHubPaired, "", appendix.now)
	require.NoError(t, err)

	require.Equal(t, int64(0), event.Sequence)
	require.False(t, event.PreviousEventHash.Valid)
	require.Equal(t, audit.EventTypeHubPaired, event.EventType)
	require.Equal(t, appendix.identity.metadata.SignerID, event.SignerID)
	require.Equal(t, appendix.now, event.CreatedAt)
	require.Same(t, event, appendix.repo.inserted[0])
}

// Every later event names the one before it by hash. A chain that did not
// would be a list.
func TestAppendLinksEachEventToTheStoredHead(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)

	head, err := appendix.service.Append(t.Context(), audit.Subject{}, audit.EventTypeHubPaired, "", appendix.now)
	require.NoError(t, err)

	appendix.repo.head = head

	next, err := appendix.service.Append(
		t.Context(), audit.Subject{}, audit.EventTypeVaultInvited, "", appendix.now.Add(time.Second))
	require.NoError(t, err)

	require.Equal(t, int64(1), next.Sequence)
	require.True(t, next.PreviousEventHash.Valid)
	require.Equal(t, head.CanonicalHash, next.PreviousEventHash.Val)
}

// The stored bytes are the artifact's own canonical encoding and the stored
// hash is that artifact's hash — verified by rebuilding the artifact from the
// projection and checking the signature the custodian produced. Storing
// bytes nobody can verify would make the chain evidence of nothing.
func TestAppendStoresVerifiableCanonicalBytes(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)

	event, err := appendix.service.Append(t.Context(), audit.Subject{}, audit.EventTypeHubPaired, "", appendix.now)
	require.NoError(t, err)

	rebuilt := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           event.EventID.UUID(),
		SignerID:          event.SignerID.UUID(),
		Sequence:          uint64(event.Sequence),
		PreviousEventHash: "",
		EventType:         artifacts.EventType(event.EventType),
		EventPayloadHash:  event.EventPayloadHash,
		CreatedAtUnixMs:   event.CreatedAt.UnixMilli(),
		IdentitySignature: event.IdentitySignature,
	}

	require.Equal(t, rebuilt.Canonical(), event.CanonicalBytes)
	require.Equal(t, rebuilt.Hash(), event.CanonicalHash)
	require.NoError(t, rebuilt.Verify(appendix.identity.metadata.IdentityPublicKey))
}

// An event payload hash is a hash or it is nothing. The schema says the same
// thing, but a refusal that reaches the caller as a coded error is better
// than one that reaches it as a constraint violation.
func TestAppendRefusesAPayloadHashThatIsNotOne(t *testing.T) {
	t.Parallel()

	for _, malformed := range []string{
		"not-a-hash",
		"sha256:short",
		"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		appendix := newAppendFixture(t)

		_, err := appendix.service.Append(
			t.Context(), audit.Subject{}, audit.EventTypeHubPaired, malformed, appendix.now)
		require.Error(t, err, "payload hash %q was accepted", malformed)

		require.ErrorIs(t, err, errorz.AuditPayloadHashInvalid)
		require.Empty(t, appendix.repo.inserted, "a refused event must not be appended")
	}
}

// A signing failure appends nothing: an unsigned link is not a link.
func TestAppendWritesNothingWhenTheSignatureFails(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)
	appendix.identity.signErr = errors.New("custody is closed")

	_, err := appendix.service.Append(t.Context(), audit.Subject{}, audit.EventTypeHubPaired, "", appendix.now)
	require.Error(t, err)
	require.Empty(t, appendix.repo.inserted)
}

// Append runs inside its caller's transaction and opens none of its own: the
// pairing and its audit event commit together or not at all, and a nested
// transaction here would break that.
func TestAppendOpensNoTransactionOfItsOwn(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)

	_, err := appendix.service.Append(t.Context(), audit.Subject{}, audit.EventTypeHubPaired, "", appendix.now)
	require.NoError(t, err)

	require.Zero(t, appendix.manager.calls, "Append opened a transaction of its own")
}

// The subject a caller names lands in TWO places at once: the stored event's
// own columns and the signed artifact's canonical bytes. The artifact half is
// what makes the naming tamper-evident — a subject rewritten in storage no
// longer matches the chain's own signature — and it only holds if the
// artifact carries the ids from the start rather than growing them in the
// projection layer.
func TestAppendNamesItsSubjectInEventAndArtifact(t *testing.T) {
	t.Parallel()

	appendix := newAppendFixture(t)

	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	event, err := appendix.service.Append(
		t.Context(),
		audit.Subject{VaultID: null.From(vaultID), AccountID: null.From(accountID)},
		audit.EventTypeAccountCreated,
		"",
		appendix.now,
	)
	require.NoError(t, err)

	require.True(t, event.VaultID.Valid)
	require.Equal(t, vaultID, event.VaultID.Val)
	require.True(t, event.AccountID.Valid)
	require.Equal(t, accountID, event.AccountID.Val)

	rebuilt := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           event.EventID.UUID(),
		SignerID:          event.SignerID.UUID(),
		Sequence:          uint64(event.Sequence),
		VaultID:           vaultID.UUID(),
		AccountID:         accountID.UUID(),
		EventType:         artifacts.EventType(event.EventType),
		EventPayloadHash:  event.EventPayloadHash,
		CreatedAtUnixMs:   event.CreatedAt.UnixMilli(),
		IdentitySignature: event.IdentitySignature,
	}

	require.Equal(t, rebuilt.Canonical(), event.CanonicalBytes,
		"the stored bytes must carry the subject the artifact signs")
	require.NoError(t, rebuilt.Verify(appendix.identity.metadata.IdentityPublicKey))
}

// ── fixture ───────────────────────────────────────────────────────────────

type appendFixture struct {
	service  *auditservice.Chain
	repo     *appendRepository
	identity *appendIdentity
	manager  *appendManager
	now      time.Time
}

func newAppendFixture(t *testing.T) *appendFixture {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.Must(uuid.NewV7()))

	identity := &appendIdentity{
		metadata: domainsigner.Identity{
			SignerID:            signerID,
			PartyName:           artifacts.PartyName(signerID.UUID()),
			IdentityPublicKey:   coreidentity.PublicKey(public),
			IdentityFingerprint: coreidentity.PublicKey(public).Fingerprint(),
		},
		private: coreidentity.PrivateKey(private),
	}
	repo := &appendRepository{}
	manager := &appendManager{}

	return &appendFixture{
		service:  auditservice.NewChain(repo, identity),
		repo:     repo,
		identity: identity,
		manager:  manager,
		now:      time.Unix(1_700_000_000, 0).UTC(),
	}
}

type appendRepository struct {
	head      *audit.Event
	inserted  []*audit.Event
	insertErr error
	locked    int
	lockErr   error
	// lockedBeforeHead records whether the chain was serialized before its
	// head was read. Reading first is the whole defect the lock exists for.
	lockedBeforeHead bool
}

func (r *appendRepository) LockChain(context.Context) error {
	r.locked++

	return r.lockErr
}

func (r *appendRepository) Insert(_ context.Context, value *audit.Event) error {
	if r.insertErr != nil {
		return r.insertErr
	}

	r.inserted = append(r.inserted, value)

	return nil
}

func (r *appendRepository) GetLatestBySignerID(context.Context, ids.SignerID) (*audit.Event, bool, error) {
	r.lockedBeforeHead = r.locked > 0

	return r.head, r.head != nil, nil
}

func (*appendRepository) GetLatestByAccountID(
	context.Context, ids.AccountID,
) (*audit.Event, bool, error) {
	return nil, false, nil
}

func (*appendRepository) FindByTypeAndPayload(
	context.Context, audit.EventType, string,
) (*audit.Event, bool, error) {
	return nil, false, nil
}

func (*appendRepository) SelectAll(context.Context, paging.PagerSQL) ([]*audit.Event, error) {
	return nil, nil
}

func (*appendRepository) Count(context.Context) (int64, error) { return 0, nil }

type appendIdentity struct {
	metadata    domainsigner.Identity
	private     coreidentity.PrivateKey
	signErr     error
	metadataErr error
}

func (i *appendIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.metadata, i.metadataErr
}

func (i *appendIdentity) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	if i.signErr != nil {
		return nil, i.signErr
	}

	return coreidentity.Sign(i.private, canonical.DomainAuditEvent, value)
}

type appendManager struct{ calls int }

func (m *appendManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	m.calls++

	return fn(ctx)
}

func TestHumanActorIsUnsignedLocalMetadata(t *testing.T) {
	t.Parallel()
	appendix := newAppendFixture(t)
	actor := audit.Actor{UserID: ids.UserID(uuid.New()), LoginSnapshot: "Owner"}
	event, err := appendix.service.AppendWithActor(
		t.Context(),
		audit.NoSubject(),
		audit.EventTypeHubPaired,
		"",
		appendix.now,
		actor,
	)
	require.NoError(t, err)
	require.Equal(t, audit.ActorKindHuman, event.ActorKind)
	require.Equal(t, actor, *event.Actor)
	cloned := event.Clone()
	cloned.Actor.LoginSnapshot = "different"
	require.Equal(t, "Owner", event.Actor.LoginSnapshot)
	rebuilt := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           event.EventID.UUID(),
		SignerID:          event.SignerID.UUID(),
		EventType:         artifacts.EventType(event.EventType),
		CreatedAtUnixMs:   event.CreatedAt.UnixMilli(),
		IdentitySignature: event.IdentitySignature,
	}
	require.Equal(t, rebuilt.Canonical(), event.CanonicalBytes)
	require.Equal(t, rebuilt.Hash(), event.CanonicalHash)
	require.NoError(t, rebuilt.Verify(appendix.identity.metadata.IdentityPublicKey))
	system, err := appendix.service.Append(t.Context(), audit.NoSubject(), audit.EventTypeHubPaired, "", appendix.now)
	require.NoError(t, err)
	require.Equal(t, audit.ActorKindSystem, system.ActorKind)
	require.Nil(t, system.Actor)
}

func (*appendManager) Do(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }
