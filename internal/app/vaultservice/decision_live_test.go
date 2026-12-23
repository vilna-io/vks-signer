package vaultservice_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

// Atomicity is the one property a fake transaction cannot demonstrate, so
// these tests run against a real database with the real audit service in the
// decision's own transaction.

// The decision, its exact bytes, its state, its MANAGER source and its audit
// link are all there after one call — and the audit event names the artifact
// that was stored, not some other hash.
func TestDecisionAndItsAuditEventCommitTogether(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	invited := live.seedInvited(t)

	decided, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	stored := live.read(t, invited.VaultID)
	require.Equal(t, vault.StateAccepted, stored.State)
	require.Equal(t, vault.DecisionSourceManager, stored.Acceptance.Source)
	require.Equal(t, live.invitation(t, invited.VaultID), decided.Item,
		"the answer is not the row the decision committed")
	require.Equal(t, "accepted", decided.Item.State)
	require.Equal(t, null.From(stored.Acceptance.DecidedAt), decided.Item.DecidedAt)

	events := live.auditEvents(t)
	require.Len(t, events, 1)
	require.Equal(t, string(audit.EventTypeVaultAccepted), events[0].EventType)
	require.Equal(t, stored.Acceptance.ArtifactHash, events[0].EventPayloadHash)
}

// An audit append that fails takes the decision down with it. The poisoned
// appender inserts a real link first and only then refuses, so what this
// proves is a rollback of BOTH writes rather than of a call that never
// happened.
func TestAFailingAuditAppendLeavesTheVaultUndecided(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, func(inner auditing) auditing {
		return poisonedAuditor{inner: inner}
	}, testNow)
	invited := live.seedInvited(t)

	_, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errTestDouble)

	stored := live.read(t, invited.VaultID)
	require.Equal(t, vault.StateInvited, stored.State)
	require.Nil(t, stored.Acceptance)
	require.Empty(t, live.auditEvents(t), "a rolled-back decision left a link in the chain")
}

// The same decision twice is one decision. The second call returns what the
// first committed — same bytes, same hash, same time — and adds nothing.
func TestARepeatedDecisionWritesNoSecondAuditEvent(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	invited := live.seedInvited(t)

	first, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionRejected)},
	)
	require.NoError(t, err)

	second, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionRejected)},
	)
	require.NoError(t, err)

	require.Equal(t, first, second, "the repeat answered with something other than the stored decision")
	require.Equal(t, live.invitation(t, invited.VaultID), first.Item)
	require.Len(t, live.auditEvents(t), 1)
	require.Equal(t, 1, live.identity.signCalls, "a repeat produced a second signature")
}

// The opposite verdict never overwrites a committed one, and never adds a
// link claiming it did.
func TestAConflictingDecisionLeavesTheStoredArtifactUntouched(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	invited := live.seedInvited(t)

	_, err := live.service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.NoError(t, err)

	accepted := live.read(t, invited.VaultID)

	_, err = live.service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionRejected),
	})
	require.ErrorIs(t, err, errorz.VaultDecisionConflict)

	stored := live.read(t, invited.VaultID)
	require.Equal(t, vault.StateAccepted, stored.State)
	require.Equal(t, accepted.Acceptance.ArtifactBytes, stored.Acceptance.ArtifactBytes)
	require.Len(t, live.auditEvents(t), 1)
}

// One decision, read three ways, rendered identically.
//
// The clock here is aligned to neither a millisecond nor a microsecond, which
// is what a real one is. Three representations meet in this row — the artifact
// signs whole milliseconds, timestamptz stores microseconds, and the process
// clock reads nanoseconds — so without normalisation the answer to the FIRST
// decision, the answer to a repeat of it and the answer to a plain read are
// three different times for one decision, and a manager watching the screen
// sees the row change after nothing happened.
//
// Compared as the rendered decision half rather than as time.Time values on
// purpose: a difference in location renders and compares differently while two
// time.Time values for the same instant would still pass require.Equal under
// .UTC().
func TestTheFirstDecisionResponseRendersIdenticallyToEveryLaterRead(t *testing.T) {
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
	live := newLiveVaults(t, nil, func() time.Time { return instant })
	invited := live.seedInvited(t)

	first, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	repeated, err := live.service.Decide(
		t.Context(),
		vaultservice.DecideDTO{VaultID: invited.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.NoError(t, err)

	reread := live.read(t, invited.VaultID)

	found, err := live.service.FindInvitation(t.Context(), live.service.principal, ids.InvitationID(invited.VaultID))
	require.NoError(t, err)

	// The premise the first answer rests on, pinned where it is used: the
	// repository decode boundary normalizes every timestamptz to UTC,
	// so a decoded row never carries this process's local zone. Without it the
	// in-memory answer and the decoded one would differ by an offset on every
	// machine that is not UTC.
	require.Equal(t, time.UTC, reread.Acceptance.DecidedAt.Location(),
		"a decoded decision time is not in UTC — the storage adapter's scan location was lost")

	require.Equal(t, first.Item, repeated.Item,
		"the repeat of a committed decision renders differently from the decision itself")
	require.Equal(t, first.Item, found.Item,
		"a plain read renders differently from the decision that produced the row")

	// The signed instant IS the stored instant, which is the property the
	// normalisation exists for: a reader verifies DecidedAtUnixMs against the
	// artifact, and the manager reads decided_at off the row.
	signed, err := artifact.Decode(reread.Acceptance.ArtifactBytes)
	require.NoError(t, err)

	acceptance, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)
	require.Equal(t, reread.Acceptance.DecidedAt.UnixMilli(), acceptance.DecidedAtUnixMs)
	require.Zero(t, reread.Acceptance.DecidedAt.Nanosecond()%int(time.Millisecond),
		"the stored decision time carries sub-millisecond precision the artifact cannot")
	require.Equal(t, instant.Truncate(time.Millisecond).UnixMilli(), acceptance.DecidedAtUnixMs)
}

// ── the live fixture ──────────────────────────────────────────────────────

type liveVaults struct {
	handle   postgres.Handle
	service  *managementFixture
	manager  *postgres.Manager
	repo     *postgres.VaultRepo
	audit    *auditservice.Chain
	identity *liveIdentity
}

// newLiveVaults wires the real service over a throwaway database. wrap, when
// given, sits between the service and the real audit chain.
func newLiveVaults(
	t *testing.T,
	wrap func(auditing) auditing,
	now func() time.Time,
) *liveVaults {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewHandle(database.Pool(t))

	identity := seedLiveIdentity(t, handle)
	manager := postgres.NewManager(handle)
	auditor := auditservice.NewChain(postgres.NewAuditEventRepo(handle), identity)
	repo := postgres.NewVaultRepo(handle)

	var appender auditing = auditor
	if wrap != nil {
		appender = wrap(appender)
	}

	live := &liveVaults{
		handle: handle,
		service: testNew(t, testDeps{
			auditor:      appender,
			domainMapper: vaultservice.NewDomainMapper(),
			identity:     identity,
			manager:      manager,
			repo:         repo,
			invitations:  postgres.NewVaultVersionRepo(handle),
			accounts:     postgres.NewAccountRepo(handle),
			respMapper:   vaultservice.NewRespMapper(),
			now:          now,
		}),
		manager:  manager,
		repo:     repo,
		audit:    auditor,
		identity: identity,
	}
	authorizer, principal := businessPrincipal(t, handle, manager, "fixture-owner")
	secured, err := live.service.withAuthorizer(authorizer)
	require.NoError(t, err)
	live.service.Service = secured
	live.service.principal = principal

	return live
}

func (l *liveVaults) seedInvited(t *testing.T) *vault.Vault {
	t.Helper()

	value := invitedVault(t)

	err := l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := l.repo.Insert(ctx, value)

		return insertErr
	})
	require.NoError(t, err)

	return value
}

// invitation is the invitation to a vault's first version as the managers'
// list shows it.
func (l *liveVaults) invitation(t *testing.T, vaultID ids.VaultID) view.InvitationView {
	t.Helper()

	found, err := l.service.FindInvitation(t.Context(), l.service.principal, ids.InvitationID(vaultID))
	require.NoError(t, err)

	return found.Item
}

func (l *liveVaults) read(t *testing.T, vaultID ids.VaultID) *vault.Vault {
	t.Helper()

	value, found, err := l.repo.GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)

	return value
}

func (l *liveVaults) auditEvents(t *testing.T) []view.AuditEventView {
	t.Helper()

	dto := auditservice.ListDTO{}
	pager, err := dto.Pagination.Build()
	require.NoError(t, err)
	values, err := postgres.NewAuditEventRepo(l.handle).SelectAll(t.Context(), pager.ToPagerSQL())
	require.NoError(t, err)
	items := make([]view.AuditEventView, 0, len(values))
	for _, value := range values {
		items = append(items, view.ToAuditEventView(value))
	}

	return items
}

// poisonedAuditor appends for real and then refuses. It is the only way to
// prove the decision write rolls back rather than never happening.
type poisonedAuditor struct {
	inner vaultservice.AuditAppender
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
// decision transaction uses: the vault acceptance and the audit link.
type liveIdentity struct {
	metadata  domainsigner.Identity
	private   coreidentity.PrivateKey
	signCalls int
}

func (i *liveIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.metadata, nil
}

func (i *liveIdentity) SignVaultDecisionCanonical(
	_ context.Context, value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	i.signCalls++

	return coreidentity.Sign(i.private, canonical.DomainVaultAcceptance, value)
}

func (i *liveIdentity) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	return coreidentity.Sign(i.private, canonical.DomainAuditEvent, value)
}

func seedLiveIdentity(t *testing.T, handle postgres.Handle) *liveIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.Must(uuid.NewV7()))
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
			SignerID:              signerID,
			PartyName:             ids.PartyName(signerID),
			IdentityPublicKey:     coreidentity.PublicKey(public),
			IdentityFingerprint:   coreidentity.PublicKey(public).Fingerprint(),
			EncryptionFingerprint: coreidentity.PublicKey(encryption.PublicKey().Bytes()).Fingerprint(),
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
		value.ActorKind = audit.ActorKindHuman
		value.Actor = &actor
	}

	return value, err
}
