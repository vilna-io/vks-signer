package pairing_service_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The pairing and its audit event are one transaction against a real
// database. A stub manager can be made to look atomic; only a real transaction
// shows that it is.
func TestConfirmCommitsThePairingAndItsAuditInOneTransaction(t *testing.T) {
	t.Parallel()

	live := newLiveFixture(t)

	_, err := live.service.Begin(t.Context(), live.token)
	require.NoError(t, err)

	committed, err := live.service.Confirm(t.Context())
	require.NoError(t, err)

	stored, err := live.pairings.Get(t.Context())
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, committed.Item.HubID, stored.HubID.UUID())
	require.Equal(t, testRelayAddress, stored.Endpoint)

	require.Equal(t, int64(1), live.count(t, "SELECT count(*) FROM hub_pairing"))
	require.Equal(t, int64(1), live.count(t,
		"SELECT count(*) FROM audit_events WHERE event_type = 'hub_paired'"))
}

// An audit append that fails rolls the pairing back with it. A committed
// pairing the chain does not record is exactly the state the chain exists to
// make impossible, and this is the only test that can tell a rollback from a
// stub that never wrote.
func TestConfirmLeavesNoPairingRowWhenTheAuditAppendFails(t *testing.T) {
	t.Parallel()

	live := newLiveFixture(t)
	live.identity.signAuditErr = errors.New("custody refused the audit signature")

	_, err := live.service.Begin(t.Context(), live.token)
	require.NoError(t, err)

	_, err = live.service.Confirm(t.Context())
	require.Error(t, err)

	stored, err := live.pairings.Get(t.Context())
	require.NoError(t, err)
	require.Nil(t, stored, "a pairing survived an audit failure")

	require.Zero(t, live.count(t, "SELECT count(*) FROM hub_pairing"))
	require.Zero(t, live.count(t, "SELECT count(*) FROM audit_events"))
}

// A second confirmation over the same storage is a stable conflict and writes
// nothing. It is performed rather than assumed: the singleton has to be denied
// at confirm, not only at begin, because begin is not what inserts.
func TestConfirmRefusesASecondPairingAgainstRealStorage(t *testing.T) {
	t.Parallel()

	live := newLiveFixture(t)

	// A second API process that begins while this signer is still unpaired —
	// which is the only way a second confirm can exist at all.
	third := live.sibling(t, mintToken(t, thirdSecret))

	_, err := live.service.Begin(t.Context(), live.token)
	require.NoError(t, err)
	_, err = third.service.Begin(t.Context(), third.token)
	require.NoError(t, err)

	_, err = live.service.Confirm(t.Context())
	require.NoError(t, err)

	// Begin refuses once a pairing exists...
	second := live.sibling(t, mintToken(t, secondSecret))

	_, err = second.service.Begin(t.Context(), second.token)
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)

	// ...and so does confirm, for the attempt that was already held. It is
	// refused BEFORE the Hub is called: a signer that cannot commit must not
	// spend the Hub's one-time token, and must not spend an identity signature
	// on a bundle nothing will store. The identity is shared with the process
	// that DID pair, so what is asserted is that nothing further was signed.
	signedBefore := len(third.identity.signed)

	_, err = third.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrAlreadyPaired)
	require.Zero(t, third.enrollment.completeCalls,
		"a signer that is already paired must not spend the Hub's one-time token")
	require.Len(t, third.identity.signed, signedBefore,
		"a signer that is already paired must not sign an enrollment challenge")

	require.Equal(t, int64(1), live.count(t, "SELECT count(*) FROM hub_pairing"))
	require.Equal(t, int64(1), live.count(t, "SELECT count(*) FROM audit_events"))
}

// Two API processes confirming at the same instant: one commits, the other
// reads as the same stable conflict an existing pairing produces — never as a
// storage failure, and never as a second pairing row.
//
// FOR UPDATE cannot produce this on its own: a row lock on an empty table
// locks nothing, so both would read "absent" and both would insert.
func TestTwoConcurrentConfirmationsLeaveOnePairing(t *testing.T) {
	t.Parallel()

	first := newLiveFixture(t)
	second := first.sibling(t, mintToken(t, secondSecret))

	for _, fixture := range []*liveFixture{first, second} {
		_, err := fixture.service.Begin(t.Context(), fixture.token)
		require.NoError(t, err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)

	for _, fixture := range []*liveFixture{first, second} {
		go func() {
			<-start

			_, err := fixture.service.Confirm(t.Context())
			results <- err
		}()
	}

	close(start)

	var succeeded, conflicted int

	for range 2 {
		err := <-results
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, pairing.ErrAlreadyPaired):
			conflicted++
		default:
			require.FailNow(t, "unexpected outcome", "%v", err)
		}
	}

	require.Equal(t, 1, succeeded, "exactly one confirmation may commit")
	require.Equal(t, 1, conflicted, "the loser must read as the pairing conflict, not as a failure")

	require.Equal(t, int64(1), first.count(t, "SELECT count(*) FROM hub_pairing"))
	require.Equal(t, int64(1), first.count(t,
		"SELECT count(*) FROM audit_events WHERE event_type = 'hub_paired'"))
}

// ── the live fixture ──────────────────────────────────────────────────────

type liveFixture struct {
	service    *managementFixture
	pairings   *postgres.HubPairingRepo
	identity   *liveIdentity
	enrollment *stubEnrollment
	handle     *postgres.Database
	database   *pgtest.Database
	clock      *stubClock
	token      string
}

func newLiveFixture(t *testing.T) *liveFixture {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewDatabase(database.Pool(t))
	identity := newLiveIdentity(t, handle)

	fixture := &liveFixture{
		service: nil, pairings: nil, identity: identity, enrollment: nil,
		handle: handle, database: database, clock: nil, token: mintToken(t, hostileSecret),
	}

	return fixture.compose(t, fixture.token)
}

// sibling is a second API process over the same storage: its own attempt, its
// own token, the same database.
func (l *liveFixture) sibling(t *testing.T, token string) *liveFixture {
	t.Helper()

	sibling := &liveFixture{
		service: nil, pairings: nil, identity: l.identity, enrollment: nil,
		handle: l.handle, database: l.database, clock: nil, token: token,
	}

	return sibling.compose(t, token)
}

func (l *liveFixture) compose(t *testing.T, token string) *liveFixture {
	t.Helper()

	l.pairings = postgres.NewHubPairingRepo(l.handle)
	auditor := auditservice.New(
		postgres.NewManager(l.handle), postgres.NewAuditEventRepo(l.handle), l.identity,
		auditservice.NewRespMapper())

	l.clock = &stubClock{now: time.Unix(1_700_000_000, 0).UTC()}
	hubPublic, _, err := coreidentity.Generate(nil)
	require.NoError(t, err)

	l.enrollment = &stubEnrollment{
		hub: hubIdentity{
			id:     ids.HubIDFromUUID(uuid.Must(uuid.NewV7())),
			public: hubPublic,
		},
		expiresAt: l.clock.now.Add(time.Hour),
		relay:     testRelayAddress,
	}

	l.service = testNew(t,
		pairingservice.NewAttempt(), auditor, l.enrollment, l.identity,
		postgres.NewManager(l.handle), l.pairings, pairingservice.NewRespMapper(),
		attemptTTL, l.clock.Now,
	)
	authorizer, principal := businessPrincipal(t, l.handle, postgres.NewManager(l.handle), "fixture-owner")
	secured, authErr := l.service.withAuthorizer(authorizer)
	require.NoError(t, authErr)
	l.service.Service = secured
	l.service.principal = principal
	l.token = token

	return l
}

func (l *liveFixture) count(t *testing.T, query string) int64 {
	t.Helper()

	var total int64

	require.NoError(t, l.database.Owner.QueryRow(t.Context(), query).Scan(&total))

	return total
}

// liveIdentity is the stub identity above plus the audit-signing half, backed
// by a signer identity row this fixture inserts — the audit chain has a
// foreign key to it.
type liveIdentity struct {
	*stubIdentity

	signAuditErr error
}

func newLiveIdentity(t *testing.T, handle *postgres.Database) *liveIdentity {
	t.Helper()

	identity := newStubIdentity(t)
	insertIdentityRow(t, handle, identity)

	return &liveIdentity{stubIdentity: identity, signAuditErr: nil}
}

func (l *liveIdentity) SignAuditEvent(
	_ context.Context, value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	if l.signAuditErr != nil {
		return nil, l.signAuditErr
	}

	return coreidentity.Sign(l.private, canonical.DomainAuditEvent, value)
}

// insertIdentityRow installs the signer identity the audit chain references.
// The sealed halves are opaque bytes here: this fixture never opens them, and
// the storage layer stores them as it received them.
func insertIdentityRow(t *testing.T, handle *postgres.Database, identity *stubIdentity) {
	t.Helper()

	sealed := secret.Sealed{
		KDFVersion: 1,
		WrappedDEK: []byte{0x01},
		DEKNonce:   []byte{0x02},
		Nonce:      []byte{0x03},
		Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID:            identity.metadata.SignerID,
		PartyName:           identity.metadata.PartyName,
		IdentityPublicKey:   identity.metadata.IdentityPublicKey,
		EncryptionPublicKey: identity.metadata.EncryptionPublicKey,
		SealedIdentityKey:   sealed,
		SealedEncryptionKey: sealed,
		CreatedAtUnixMs:     time.Unix(1_700_000_000, 0).UTC().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)
}
