package pairingservice_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// hostileSecret is the enrollment secret every leak assertion in this package
// looks for. It is exactly the 32 bytes the ruled token shape carries — 43
// unpadded base64url characters once encoded — and it is readable ASCII, so a
// code path that echoes the secret in either form is unmistakable.
const hostileSecret = "HOSTILE-ENROLLMENT-SECRET-32BYTE"

const (
	testHubURL       = "http://hub.internal:8081"
	testRelayAddress = "hub.internal:9443"
	attemptTTL       = 15 * time.Minute
)

// encodedSecret is the secret as it appears inside a token.
func encodedSecret(secret string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(secret))
}

type fixture struct {
	service    *managementFixture
	attempt    *pairingservice.Attempt
	repo       *stubRepository
	enrollment *stubEnrollment
	identity   *stubIdentity
	auditor    *stubAuditor
	manager    *stubManager
	clock      *stubClock
	hub        hubIdentity
	token      string
}

type hubIdentity struct {
	id      ids.HubID
	public  []byte
	private ed25519.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	return newFixtureOver(t, &stubRepository{}, attemptTTL)
}

// newFixtureOver composes a service over a caller-supplied repository and TTL.
// The restart test needs the first: a fixture whose repository field is
// reassigned after construction leaves the service holding the other one, and
// would have proved nothing about a process restarting over the same storage.
func newFixtureOver(t *testing.T, repo *stubRepository, ttl time.Duration) *fixture {
	t.Helper()

	return newFixtureWithRow(t, repo, ttl, nil)
}

// newFixtureWithRow is newFixtureOver with the signer's settings row a test
// names; nil is a named signer.
func newFixtureWithRow(
	t *testing.T, repo *stubRepository, ttl time.Duration, row pairingservice.SignerRow,
) *fixture {
	t.Helper()

	hubPublic, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	hub := hubIdentity{
		id:      ids.HubID(uuid.Must(uuid.NewV7())),
		public:  hubPublic,
		private: hubPrivate,
	}

	clock := &stubClock{now: time.Unix(1_700_000_000, 0).UTC()}
	auditor := &stubAuditor{}
	manager := &stubManager{}
	identity := newStubIdentity(t)
	enrollment := &stubEnrollment{
		hub:       hub,
		expiresAt: clock.now.Add(time.Hour),
		relay:     testRelayAddress,
		manager:   manager,
	}

	attempt := pairingservice.NewAttempt()

	return &fixture{
		service: testNew(t, testDeps{
			attempt:    attempt,
			auditor:    auditor,
			enrollment: enrollment,
			identity:   identity,
			manager:    manager,
			repo:       repo,
			respMapper: pairingservice.NewRespMapper(),
			signerRow:  row,
			ttl:        ttl,
			now:        clock.Now,
		}),
		attempt:    attempt,
		repo:       repo,
		enrollment: enrollment,
		identity:   identity,
		auditor:    auditor,
		manager:    manager,
		clock:      clock,
		hub:        hub,
		token:      mintToken(t, hostileSecret),
	}
}

// mintToken builds the self-describing credential the Hub issues:
// vksenroll:v1:<base64url, no padding, of {"endpoint","secret"}>.
// The endpoint belongs to the fixture; malformed variants use mustJSON.
//
// The secret must be the ruled 32 bytes: a fixture that minted another length
// would be minting a token the product refuses, and every test over it would
// prove the refusal rather than the behaviour it names.
func mintToken(t *testing.T, secret string) string {
	t.Helper()

	require.Len(t, secret, 32, "an enrollment secret is 32 bytes")

	return mintTokenFor(t, testRelayAddress, secret)
}

func mintTokenFor(t *testing.T, relayAddress, secret string) string {
	t.Helper()

	payload, err := json.Marshal(map[string]string{
		"endpoint": relayAddress,
		"secret":   encodedSecret(secret),
	})
	require.NoError(t, err)

	return "vksenroll:v1:" + base64.RawURLEncoding.EncodeToString(payload)
}

type stubClock struct{ now time.Time }

func (c *stubClock) Now() time.Time { return c.now }

func (c *stubClock) advance(by time.Duration) { c.now = c.now.Add(by) }

type stubRepository struct {
	current   *pairing.HubPairing
	inserted  []*pairing.HubPairing
	getErr    error
	lockErr   error
	insertErr error
	locks     int
	// lockedBeforeRead records whether the singleton was serialized before it
	// was read. Reading first is the race the advisory lock exists to close.
	lockedBeforeRead bool
	// refuseInsert models the schema's own uniqueness refusing an insert the
	// read before it did not see.
	refuseInsert bool
}

func (r *stubRepository) Get(context.Context) (*pairing.HubPairing, bool, error) {
	return r.current.Clone(), r.current != nil, r.getErr
}

func (r *stubRepository) LockHubPairing(context.Context) error {
	r.locks++

	return r.lockErr
}

func (r *stubRepository) GetLockBySingleton(context.Context) (*pairing.HubPairing, bool, error) {
	r.lockedBeforeRead = r.locks > 0

	return r.current.Clone(), r.current.Clone() != nil, nil
}

func (r *stubRepository) Insert(_ context.Context, value *pairing.HubPairing) (bool, error) {
	if r.insertErr != nil {
		return false, r.insertErr
	}

	if r.refuseInsert {
		return false, nil
	}

	if r.current != nil {
		return false, nil
	}

	r.inserted = append(r.inserted, value)
	r.current = value

	return true, nil
}

type stubEnrollment struct {
	completed  bool
	onBegin    func()
	hub        hubIdentity
	expiresAt  time.Time
	relay      string
	beginCalls int

	// manager, when set, is asked whether a transaction was open at the
	// moment this Hub call was made.
	manager *stubManager
	// insideTransaction records that answer for the last call.
	insideTransaction bool

	beginErr    error
	completeErr error

	// The completion substitutions a hostile Hub attempts.
	completeHubID     *ids.HubID
	completeKey       []byte
	completeRelay     string
	completeCalls     int
	lastSubmission    pairing.EnrollmentSubmission
	challengeOverride []byte
}

func (e *stubEnrollment) Begin(
	_ context.Context, hubURL, token string,
) (pairing.EnrollmentBegin, error) {
	e.beginCalls++
	if e.onBegin != nil {
		e.onBegin()
	}
	e.noteTransaction()

	if e.beginErr != nil {
		return pairing.EnrollmentBegin{}, e.beginErr
	}

	_ = hubURL
	_ = token

	challenge := []byte("hub-minted-challenge")
	if e.challengeOverride != nil {
		challenge = e.challengeOverride
	}

	return pairing.EnrollmentBegin{
		IsCompleted:       e.completed,
		HubID:             e.hub.id,
		IdentityPublicKey: e.hub.public,
		Challenge:         challenge,
		RelayAddress:      e.relay,
		ExpiresAt:         e.expiresAt,
	}, nil
}

func (e *stubEnrollment) Complete(
	_ context.Context, _ string, submission pairing.EnrollmentSubmission,
) (pairing.EnrollmentCompletion, error) {
	e.completeCalls++
	e.lastSubmission = submission

	e.noteTransaction()

	if e.completeErr != nil {
		return pairing.EnrollmentCompletion{}, e.completeErr
	}

	hubID := e.hub.id
	if e.completeHubID != nil {
		hubID = *e.completeHubID
	}

	key := e.hub.public
	if e.completeKey != nil {
		key = e.completeKey
	}

	relay := e.relay
	if e.completeRelay != "" {
		relay = e.completeRelay
	}

	return pairing.EnrollmentCompletion{
		HubID:             hubID,
		IdentityPublicKey: key,
		RelayAddress:      relay,
	}, nil
}

// noteTransaction detects an outbound Hub call made while a database
// transaction is open; the call itself is where the test can observe this.
func (e *stubEnrollment) noteTransaction() {
	if e.manager != nil && e.manager.open {
		e.insideTransaction = true
	}
}

type stubIdentity struct {
	onSign      func()
	metadata    domainsigner.Identity
	private     coreidentity.PrivateKey
	metadataErr error
	signErr     error
	signed      []domainsigner.EnrollmentChallengeCanonical
}

func newStubIdentity(t *testing.T) *stubIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.Must(uuid.NewV7()))

	return &stubIdentity{
		metadata: domainsigner.Identity{
			SignerID:              signerID,
			PartyName:             artifacts.PartyName(signerID.UUID()),
			IdentityPublicKey:     coreidentity.PublicKey(public),
			EncryptionPublicKey:   encryption.PublicKey().Bytes(),
			IdentityFingerprint:   coreidentity.PublicKey(public).Fingerprint(),
			EncryptionFingerprint: coreidentity.PublicKey(encryption.PublicKey().Bytes()).Fingerprint(),
		},
		private: coreidentity.PrivateKey(private),
	}
}

func (i *stubIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.metadata, i.metadataErr
}

func (i *stubIdentity) SignEnrollmentChallenge(
	_ context.Context, value domainsigner.EnrollmentChallengeCanonical,
) ([]byte, error) {
	if i.signErr != nil {
		return nil, i.signErr
	}

	if i.onSign != nil {
		i.onSign()
	}
	i.signed = append(i.signed, value)

	return coreidentity.Sign(i.private, canonical.DomainEnrollmentChallenge, value)
}

type stubAuditor struct {
	events []audit.EventType
	err    error
}

func (a *stubAuditor) Append(
	_ context.Context, _ audit.Subject, eventType audit.EventType, payloadHash string, occurredAt time.Time,
) (*audit.Event, error) {
	if a.err != nil {
		return nil, a.err
	}

	a.events = append(a.events, eventType)

	return &audit.Event{
		EventType: eventType, EventPayloadHash: payloadHash, CreatedAt: occurredAt,
	}, nil
}

// stubManager runs the callback and reports whether it committed, so a test
// can tell a rolled-back transaction from one that never ran.
type stubManager struct {
	calls     int
	committed int
	open      bool
}

func (m *stubManager) Do(ctx context.Context, fn func(context.Context) error) error {
	m.calls++
	m.open = true

	defer func() { m.open = false }()

	err := fn(ctx)
	if err != nil {
		return err
	}

	m.committed++

	return nil
}

func (a *stubAuditor) AppendWithActor(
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
