// supervisor_test.go mirrors supervisor.go, which declares the Supervisor and
// the Dependencies that wire its ports. It carries the shared harness and the
// hand-written doubles every case in this package composes it from, and NO
// Test functions of its own: the cases live in the test files named for the
// source files whose behaviour they pin (dispatch_test.go, relay_test.go,
// lifecycle_test.go, worker_test.go, naming_test.go, shutdown_test.go,
// watchdog_test.go, composed_test.go, endtoend_test.go, fence_postgres_test.go,
// policy_test.go, policy_postgres_test.go, and the package-internal in-package
// test files).

package announcementresponder_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The whole suite runs on short intervals: every duration below is chosen so a
// lifecycle that takes seconds in a deployment takes milliseconds here, and so
// a test that waits for a transition waits for a handful of them rather than
// for one whose boundary it could race.
const (
	tick      = 20 * time.Millisecond
	patience  = 5 * time.Second
	drainStep = 500 * time.Millisecond
)

// livenessDeadline is the heartbeat timeout the two tests that exercise the
// liveness deadline set for themselves. It is short enough that a Hub which
// stops answering is noticed inside this suite's patience, and it is spelled
// at their call sites rather than here so that forgetting it fails those
// tests instead of silently ending every other session in the suite.
const livenessDeadline = 5 * tick

// defaultSignerName is what every harness announces unless a test says
// otherwise. It is non-empty on purpose: a signer cannot be paired before its
// manager names it (the API process refuses with 412), so an empty name is the
// exceptional case and the tests that want it ask for it.
const defaultSignerName = "signer-under-test"

// testConfig starts from the architecture's own values so that a change to
// one of them reaches the tests instead of stopping at a literal, and
// overrides only what a test process must do differently.
func testConfig() announcementresponder.Config {
	config := announcementresponder.NormativeConfig()

	// The poll cadence is normative for a deployment and useless here: a
	// suite that waits a second per poll waits for the wrong thing.
	config.PairingPollInterval = tick
	config.HandshakeTimeout = 20 * tick
	config.HeartbeatInterval = tick
	// No test reaches this deadline by default: a short one would end a session
	// a test is still using as soon as the test outlives a few ticks.
	config.HeartbeatTimeout = time.Hour
	config.BackoffInitial = tick
	config.BackoffMax = 2 * tick
	// An hour, so an attempt wrongly taken for a verified refusal never comes
	// back inside this suite's patience; the tests about the refusal itself
	// run on a synctest clock.
	config.HubRefusedRetry = time.Hour
	config.MPCQueueCapacity = 8
	config.BackupQueueCapacity = 16
	// An hour, so a test about something else sees exactly one key pass, at
	// attach; the tests about the pass set their own interval.
	config.BackupKeyPassInterval = time.Hour
	config.DrainTimeout = drainStep

	return config
}

// hubKeys is the Hub half of the pinned pairing: the identity key a signer
// pinned when its manager confirmed the enrollment.
type hubKeys struct {
	id      ids.HubID
	public  identity.PublicKey
	private identity.PrivateKey
}

func newHubKeys(t *testing.T) hubKeys {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	return hubKeys{id: ids.HubID(uuid.New()), public: public, private: private}
}

// helloShape is every value a hostile Hub might substitute in its half of the
// handshake. Each hostile test changes exactly one field of a conforming one.
type helloShape struct {
	hubID      ids.HubID
	signerID   ids.SignerID
	advertised identity.PublicKey
	version    protocol.SignerProtocolVersion
	signing    identity.PrivateKey
	nonce      []byte
	sentAt     time.Time
	hubRelease support.Release
	status     support.Status

	// The Hub's answer about the announced name. It is outside the signed
	// body, so a shape carries it beside the fields above rather than among
	// them, and sign below attaches it after the signature is made.
	signerName string
	nameStatus pairing.SignerNameStatus

	// tamper, when set, changes the rendered hello after it was signed: the
	// shape of a frame altered on the way.
	tamper func(*pairing.HubHello)
}

// answering is the same shape with the Hub's verdict on the name attached.
func (s helloShape) answering(name string, status pairing.SignerNameStatus) helloShape {
	s.signerName = name
	s.nameStatus = status

	return s
}

// hello is the conforming shape: this Hub, this signer, and — the field the
// freshness rests on — the exact challenge the signer just sent.
func (h hubKeys) hello(signerID ids.SignerID, challenge []byte) helloShape {
	return helloShape{
		hubID:      h.id,
		signerID:   signerID,
		advertised: h.public,
		version:    protocol.SignerProtocolV2,
		signing:    h.private,
		nonce:      challenge,
		sentAt:     time.Now(),
		hubRelease: sessiontest.SupportedRelease,
		status: support.Status{
			State: support.StateSupported, LatestRelease: sessiontest.SupportedRelease,
			SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
		},
		signerName: "",
		nameStatus: pairing.SignerNameUnspecified,
		tamper:     nil,
	}
}

// sign renders a shape into the frame a Hub would send.
func (s helloShape) sign(t *testing.T) pairing.HubHello {
	t.Helper()

	body := artifacts.HubHelloBody{
		Version:              artifacts.HubHelloBodyVersion,
		ProtocolVersion:      s.version,
		HubID:                s.hubID.UUID(),
		SignerID:             s.signerID.UUID(),
		HubIdentityPublicKey: s.advertised,
		Nonce:                s.nonce,
		SentAtUnixMs:         s.sentAt.UnixMilli(),
		HubRelease:           s.hubRelease,
		Support:              s.status,
		IdentitySignature:    nil,
	}

	// Signed without Validate on purpose: a hostile Hub signs whatever it
	// likes, and the signer is the one that has to refuse it.
	signature, err := identity.Sign(s.signing, canonical.DomainHubHello, body.Canonical())
	require.NoError(t, err)

	// The name answer is attached AFTER the signature, which is what makes
	// these tests able to say anything about it: nothing in the canonical
	// body above names it, so a hostile Hub can substitute either field
	// without disturbing a signature that still verifies.
	hello := pairing.HubHello{
		HubID:                s.hubID,
		SignerID:             s.signerID,
		HubIdentityPublicKey: s.advertised,
		Nonce:                body.Nonce,
		SentAtUnixMs:         body.SentAtUnixMs,
		ProtocolVersion:      s.version,
		HubRelease:           s.hubRelease,
		Support:              s.status,
		IdentitySignature:    signature,
		SignerName:           s.signerName,
		SignerNameStatus:     s.nameStatus,
	}

	if s.tamper != nil {
		s.tamper(&hello)
	}

	return hello
}

// signedHelloBody rebuilds the body a signer hello claims to have signed,
// the way the Hub rebuilds it from the wire.
func signedHelloBody(hello pairing.SignerHello) artifacts.SignerHelloBody {
	return artifacts.SignerHelloBody{
		Version:           artifacts.SignerHelloBodyVersion,
		ProtocolVersion:   hello.ProtocolVersion,
		SignerID:          hello.SignerID.UUID(),
		HubID:             hello.HubID.UUID(),
		HubNonce:          hello.HubNonce,
		SessionGeneration: hello.SessionGeneration,
		SentAtUnixMs:      hello.SentAtUnixMs,
		Release:           hello.Release,
		Capabilities:      hello.Capabilities,
		IdentitySignature: hello.IdentitySignature,
	}
}

// testAnnouncement is what the harness's build announces: a release and a
// capability list in the signed form.
func testAnnouncement() pairing.Announcement {
	return pairing.Announcement{
		Release: support.Release{Major: 0, Minor: 10, Patch: 2},
		Capabilities: []support.Capability{
			support.AccountActivateV1, support.AccountDKGV1, support.FamilyV1(protocol.FamilyEVM),
			support.TransactionSignV1, support.VaultAcceptV1,
		},
	}
}

func helloFrame(hello pairing.HubHello) pairing.HubFrame {
	return pairing.HubFrame{Kind: pairing.HubFrameHello, Hello: &hello}
}

// fakeIdentity is the signer's identity custodian: real keys, real signatures,
// and nothing else the session could reach.
type fakeIdentity struct {
	meta        domainsigner.Identity
	private     identity.PrivateKey
	failing     error
	cancellable atomic.Bool
}

func newFakeIdentity(t *testing.T) *fakeIdentity {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.New())

	return &fakeIdentity{
		meta: domainsigner.Identity{
			SignerID:              signerID,
			PartyName:             "urn:vks:signer:" + signerID.String(),
			IdentityPublicKey:     public,
			EncryptionPublicKey:   nil,
			IdentityFingerprint:   public.Fingerprint(),
			EncryptionFingerprint: "",
			CreatedAtUnixMs:       time.Now().UnixMilli(),
		},
		private:     private,
		failing:     nil,
		cancellable: atomic.Bool{},
	}
}

func (f *fakeIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	if f.failing != nil {
		return domainsigner.Identity{}, f.failing
	}

	return f.meta, nil
}

func (f *fakeIdentity) SignSessionHello(
	ctx context.Context, value domainsigner.SessionHelloCanonical,
) ([]byte, error) {
	// context.Background has a nil Done channel; a session context does not.
	// Recording the difference is how a test can tell which one the caller
	// passed, and the caller has to pass the session's or a stop cannot
	// interrupt a custodian that is waiting on hardware.
	f.cancellable.Store(ctx.Done() != nil)

	return identity.Sign(f.private, canonical.DomainSignerHello, value)
}

// fakePairings is the singleton repository. present is flipped by the test to
// make a pairing appear; generation is what the fence advances.
type fakePairings struct {
	mu         sync.Mutex
	present    bool
	hub        hubKeys
	endpoint   string
	generation int64
	reads      int
	advances   int
	// frozen makes the fence stand still, which is the persisted-invariant
	// violation the supervisor must refuse to connect under.
	frozen  bool
	failing error
}

func newFakePairings(hub hubKeys) *fakePairings {
	return &fakePairings{
		mu: sync.Mutex{}, present: false, hub: hub, endpoint: "hub.invalid:9443",
		generation: 7, reads: 0, advances: 0, frozen: false, failing: nil,
	}
}

func (f *fakePairings) Get(context.Context) (*pairing.HubPairing, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reads++

	if f.failing != nil {
		return nil, false, f.failing
	}

	if !f.present {
		return nil, false, nil
	}

	return f.snapshot(), true, nil
}

func (f *fakePairings) AdvanceSessionGeneration(_ context.Context, _ time.Time) (*pairing.HubPairing, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.advances++

	if !f.frozen {
		f.generation++
	}

	return f.snapshot(), nil
}

func (f *fakePairings) appear() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.present = true
}

func (f *fakePairings) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.reads
}

func (f *fakePairings) advanceCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.advances
}

func (f *fakePairings) snapshot() *pairing.HubPairing {
	return &pairing.HubPairing{
		HubID:               f.hub.id,
		IdentityPublicKey:   f.hub.public,
		IdentityFingerprint: string(f.hub.public.Fingerprint()),
		Endpoint:            f.endpoint,
		SessionGeneration:   f.generation,
		PairedAt:            time.Now(),
		CreatedAt:           time.Now(),
		UpdatedAt:           time.Now(),
	}
}

// passthroughTransactions is the transaction boundary. It runs the closure and
// records that it did, which is what proves the fence happened inside one.
type passthroughTransactions struct{ inside atomic.Int64 }

func (p *passthroughTransactions) Do(ctx context.Context, fn func(context.Context) error) error {
	p.inside.Add(1)

	return fn(ctx)
}

// fakeSettings is the manager-owned settings singleton as a session sees it:
// the name to announce, and somewhere for the Hub's answers to land.
//
// Both halves of the row have different writers in the deployment -- the API
// process owns the name, this process owns the answer -- and the double keeps
// them apart the same way, so a test can rename this signer underneath a live
// session exactly as a manager's PUT does.
type fakeSettings struct {
	mu      sync.Mutex
	absent  bool
	name    string
	answers []hubNameAnswer
	reads   int
	getFail error
	setFail error

	// The three ways a real database is slow rather than broken. readPark and
	// writePark honour the context they are handed, which is what a pgx call
	// cut off by a deadline does; readGate does NOT, which is the one shape a
	// deadline cannot rescue and the only way to hold a read open long enough
	// to watch what the writer does beside it.
	readPark  time.Duration
	writePark time.Duration
	readGate  chan struct{}
}

// hubNameAnswer is one recorded write of the Hub's verdict.
type hubNameAnswer struct {
	name   string
	status domainsettings.HubNameStatus
}

func newFakeSettings(name string) *fakeSettings {
	return &fakeSettings{
		mu: sync.Mutex{}, absent: false, name: name, answers: nil, reads: 0,
		getFail: nil, setFail: nil, readPark: 0, writePark: 0, readGate: nil,
	}
}

func (f *fakeSettings) Get(ctx context.Context) (*domainsettings.Settings, bool, error) {
	f.mu.Lock()
	f.reads++
	park := f.readPark
	gate := f.readGate
	f.mu.Unlock()

	err := waitOut(ctx, park, gate)
	if err != nil {
		return nil, false, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.getFail != nil {
		return nil, false, f.getFail
	}

	if f.absent {
		return nil, false, nil
	}

	settings := &domainsettings.Settings{
		Name:          domainsettings.Name(f.name),
		HubName:       "",
		HubNameStatus: domainsettings.HubNameStatusUnknown,
		UpdatedAt:     time.Now(),
	}

	if len(f.answers) > 0 {
		last := f.answers[len(f.answers)-1]
		settings.HubName = last.name
		settings.HubNameStatus = last.status
	}

	return settings, settings != nil, nil
}

func (f *fakeSettings) SetHubName(
	ctx context.Context, name string, status domainsettings.HubNameStatus, _ time.Time,
) error {
	f.mu.Lock()
	park := f.writePark
	f.mu.Unlock()

	err := waitOut(ctx, park, nil)
	if err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.setFail != nil {
		return f.setFail
	}

	f.answers = append(f.answers, hubNameAnswer{name: name, status: status})

	return nil
}

// rename is the manager's PUT arriving while this signer is connected.
func (f *fakeSettings) rename(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.name = name
}

// vanish is the never-named state: a row the API process has not created yet.
func (f *fakeSettings) vanish() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.absent = true
}

// parkReads makes every later read take park, or wait on gate when one is
// given. A parked read answers ctx.Err() when the caller's deadline arrives
// first, exactly as a database read cut off by one does.
func (f *fakeSettings) parkReads(park time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.readPark = park
}

// gateReads holds every later read until the returned release is called. The
// context is ignored on purpose: this is the read no deadline saves, which is
// how a test can watch the writer's other work while one is stuck.
func (f *fakeSettings) gateReads() func() {
	gate := make(chan struct{})

	f.mu.Lock()
	f.readGate = gate
	f.mu.Unlock()

	return sync.OnceFunc(func() { close(gate) })
}

// parkWrites makes every later write to the Hub-owned half take park.
func (f *fakeSettings) parkWrites(park time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.writePark = park
}

func (f *fakeSettings) failGet(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.getFail = err
}

func (f *fakeSettings) failSet(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.setFail = err
}

func (f *fakeSettings) recorded() []hubNameAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]hubNameAnswer(nil), f.answers...)
}

// awaitReads waits for count further reads beyond the ones already made, and
// answers how many there were before. It carries the message shared by the
// tests that watch the tick's own read.
func (f *fakeSettings) awaitReads(t *testing.T, count int) {
	t.Helper()

	before := f.readCount()

	require.Eventually(t, func() bool { return f.readCount() >= before+count },
		patience, tick/2, "the session stopped re-reading its own name")
}

func (f *fakeSettings) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.reads
}

// waitOut is how the double models a slow database: park honours the caller's
// deadline, gate does not.
func waitOut(ctx context.Context, park time.Duration, gate chan struct{}) error {
	if gate != nil {
		<-gate

		return nil
	}

	if park <= 0 {
		return nil
	}

	timer := time.NewTimer(park)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// fakeSupport is the Hub support record: every answer the session recorded,
// in order, and a failure a test can make every write report.
type fakeSupport struct {
	mu      sync.Mutex
	answers []supportRecord
	failing error

	// policy is the stored policy, written as the repository writes it:
	// only beside a recorded answer, and only when strictly newer.
	// policyRecords is every RecordPolicy outcome, in order.
	policy        *pairing.SupportPolicy
	policyRecords []pairing.PolicyRecord
}

// supportRecord is one RecordAnswer call as the session made it.
type supportRecord struct {
	hubID        ids.HubID
	announcement pairing.Announcement
	answer       pairing.SupportAnswer
}

func newFakeSupport() *fakeSupport {
	return &fakeSupport{
		mu: sync.Mutex{}, answers: nil, failing: nil,
		policy: nil, policyRecords: nil,
	}
}

func (f *fakeSupport) RecordAnswer(
	_ context.Context, hubID ids.HubID, announcement pairing.Announcement, answer pairing.SupportAnswer,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failing != nil {
		return f.failing
	}

	f.answers = append(f.answers, supportRecord{hubID: hubID, announcement: announcement, answer: answer})

	return nil
}

func (f *fakeSupport) RecordPolicy(
	_ context.Context, hubID ids.HubID, policy pairing.SupportPolicy,
) (pairing.PolicyRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	record := pairing.PolicyRecordStored

	switch {
	case !slices.ContainsFunc(f.answers, func(r supportRecord) bool { return r.hubID == hubID }):
		record = pairing.PolicyRecordUnanswered
	case f.policy != nil && f.policy.IssuedAtUnixMs >= policy.IssuedAtUnixMs:
		record = pairing.PolicyRecordNotNewer
	default:
		f.policy = &policy
	}

	f.policyRecords = append(f.policyRecords, record)

	return record, nil
}

// storedPolicy is the policy the record holds, nil while none was stored.
func (f *fakeSupport) storedPolicy() *pairing.SupportPolicy {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.policy
}

// policyOutcomes is every RecordPolicy outcome, in order.
func (f *fakeSupport) policyOutcomes() []pairing.PolicyRecord {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]pairing.PolicyRecord(nil), f.policyRecords...)
}

func (f *fakeSupport) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.failing = err
}

func (f *fakeSupport) recorded() []supportRecord {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]supportRecord(nil), f.answers...)
}

// fakeStream is one Hub connection under the test's control: frames it hands
// down, frames the session wrote, and a Close that unblocks a blocked read the
// way a real stream's does.
type fakeStream struct {
	inbound chan pairing.HubFrame

	mu       sync.Mutex
	sent     []pairing.SignerFrame
	closed   bool
	sendFail error
	// panicOnSend makes a session task panic, which must never be reported as
	// ordinary reconnect noise.
	panicOnSend bool
	// closeHook records the moment this stream closed, which is the only way
	// to place that step inside the shutdown order.
	closeHook func()
	// recvErr is what the next read fails with. It is how a test drives the
	// adapter's own refusals -- a frame outside the contract, say -- without
	// a wire.
	recvErr   error
	recvFrame pairing.HubFrame

	// failing is closed alongside recvErr, so a read already blocked inside
	// Recv learns about the failure too -- the reader is normally waiting
	// there by the time a test programs one.
	failing chan struct{}
	done    chan struct{}

	// blocking is what a peer that has stopped reading looks like: every send
	// waits until the stream is closed, exactly as a real one waits in flow
	// control. It is nil until a test asks for it.
	blocking chan struct{}

	// bundles is what this stream's directory answers with, and resolved
	// records what it was asked for. Both are nil unless a test drives the
	// relay plane.
	bundles  []pairing.SignerBundle
	resolved [][]ids.SignerID

	// refusedReads are reads that each answer one frame the adapter refused,
	// its kind and the refusal together, after which the stream reads on.
	refusedReads chan refusedRead
}

// refusedRead is one read the adapter answers with a refusal.
type refusedRead struct {
	frame pairing.HubFrame
	err   error
}

func newFakeStream() *fakeStream {
	return &fakeStream{
		inbound: make(chan pairing.HubFrame, 32),
		mu:      sync.Mutex{}, sent: nil, closed: false, sendFail: nil, panicOnSend: false, closeHook: nil,
		recvErr: nil, recvFrame: pairing.HubFrame{},
		failing: make(chan struct{}), done: make(chan struct{}), blocking: nil,
		bundles: nil, resolved: nil,
		refusedReads: make(chan refusedRead, 8),
	}
}

// ResolveSigners is the unary half of the same channel: it answers whatever a
// test programmed and records what it was asked for.
func (f *fakeStream) ResolveSigners(
	_ context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.resolved = append(f.resolved, signerIDs)

	return f.bundles, nil
}

func (f *fakeStream) Send(frame pairing.SignerFrame) error {
	f.mu.Lock()

	if f.panicOnSend && frame.Kind == pairing.SignerFrameHeartbeat {
		f.mu.Unlock()

		panic("a session task panicked")
	}

	blocking := f.blocking
	f.mu.Unlock()

	if blocking != nil {
		// Held exactly as a real stream holds a send whose peer has stopped
		// reading: only closing the stream lets it go.
		select {
		case <-blocking:
		case <-f.done:
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed {
		return io.ErrClosedPipe
	}

	f.sent = append(f.sent, frame)

	return f.sendFail
}

func (f *fakeStream) Recv() (pairing.HubFrame, error) {
	select {
	case frame := <-f.inbound:
		return frame, nil
	case read := <-f.refusedReads:
		return read.frame, read.err
	case <-f.failing:
		f.mu.Lock()
		defer f.mu.Unlock()

		return f.recvFrame, f.recvErr
	case <-f.done:
		return pairing.HubFrame{}, io.EOF
	}
}

func (f *fakeStream) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.closed {
		f.closed = true
		close(f.done)

		if f.closeHook != nil {
			f.closeHook()
		}
	}

	return nil
}

// blockSends makes every later send wait for the stream to close.
func (f *fakeStream) blockSends() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.blocking = make(chan struct{})
}

// failNextRead makes the next read answer frame AND err together, which is how
// the adapter reports a payload that did not decode inside a class it could
// still name.
func (f *fakeStream) failNextRead(frame pairing.HubFrame, err error) {
	f.mu.Lock()
	f.recvErr = err
	f.recvFrame = frame
	f.mu.Unlock()

	close(f.failing)
}

func (f *fakeStream) failReads(err error) {
	f.mu.Lock()
	f.recvErr = err
	f.mu.Unlock()

	close(f.failing)
}

func (f *fakeStream) onClose(hook func()) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closeHook = hook
}

func (f *fakeStream) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.closed
}

func (f *fakeStream) written() []pairing.SignerFrame {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]pairing.SignerFrame(nil), f.sent...)
}

func (f *fakeStream) push(t *testing.T, frame pairing.HubFrame) {
	t.Helper()

	select {
	case f.inbound <- frame:
	case <-time.After(patience):
		t.Fatal("the session never read a frame the Hub offered")
	}
}

// pushRefused hands down one frame the adapter refused, as a frame outside
// the contract reaches the session: its kind and the refusal, nothing else.
func (f *fakeStream) pushRefused(t *testing.T, frame pairing.HubFrame, err error) {
	t.Helper()

	select {
	case f.refusedReads <- refusedRead{frame: frame, err: err}:
	case <-time.After(patience):
		t.Fatal("the session never read a refused frame the Hub offered")
	}
}

// fakeDialer hands out streams. Each call takes the next programmed outcome,
// repeating the last one forever, which is how a test says "fail once, then
// connect" without racing the supervisor's own pace.
type fakeDialer struct {
	mu        sync.Mutex
	outcomes  []func() (announcementresponder.Stream, error)
	calls     int
	endpoints []string
	opened    []*fakeStream
	// hang, when set, makes every dial block until the context it was handed
	// is cancelled -- a channel that is still connecting.
	hang chan struct{}
	// at is when each dial happened, which is how a test reads the delays
	// the supervisor put between them.
	at []time.Time
}

// resolvedIdentities reports every lookup this stream's directory answered.
func (f *fakeStream) resolvedIdentities() [][]ids.SignerID {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([][]ids.SignerID(nil), f.resolved...)
}

func newFakeDialer(outcomes ...func() (announcementresponder.Stream, error)) *fakeDialer {
	return &fakeDialer{mu: sync.Mutex{}, outcomes: outcomes, calls: 0, endpoints: nil, opened: nil, hang: nil, at: nil}
}

// alwaysOpens is the ordinary case: every dial gets a fresh stream, recorded
// so the test can drive it.
//
// The recording happens under the dialer's own lock, because the dial runs on
// the supervisor's goroutine while the test waits for the stream on its own —
// which `go test -race` reports and an ordinary run does not.
func alwaysOpens() *fakeDialer {
	dialer := &fakeDialer{mu: sync.Mutex{}, outcomes: nil, calls: 0, endpoints: nil, opened: nil, hang: nil, at: nil}
	dialer.outcomes = []func() (announcementresponder.Stream, error){func() (announcementresponder.Stream, error) {
		stream := newFakeStream()

		dialer.mu.Lock()
		dialer.opened = append(dialer.opened, stream)
		dialer.mu.Unlock()

		return stream, nil
	}}

	return dialer
}

// refusesThenOpens is a Hub that is unreachable for the first refusals dials
// and then answers every one after them. It is how a test widens the reconnect
// ceiling before the property it is actually about.
func refusesThenOpens(refusals int) *fakeDialer {
	dialer := &fakeDialer{mu: sync.Mutex{}, outcomes: nil, calls: 0, endpoints: nil, opened: nil, hang: nil, at: nil}

	outcomes := make([]func() (announcementresponder.Stream, error), 0, refusals+1)
	for range refusals {
		outcomes = append(outcomes, refusingDial())
	}

	// The last outcome is the one the dialer repeats forever.
	outcomes = append(outcomes, func() (announcementresponder.Stream, error) {
		stream := newFakeStream()

		dialer.mu.Lock()
		dialer.opened = append(dialer.opened, stream)
		dialer.mu.Unlock()

		return stream, nil
	})

	dialer.outcomes = outcomes

	return dialer
}

// alwaysOpensUnread is a Hub that accepts every connection and then never
// reads from it: gRPC's SendMsg blocks until flow control admits the message,
// so a peer advertising a zero-sized window -- or a path that wedges after the
// connection is Ready -- parks the writer, and only closing the stream lets it
// go. It is the same hold blockSends models mid-session, applied from the
// stream's first moment so the HANDSHAKE's own send meets it.
func alwaysOpensUnread() *fakeDialer {
	dialer := &fakeDialer{mu: sync.Mutex{}, outcomes: nil, calls: 0, endpoints: nil, opened: nil, hang: nil, at: nil}
	dialer.outcomes = []func() (announcementresponder.Stream, error){func() (announcementresponder.Stream, error) {
		stream := newFakeStream()
		stream.blockSends()

		dialer.mu.Lock()
		dialer.opened = append(dialer.opened, stream)
		dialer.mu.Unlock()

		return stream, nil
	}}

	return dialer
}

func (d *fakeDialer) Connect(ctx context.Context, endpoint string) (announcementresponder.Stream, error) {
	d.mu.Lock()

	d.calls++
	d.endpoints = append(d.endpoints, endpoint)
	d.at = append(d.at, time.Now())

	outcome := d.outcomes[min(d.calls-1, len(d.outcomes)-1)]
	hang := d.hang
	d.mu.Unlock()

	stream, err := outcome()

	if hang != nil {
		// A channel that is still connecting: it ends when the session
		// context this dial was handed is cancelled, and not before.
		<-ctx.Done()

		return nil, ctx.Err()
	}

	return stream, err
}

// gap is how long after dial number from dial number to happened.
func (d *fakeDialer) gap(from, to int) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.at[to].Sub(d.at[from])
}

// dialedAt is when dial index happened.
func (d *fakeDialer) dialedAt(index int) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.at[index]
}

func (d *fakeDialer) callCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.calls
}

// stream returns the nth stream this dialer opened, waiting for it to exist.
func (d *fakeDialer) stream(t *testing.T, index int) *fakeStream {
	t.Helper()

	var found *fakeStream

	require.Eventually(t, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()

		if len(d.opened) <= index {
			return false
		}

		found = d.opened[index]

		return true
	}, patience, tick/2, "the supervisor never opened stream %d", index)

	return found
}

var errDialRefused = errors.New("connection refused")

func refusingDial() func() (announcementresponder.Stream, error) {
	return func() (announcementresponder.Stream, error) { return nil, errDialRefused }
}

// recorder collects the shutdown steps in the order they ran, which is the
// only way to assert an order that is otherwise invisible.
type recorder struct {
	mu    sync.Mutex
	steps []string
}

func (r *recorder) record(step string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.steps = append(r.steps, step)
}

func (r *recorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.steps...)
}

// fakeControls records admitted announcements and can block a reaction to verify
// that the session reader remains responsive.
type fakeControls struct {
	mu       sync.Mutex
	controls []pairing.Control

	block chan struct{}
	// ignoreCtx makes a blocked Announce wait only on block, modeling native work
	// past Relay.Open. The disconnect test needs this to prove the session can end
	// without relying on cooperative cancellation in the fake.
	ignoreCtx bool
	// finished counts how many blocked calls have actually RETURNED, not
	// merely started (controls, above, is that count). It is how a test
	// proves a call the session that made it no longer waits on still runs
	// to completion rather than leaking, once nothing about ctx can end it
	// early any more.
	finished int

	// reply is what the control reaction answers with. It is how a test drives
	// the frame a worker would return without composing one.
	reply *pairing.SignerFrame
	// failing is what the control reaction reports instead of an answer.
	failing error
	// panicking, when set, is what the control reaction panics with. It is how
	// a test drives the one thing a reaction must never do, without a
	// production bug to borrow.
	panicking any
	// deadlines records the live-deadline accessor each reaction was handed,
	// which is how a test observes an extension reaching a running handler.
	deadlines []pairing.Deadline
}

func newFakeControls() *fakeControls {
	return &fakeControls{
		mu: sync.Mutex{}, controls: nil, block: nil, ignoreCtx: false, finished: 0,
		reply: nil, failing: nil, panicking: nil, deadlines: nil,
	}
}

func (f *fakeControls) Announce(
	ctx context.Context,
	control pairing.Control,
	deadline pairing.Deadline,
) (*pairing.SignerFrame, error) {
	f.mu.Lock()
	f.controls = append(f.controls, control)
	f.deadlines = append(f.deadlines, deadline)
	blocker := f.block
	ignoreCtx := f.ignoreCtx
	reply := f.reply
	failing := f.failing
	panicking := f.panicking
	f.mu.Unlock()

	if blocker != nil {
		if ignoreCtx {
			<-blocker
		} else {
			select {
			case <-blocker:
			case <-ctx.Done():
			}
		}
	}

	f.mu.Lock()
	f.finished++
	f.mu.Unlock()

	if panicking != nil {
		panic(panicking)
	}

	return reply, failing
}

func (f *fakeControls) announced() []pairing.Control {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]pairing.Control(nil), f.controls...)
}

func (f *fakeControls) finishedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.finished
}

// fakeDrain records the worker-owned shutdown steps in order. stall makes the
// first of them hang, which is how the bound on each step is observed.
type fakeDrain struct {
	into  *recorder
	stall bool
}

func (f *fakeDrain) AbortNativeAttempts(ctx context.Context) error {
	f.into.record("abort-native-mpc")

	if f.stall {
		<-ctx.Done()
	}

	return nil
}

func (f *fakeDrain) QuarantinePendingMaterial(context.Context) error {
	f.into.record("quarantine-material")

	return nil
}

// harness is one supervisor with every collaborator a test may reach.
type harness struct {
	supervisor *announcementresponder.Supervisor
	dialer     *fakeDialer
	pairings   *fakePairings
	identity   *fakeIdentity
	hub        hubKeys
	controls   *fakeControls
	mpc        *announcementresponder.MockMPCReactions
	drain      *fakeDrain
	settings   *fakeSettings
	support    *fakeSupport
	policy     announcementresponder.PolicySource
	config     announcementresponder.Config
	steps      *recorder
	withdrawn  *atomic.Int64

	// anyExtension is the ExtendLease expectation every harness starts with;
	// leaseExtensions replaces it with one that records.
	anyExtension *mock.Call

	tasks   *taskgroup.TaskGroup
	cancel  context.CancelFunc
	outcome chan error
}

func newHarness(t *testing.T, dialer *fakeDialer, tune func(*announcementresponder.Config)) *harness {
	t.Helper()

	hub := newHubKeys(t)
	steps := &recorder{mu: sync.Mutex{}, steps: nil}
	config := testConfig()

	if tune != nil {
		tune(&config)
	}

	self := &harness{
		supervisor: nil,
		dialer:     dialer,
		pairings:   newFakePairings(hub),
		identity:   newFakeIdentity(t),
		hub:        hub,
		controls:   newFakeControls(),
		mpc:        announcementresponder.NewMockMPCReactions(t),
		drain:      &fakeDrain{into: steps, stall: false},
		settings:   newFakeSettings(defaultSignerName),
		support:    newFakeSupport(),
		policy:     nil,
		config:     config,
		steps:      steps,
		withdrawn:  new(atomic.Int64),

		anyExtension: nil,
		tasks:        nil,
		cancel:       nil,
		outcome:      make(chan error, 1),
	}

	// A re-announcement that lands on a control a strand is still working also
	// offers the relay lane the deadline the control lane just adopted, and
	// whether a repeat lands inside that window is up to the scheduler. A test
	// proving something else about that coalescing cannot know how many such
	// calls there will be, and an unexpected one fails the test from the relay
	// goroutine while the mock formats the live session context for its
	// message, which races with the writer. So the call is always accepted; a
	// test that wants to see the calls asks leaseExtensions for them.
	self.anyExtension = self.mpc.EXPECT().ExtendLease(mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()

	self.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       dialer,
		Pairings:     self.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     self.identity,
		Control:      self.controls,
		MPC:          self.mpc,
		Drain:        self.drain,
		Settings:     self.settings,
		Support:      self.support,
		Config:       config,
		Announcement: testAnnouncement(),
	}, nil)

	return self
}

// start runs the supervisor inside a task group, exactly as the entrypoint
// does, and stops it at cleanup. Running it under a task group is what makes the
// interrupt — the whole shutdown sequence — part of what these tests exercise.
func (h *harness) start(t *testing.T) {
	t.Helper()

	runContext, cancel := context.WithCancel(t.Context())
	h.cancel = cancel

	h.tasks = taskgroup.New()
	h.tasks.Add(h.supervisor.Task(func() {
		h.steps.record("withdraw-readiness")
		h.withdrawn.Add(1)
	}))

	go func() { h.outcome <- h.tasks.Run(runContext) }()

	t.Cleanup(func() {
		cancel()

		select {
		case shutdownErr := <-h.outcome:
			t.Logf("Supervisor joined during cleanup: %v", shutdownErr)
		case <-time.After(patience):
			t.Error("the supervisor never returned")
		}
	})
}

// stop cancels the run and returns what the task group reported.
func (h *harness) stop(t *testing.T) error {
	t.Helper()

	h.cancel()

	select {
	case err := <-h.outcome:
		h.outcome <- err

		return err
	case <-time.After(patience):
		t.Fatal("the supervisor never returned after cancellation")

		return nil
	}
}

// failure waits for the supervisor to end on its own and returns why.
func (h *harness) failure(t *testing.T) error {
	t.Helper()

	select {
	case err := <-h.outcome:
		h.outcome <- err

		return err
	case <-time.After(patience):
		t.Fatal("the supervisor never ended")

		return nil
	}
}

// useDialer replaces the supervisor with one built on a real dialer. It is
// used by the end-to-end test alone: everything else runs on the in-memory
// stream, which is what makes the classification tests deterministic.
func (h *harness) useDialer(t *testing.T, dialer announcementresponder.Dialer) {
	t.Helper()

	require.Nil(t, h.dialer, "useDialer replaces the fake dialer and must be called on a harness without one")

	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      h.controls,
		MPC:          h.mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Policy:       h.policy,
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

// usePolicySource composes the supervisor anew with source fetching the
// Hub's support policy. It belongs before start, like the seams below.
func (h *harness) usePolicySource(source announcementresponder.PolicySource) {
	h.policy = source
	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       h.dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      h.controls,
		MPC:          h.mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Policy:       source,
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

// useControlReactions puts the REAL worker behind the session's control lane,
// in place of the double. It composes the supervisor anew, so it belongs
// before start: a test that swaps the seam afterwards would still be driving
// the double.
func (h *harness) useControlReactions(control announcementresponder.ControlReactions) {
	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       h.dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      control,
		MPC:          h.mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

// useMPCReactions is useControlReactions for the relay lane: the product's own
// composed plane answers the envelopes, and the control double keeps the
// controls.
func (h *harness) useMPCReactions(mpc announcementresponder.MPCReactions) {
	h.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       h.dialer,
		Pairings:     h.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     h.identity,
		Control:      h.controls,
		MPC:          mpc,
		Drain:        h.drain,
		Settings:     h.settings,
		Support:      h.support,
		Config:       h.config,
		Announcement: testAnnouncement(),
	}, nil)
}

// uuidFromBytes renders a wire identifier for comparison against a product one.
func uuidFromBytes(raw []byte) (string, error) {
	parsed, err := uuid.FromBytes(raw)
	if err != nil {
		return "", err
	}

	return parsed.String(), nil
}

func (h *harness) awaitStatus(t *testing.T, want announcementresponder.Status) {
	t.Helper()

	require.Eventually(t, func() bool { return h.supervisor.Status() == want },
		patience, tick/2, "status never reached %s (it is %s)", want, h.supervisor.Status())
}

// awaitHello waits for the signer's own hello to reach stream and returns it,
// WITHOUT answering. Every hostile case answers for itself.
func (*harness) awaitHello(t *testing.T, stream *fakeStream) pairing.SignerHello {
	t.Helper()

	var hello pairing.SignerHello

	require.Eventually(t, func() bool {
		for _, frame := range stream.written() {
			if frame.Kind == pairing.SignerFrameHello {
				hello = *frame.Hello

				return true
			}
		}

		return false
	}, patience, tick/2, "the signer never sent its hello")

	return hello
}

// handshake drives one complete handshake on stream: it waits for the signer's
// hello and answers with a conforming Hub hello, echoing the challenge that
// hello carried.
func (h *harness) handshake(t *testing.T, stream *fakeStream) pairing.SignerHello {
	t.Helper()

	hello := h.awaitHello(t, stream)

	stream.push(t, helloFrame(h.hub.hello(h.identity.meta.SignerID, hello.HubNonce).sign(t)))

	return hello
}

// handshakeAnswering is handshake with the Hub's verdict on the announced name
// attached to its hello: the name its catalogue holds afterwards, and what it
// decided. Neither is inside the signed body.
func (h *harness) handshakeAnswering(
	t *testing.T, stream *fakeStream, name string, status pairing.SignerNameStatus,
) {
	t.Helper()

	hello := h.awaitHello(t, stream)

	stream.push(t, helloFrame(
		h.hub.hello(h.identity.meta.SignerID, hello.HubNonce).answering(name, status).sign(t)))
}

// blockDial replaces the dialer's outcome with one that hangs until the
// session context it was handed is cancelled, which is the shape a channel
// still connecting has.
func (h *harness) blockDial(t *testing.T, entered chan struct{}) {
	t.Helper()

	h.dialer.mu.Lock()
	defer h.dialer.mu.Unlock()

	h.dialer.hang = entered
}

// openingDial hands back a stream nobody drives: it is enough for a test that
// only needs the dial to succeed.
func openingDial() func() (announcementresponder.Stream, error) {
	return func() (announcementresponder.Stream, error) { return newFakeStream(), nil }
}

// expectSession pins the Attach call every served session's MPC strand makes:
// exactly one per session the test drives to rest, answered with an attachment
// that does nothing. A test that starts no session sets no expectation, and
// the mock refuses an unannounced attach by name.
//
// The returned channel receives once the attach has happened. CONNECTED is
// published before the session's strands start, so a test that checks only
// what CONNECTED already guarantees and then ends has to wait on it: otherwise
// cleanup can stop the run before the strand reaches Attach.
func (h *harness) expectSession(t *testing.T) <-chan struct{} {
	t.Helper()

	attached := make(chan struct{}, 1)
	h.mpc.EXPECT().Attach(mock.Anything).
		Run(func(workersannouncementresponder.Link) { attached <- struct{}{} }).
		Return(sessiontest.IdleAttachment{Withdrawn: nil}).Once()

	return attached
}

// expectMaybeSessions arms Attach for a session whose strand may never reach
// it. A test that stops the run mid-flight, or ends as a replacement session
// is still starting, is racing that strand's first line against cleanup — and
// which one wins is the very race the test is driving — so the count is
// deliberately not pinned. Sessions the test drives to rest are pinned beside
// it with expectSession.
func (h *harness) expectMaybeSessions(t *testing.T) {
	t.Helper()

	h.mpc.EXPECT().Attach(mock.Anything).Return(sessiontest.IdleAttachment{Withdrawn: nil}).Maybe()
}

// leaseExtension is one recorded ExtendLease call.
type leaseExtension struct {
	attemptID       ids.AttemptID
	announcedUnixMs int64
}

// leaseExtensions replaces the harness's accept-anything ExtendLease with one
// that hands every call back over its own channel, in the order the MPC strand
// made them, so a test's goroutine reads what a coalesced re-announcement
// offered without racing that strand for it.
func (h *harness) leaseExtensions(t *testing.T) <-chan leaseExtension {
	t.Helper()

	h.anyExtension.Unset()

	extended := make(chan leaseExtension, 8)
	h.mpc.EXPECT().ExtendLease(mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, attemptID ids.AttemptID, announcedUnixMs int64) {
			extended <- leaseExtension{attemptID: attemptID, announcedUnixMs: announcedUnixMs}
		}).
		Return(nil)

	return extended
}

// relayDeliveries arms the Deliver expectation for the envelopes a test pushes
// and hands the delivered ones back in wire order over its own channel, so the
// test's goroutine reads them without racing the session's strand. The
// reaction answers with frame — a nil frame is the deliberate silence the
// runtime leaves unacknowledged.
func (h *harness) relayDeliveries(
	t *testing.T, envelope pairing.Envelope, frame *pairing.SignerFrame,
) <-chan pairing.Envelope {
	t.Helper()

	delivered := make(chan pairing.Envelope, 1)
	h.mpc.EXPECT().Deliver(mock.Anything, envelope).
		Run(func(_ context.Context, value pairing.Envelope) { delivered <- value }).
		Return(frame, nil).Once()

	return delivered
}

// expectTerminations arms the Terminate expectation for the attempt-terminal
// reports a test drives, handing each one back over its own channel.
func (h *harness) expectTerminations(t *testing.T, reports int) <-chan pairing.ProtocolError {
	t.Helper()

	terminated := make(chan pairing.ProtocolError, reports)
	h.mpc.EXPECT().Terminate(mock.Anything, mock.Anything).
		Run(func(_ context.Context, reported pairing.ProtocolError) { terminated <- reported }).
		Return(nil).Times(reports)

	return terminated
}

// awaitFrame waits for the first outbound frame the predicate accepts.
//
// It lives here rather than beside one test because the session answers
// asynchronously: what a caller can assert on is a frame that eventually
// appears on the writer's record, never the frame at a fixed position, which
// would be an assertion about scheduling.
func awaitFrame(
	t *testing.T,
	stream *fakeStream,
	want func(pairing.SignerFrame) bool,
	message string,
) pairing.SignerFrame {
	t.Helper()

	var found pairing.SignerFrame

	require.Eventually(t, func() bool {
		for _, frame := range stream.written() {
			if want(frame) {
				found = frame

				return true
			}
		}

		return false
	}, patience, tick/2, message)

	return found
}
