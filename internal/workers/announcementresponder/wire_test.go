package announcementresponder_test

import (
	"context"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/taskgroup"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// One attempt earns ONE attempt-terminal frame, and the place to prove it is
// the wire.
//
// The two paths that can end an attempt — the native work failing, and a relay
// refusal about the same attempt — answer through different lanes of the same
// session, so counting what each returns in isolation cannot show what the Hub
// actually receives. These tests run the real supervisor, session, reader,
// strands and writer over a Hub double, and count the protocol errors that
// reach it.

// wireParty is this signer's own keys, on both sides of an envelope.
type wireParty struct {
	signerID   ids.SignerID
	identity   coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encryption envelope.EncryptionPrivateKey
	encPublic  envelope.EncryptionPublicKey
}

func newWireParty(t *testing.T) wireParty {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return wireParty{
		signerID: ids.SignerID(uuid.New()), identity: private, public: public,
		encryption: encPrivate, encPublic: encPublic,
	}
}

// wireEnvelopes is the identity capability with real crypto, so a bent
// envelope actually fails the check it is bent for.
type wireEnvelopes struct{ party wireParty }

func (e wireEnvelopes) SealEnvelope(
	_ context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return envelope.Seal(rand.Reader, header, e.party.identity, recipient, plaintext)
}

func (e wireEnvelopes) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, sender coreidentity.PublicKey,
) ([]byte, error) {
	return envelope.Open(value, sender, e.party.encryption)
}

// haltedWireEnvelopes stops ONE delivery inside OpenEnvelope: past the
// registry lookup that decided the attempt was live, before the refusal that
// lookup leads to. It is the seam a wire test needs to put something else —
// here, the native failure — between the two.
type haltedWireEnvelopes struct {
	inner   wireEnvelopes
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *haltedWireEnvelopes) SealEnvelope(
	ctx context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return h.inner.SealEnvelope(ctx, header, recipient, plaintext)
}

func (h *haltedWireEnvelopes) OpenEnvelope(
	ctx context.Context, value *envelope.Envelope, sender coreidentity.PublicKey,
) ([]byte, error) {
	h.once.Do(func() {
		close(h.entered)
		<-h.release
	})

	return h.inner.OpenEnvelope(ctx, value, sender)
}

// awaitEntered blocks until one delivery is held inside OpenEnvelope, and
// says so by name if none ever arrives there.
//
// A bare receive would hang instead, and the property that keeps deliveries
// arriving here is an ordering one: authentication runs before anything
// judges the envelope against the attempt. Reverse it and the bent envelope
// this test holds is refused before the capability is ever called, which a
// bare receive would report as the package's ten-minute timeout.
//
// Ten seconds is far above what a held delivery needs — the whole package
// runs in a few seconds — so load cannot spend it.
func (h *haltedWireEnvelopes) awaitEntered(t *testing.T) {
	t.Helper()

	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no delivery was held inside the identity capability")
	}
}

// wireSigner is one signer with its transport running: the real relay plane
// and worker behind a real session, and a Hub double at the other end.
type wireSigner struct {
	self    wireParty
	peer    wireParty
	hub     *relayhubtest.Hub
	channel *sessiontest.Channel
	relay   *workersannouncementresponder.Relay
	worker  *workersannouncementresponder.Worker
	halted  *haltedWireEnvelopes

	harness *harness
	sample  *fixture
	binding mpc.AttemptBinding
	release func()
}

// newWireSigner wires the whole transport around the control-plane doubles
// this package already uses, and waits for the session to be established.
func newWireSigner(t *testing.T, attemptID ids.AttemptID) *wireSigner {
	t.Helper()

	return newWireSignerWith(t, attemptID, deliveriesRunFreely)
}

// newWireSignerHolding is the same signer whose identity capability holds ONE
// delivery inside OpenEnvelope, which is how a test puts another terminal
// condition between the registry lookup and the refusal it leads to.
func newWireSignerHolding(t *testing.T, attemptID ids.AttemptID) *wireSigner {
	t.Helper()

	return newWireSignerWith(t, attemptID, oneDeliveryIsHeld)
}

// delivery says whether this signer's identity capability lets deliveries
// through or holds the first one where a test can reach it.
type delivery int

const (
	deliveriesRunFreely delivery = iota
	oneDeliveryIsHeld
)

func newWireSignerWith(t *testing.T, attemptID ids.AttemptID, deliveries delivery) *wireSigner {
	t.Helper()

	self, peer := newWireParty(t), newWireParty(t)
	hub := relayhubtest.New()
	sample := newFixture(t)
	harness := newHarness(t)

	halted := &haltedWireEnvelopes{
		inner: wireEnvelopes{party: self}, entered: make(chan struct{}),
		release: make(chan struct{}), once: sync.Once{},
	}

	var envelopes workersannouncementresponder.Envelopes = wireEnvelopes{party: self}
	if deliveries == oneDeliveryIsHeld {
		envelopes = halted
	}

	relay := workersannouncementresponder.NewRelay(envelopes, harness.ceremonies, testNow)

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Vaults:         harness.vaults,
		AcceptedVaults: harness.acceptedVaults,
		Accounts:       harness.accounts,
		Admissions:     harness.admissions,
		Ceremonies:     harness.ceremonies,
		Transactions:   harness.transactions,
		Evidence:       harness.evidence,
		Execution:      harness.execution,
		Relay:          relay,
		Chains:         testChains,
		Now:            testNow,
	})

	channel := sessiontest.NewChannel(
		sessiontest.Pinned(t), hub, self.signerID, self.public, []byte(self.encPublic))

	supervisor := announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       sessiontest.Dialer{Stream: channel},
		Pairings:     sessiontest.NewPairings(sessiontest.Pinned(t)),
		Transactions: sessiontest.Transactions{},
		Identity: sessiontest.Identity{
			SignerID: self.signerID, Public: self.public, Private: self.identity,
		},
		Control:  worker,
		MPC:      worker,
		Drain:    sessiontest.NoDrain{},
		Settings: sessiontest.NewSettings(),
		Support:  sessiontest.Support{},
		Config:   sessiontest.Config(),
	}, nil)

	runContext, cancel := context.WithCancel(t.Context())
	tasks := taskgroup.New()
	tasks.Add(supervisor.Task(func() {}))

	finished := make(chan error, 1)
	go func() { finished <- tasks.Run(runContext) }()

	t.Cleanup(func() {
		cancel()

		select {
		case shutdownErr := <-finished:
			t.Logf("Transport joined during cleanup: %v", shutdownErr)
		case <-time.After(30 * time.Second):
			t.Error("the signer's transport did not stop")
		}
	})

	require.Eventually(t, func() bool {
		return supervisor.Status() == announcementresponder.StatusConnected
	}, 30*time.Second, 5*time.Millisecond, "the signer never established its Hub session")

	// The live attempt the native work would have registered. It is opened
	// here because the execution port is a double: what these tests are about
	// is the two answers, not the computation.
	binding := mpc.AttemptBinding{
		AttemptID:           attemptID,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// Consume only Open's two lookups, before and after it registers; later
	// row expectations must not be shadowed by a permissive catch-all.
	harness.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(nil, false, nil).Twice()

	opened, err := relay.Open(t.Context(), binding, pairing.Roster{
		peer.signerID: {IdentityPublicKey: peer.public, EncryptionPublicKey: peer.encPublic},
	}, self.signerID)
	require.NoError(t, err)
	t.Cleanup(opened.Release)

	return &wireSigner{
		self: self, peer: peer, hub: hub, channel: channel, relay: relay, worker: worker,
		halted: halted, harness: harness, sample: sample, binding: binding, release: opened.Release,
	}
}

// adopt seeds everything a key generation needs to adopt: the accepted vault
// the manifest names, the account it admits, and the attempt row its Start
// returns. It is the fixture this package's own ceremony tests use, reached
// from the wire.
func (w *wireSigner) adopt() {
	withAcceptedVault(w.harness, w.sample)
	w.harness.accounts.value = w.sample.accountRow(account.StateProvisioning)
	w.harness.admissions.attempt = w.sample.attemptRow(
		w.binding.AttemptID, account.AttemptKindDKG, account.AttemptStateRunning)
}

// armLeaseExtension arms the attempt lookup Announce's own pre-switch
// extension makes for the ONE re-announcement of this signer's attempt each
// caller drives: the constructor already opened it live in
// the relay, outside Announce, so a wire test that announces it again -- to
// race a native failure, or a registry takeover, against a relay refusal --
// reaches ExtendLease first, whatever else that announcement then goes on to
// test.
//
// Once(), not Maybe(): a later, more specific expectation for the same
// attempt id -- holdRow's, once the registry has given the attempt back --
// would otherwise never be reached. testify tries expectations for one
// method in the order they were registered and an unlimited one always has
// budget left, so it would keep answering every call forever and starve
// whatever was armed after it for the identical arguments.
func (w *wireSigner) armLeaseExtension(t *testing.T) {
	t.Helper()

	w.harness.ceremonies.EXPECT().Attempt(mock.Anything, w.binding.AttemptID).
		Return(w.sample.attemptRow(w.binding.AttemptID, account.AttemptKindDKG, account.AttemptStateRunning), true, nil).
		Once()
}

// bentEnvelope is a correctly sealed envelope that names another key epoch:
// refused by the live attempt, which is what makes the refusal one of this
// signer's own about work it is running.
func (w *wireSigner) bentEnvelope(t *testing.T) pairing.Envelope {
	t.Helper()

	header := envelope.Header{
		MessageID:           uuid.New(),
		AccountID:           w.binding.AccountID.UUID(),
		AccountManifestHash: w.binding.AccountManifestHash,
		KeyEpoch:            w.binding.KeyEpoch + 7,
		AttemptID:           w.binding.AttemptID.UUID(),
		Suite:               w.binding.Suite,
		SenderSignerID:      w.peer.signerID.UUID(),
		RecipientSignerID:   w.self.signerID.UUID(),
		Round:               1,
		Sequence:            1,
		CreatedAtUnixMs:     testNow().Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	sealed, err := envelope.Seal(
		rand.Reader, header, w.peer.identity, w.self.encPublic, []byte("another epoch"))
	require.NoError(t, err)

	return wireEnvelopeOf(sealed)
}

// wireEnvelopeOf projects a sealed envelope onto the frame the contract
// carries, exactly as the sender's own relay plane does.
func wireEnvelopeOf(sealed *envelope.Envelope) pairing.Envelope {
	header := sealed.Header

	return pairing.Envelope{
		HeaderCanonical:     header.Canonical(),
		Encapsulation:       sealed.Encapsulation,
		Ciphertext:          sealed.Ciphertext,
		SenderSignature:     sealed.SenderSignature,
		ProtocolVersion:     header.ProtocolVersion,
		MessageID:           ids.MessageID(header.MessageID),
		AccountID:           ids.AccountID(header.AccountID),
		AccountManifestHash: []byte(header.AccountManifestHash),
		KeyEpoch:            header.KeyEpoch,
		AttemptID:           ids.AttemptID(header.AttemptID),
		Suite:               header.Suite,
		SenderSignerID:      ids.SignerID(header.SenderSignerID),
		RecipientSignerID:   ids.SignerID(header.RecipientSignerID),
		Round:               header.Round,
		Sequence:            header.Sequence,
		IssuedAtUnixMs:      header.CreatedAtUnixMs,
		ExpiresAtUnixMs:     header.ExpiresAtUnixMs,
	}
}

// holdRow arms the Attempt lookup a delivery names when its attempt is not
// live in the registry: the durable row the answer comes from. Each delivery
// that misses the registry consumes one call, in the order the test arms
// them.
func (w *wireSigner) holdRow(t *testing.T, row *account.Attempt) {
	t.Helper()

	w.harness.ceremonies.EXPECT().Attempt(mock.Anything, row.AttemptID).
		Return(row, true, nil).Once()
}

// expiredRow is the terminal row whose own reason a redelivery is answered
// with.
func (w *wireSigner) expiredRow() *account.Attempt {
	row := w.sample.attemptRow(
		w.binding.AttemptID, account.AttemptKindDKG, account.AttemptStateExpired)
	row.ErrorCode = null.From(account.AttemptFailureDeadlinePassed.String())

	return row
}

// awaitAnswers waits until the Hub double has heard count answers and
// returns them; it fails if a further one arrives afterwards.
func (w *wireSigner) awaitAnswers(t *testing.T, count int) []pairing.Answer {
	t.Helper()

	require.Eventually(t, func() bool { return len(w.hub.Answered()) >= count },
		10*time.Second, 5*time.Millisecond, "the Hub never heard %d answer(s)", count)

	require.Never(t, func() bool { return len(w.hub.Answered()) > count },
		200*time.Millisecond, 10*time.Millisecond,
		"the Hub heard more than %d answer(s) about one attempt", count)

	return w.hub.Answered()
}

// awaitRefusals waits until the Hub double has heard count stream errors
// about envelopes and returns them.
func (w *wireSigner) awaitRefusals(t *testing.T, count int) []pairing.ProtocolError {
	t.Helper()

	require.Eventually(t, func() bool { return len(w.hub.Refused()) >= count },
		10*time.Second, 5*time.Millisecond, "the Hub never heard %d refusal(s)", count)

	return w.hub.Refused()
}

// requireAttemptFailed requires an answer to refuse the attempt attempt_failed.
func requireAttemptFailed(t *testing.T, answer pairing.Answer, attempt ids.AttemptID) {
	t.Helper()

	require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), answer.Verdict)
	require.Equal(t, pairing.AnswerSubjectKindAttempt, answer.Subject.Kind)
	require.Equal(t, attempt, answer.Subject.AttemptID)
}

// The native failure ends the attempt and answers for it; the relay refusal
// that arrives afterwards is the envelope's own stream error, and the Hub hears
// ONE answer about the attempt.
//
// Both paths are real here — a control announcement whose execution fails, and
// an envelope refused by the live attempt — and both answer through the same
// session.
func TestOneAttemptEarnsOneAnswerWhenTheNativeFailureWins(t *testing.T) {
	t.Parallel()

	attempt := attemptID(t)
	live := newWireSigner(t, attempt)

	live.adopt()
	live.armLeaseExtension(t)
	// The native work fails first: it records the row (recorded=true) and
	// answers. The loser's own write below finds the row terminal already —
	// exactly what the real repository's Fail reports for a row it did not
	// move — so its call is armed separately, and answers recorded=false.
	live.harness.execution.EXPECT().RunDKG(mock.Anything, mock.Anything).
		Return(workersannouncementresponder.DKGResult{}, noopRelease, errStorage).Once()
	begin := live.harness.begin(t)
	native := live.harness.fail(t, true, nil)
	loser := live.harness.fail(t, false, nil)

	// The native work fails first: it records the row and answers.
	live.channel.Announce(live.sample.accountManifestControl(attempt))

	first := live.awaitAnswers(t, 1)
	requireAttemptFailed(t, first[0], attempt)
	waittest.Within(t, native, recordWait, "the native failure was never recorded")
	waittest.Within(t, begin, recordWait, "the attempt was never begun")

	// And only now does an envelope for that same attempt arrive. The attempt
	// is still registered — the execution double owns no release — so this is
	// the refusal of a LIVE attempt, and it loses the terminal race.
	live.channel.Deliver(live.bentEnvelope(t))

	refused := live.awaitRefusals(t, 1)
	require.Equal(t, pairing.ErrorInvalidEnvelope, refused[0].Code)

	require.Never(t, func() bool { return len(live.hub.Answered()) > 1 },
		time.Second, 10*time.Millisecond,
		"the Hub was told twice about one attempt")

	waittest.Within(t, loser, recordWait,
		"the loser did not attempt its own write, so this proves nothing about the winner")
}

// A transient persistence failure during a relay refusal leaves the attempt
// LIVE, and the announcement that follows records the one answer.
//
// The refusal itself says nothing -- the envelope stays unacknowledged and the
// row is still this signer's to finish -- so the whole exchange produces
// exactly one answer, and it is the re-run's.
func TestATransientWriteFailureLeavesTheAttemptForTheNextAnnouncement(t *testing.T) {
	t.Parallel()

	attempt := attemptID(t)
	live := newWireSigner(t, attempt)

	live.adopt()
	// The attempt is live in the registry, so the bent envelope reaches the
	// live path: its refusal tries the write and the write fails — the row
	// stays this signer's to finish.
	refused := live.harness.fail(t, false, errStorage)

	// The refusal cannot record its terminal transition.
	live.channel.Deliver(live.bentEnvelope(t))

	waittest.Within(t, refused, recordWait, "the refusal never attempted its write")

	require.Never(t, func() bool { return len(live.hub.Refused())+len(live.hub.Answered()) > 0 },
		time.Second, 10*time.Millisecond,
		"a refusal went out over a row this signer could not move")

	// The attempt is still live in the registry, its row still Running — the
	// next announcement reaches it there, the native run fails for its own
	// reason, and THIS call records the one terminal frame the Hub hears.
	live.harness.execution.EXPECT().RunDKG(mock.Anything, mock.Anything).
		Return(workersannouncementresponder.DKGResult{}, noopRelease, errStorage).Once()
	begin := live.harness.begin(t)
	native := live.harness.fail(t, true, nil)

	live.channel.Announce(live.sample.accountManifestControl(attempt))

	answers := live.awaitAnswers(t, 1)
	requireAttemptFailed(t, answers[0], attempt)
	waittest.Within(t, native, recordWait, "the native failure was never recorded")
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
}

// The registry race, on the wire: the native failure takes the attempt while a
// delivery for it is already in flight, and the Hub still hears exactly ONE
// answer about the attempt from it.
//
// This is the branch the unit tests reach by calling the halves in order: a
// refusal produced about an attempt that was live when it was looked up and
// gone by the time the refusal tried to end it. Here the
// interleaving is real: the delivery is held inside the identity capability,
// past the registry lookup and before the refusal it leads to, while the
// ceremony's own failure records the row, answers for it, and releases the
// registry the way a finished native run does.
func TestOneTerminalFrameWhenTheRegistryIsTakenMidDelivery(t *testing.T) {
	t.Parallel()

	attempt := attemptID(t)
	live := newWireSignerHolding(t, attempt)

	live.adopt()
	live.armLeaseExtension(t)

	// A delivery that authenticates and only then fails against the attempt's
	// own binding, held inside the open — which is now where authentication
	// happens, and therefore still between the registry lookup and the refusal
	// that lookup leads to.
	live.channel.Deliver(live.bentEnvelope(t))
	live.halted.awaitEntered(t)

	// Record the native failure while delivery is held. This harness owns the
	// registration, so it releases it explicitly after the terminal write.
	live.harness.execution.EXPECT().RunDKG(mock.Anything, mock.Anything).
		Return(workersannouncementresponder.DKGResult{}, noopRelease, errStorage).Once()
	begin := live.harness.begin(t)
	native := live.harness.fail(t, true, nil)
	live.channel.Announce(live.sample.accountManifestControl(attempt))

	first := live.awaitAnswers(t, 1)
	requireAttemptFailed(t, first[0], attempt)
	waittest.Within(t, native, recordWait, "the native failure was never recorded")
	waittest.Within(t, begin, recordWait, "the attempt was never begun")

	// Standing in for releaseAttempt's own call in refuseExecution, timed the
	// same way: after the write above is confirmed recorded, not before.
	live.release()

	// Only now does the held delivery finish. Its refusal is about an attempt
	// that was live when it was looked up and gone by the time it tried to end
	// it, so it answers its envelope alone -- and no second Fail is armed, so a
	// write from the loser fails the test by name.
	close(live.halted.release)

	refused := live.awaitRefusals(t, 1)
	require.Equal(t, pairing.ErrorInvalidEnvelope, refused[0].Code)

	// A LATER envelope: one MPC strand drains the lane in order, so an answer
	// to this one can only appear after the held delivery has been processed.
	// The registry is empty now, so this one is answered from the durable row.
	live.holdRow(t, live.expiredRow())

	live.channel.Deliver(live.bentEnvelope(t))

	answers := live.awaitAnswers(t, 2)
	requireAttemptFailed(t, answers[0], attempt)
	requireAttemptFailed(t, answers[1], attempt)
}

// The answer a durable row earns reaches the Hub over a real session, which is
// where it matters: an EXPIRED row is what tells the Hub to stop redelivering
// and that a new run is needed.
//
// The unit test proves the worker returns it; this one proves nothing between
// the worker and the wire swallows it.
func TestAnExpiredRowIsAnsweredOverTheWire(t *testing.T) {
	t.Parallel()

	// An attempt this process is NOT running: the registry entry the fixture
	// opened is released before anything is delivered.
	attempt := attemptID(t)
	live := newWireSigner(t, attempt)
	live.release()

	live.holdRow(t, live.expiredRow())

	live.channel.Deliver(live.bentEnvelope(t))

	answers := live.awaitAnswers(t, 1)
	requireAttemptFailed(t, answers[0], attempt)
}
