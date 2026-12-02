package announcement_responder_test

import (
	"context"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcement_responder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcement_responder"
)

// The composed relay plane, in one process: a real session over a real stream,
// the reader, the serialized writer and the MPC strand, and behind them the
// PRODUCT's own relay plane — Worker.Deliver over the live-attempt registry,
// with real sealed envelopes.
//
// Every one of those pieces had its own proof already, and the crypto half is
// proved against real cb-mpc elsewhere. What none of them proved is that the
// pieces fit: the ceremony proofs attach a hand-made link and call the registry
// directly, and the session tests answer from a double. This is the seam where
// an admission becomes an acknowledgement on the wire.

// composedParty is one signer's real keys on both sides of an envelope.
type composedParty struct {
	signerID   ids.SignerID
	identity   coreidentity.PrivateKey
	public     coreidentity.PublicKey
	encryption envelope.EncryptionPrivateKey
	encPublic  envelope.EncryptionPublicKey
}

func newComposedParty(t *testing.T, signerID ids.SignerID) composedParty {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return composedParty{
		signerID: signerID, identity: private, public: public,
		encryption: encPrivate, encPublic: encPublic,
	}
}

// realEnvelopes is the identity capability the relay plane needs, with real
// crypto: a bent envelope actually fails to verify here.
type realEnvelopes struct{ party composedParty }

func (e realEnvelopes) SealEnvelope(
	_ context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return envelope.Seal(rand.Reader, header, e.party.identity, recipient, plaintext)
}

func (e realEnvelopes) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, sender coreidentity.PublicKey,
) ([]byte, error) {
	return envelope.Open(value, sender, e.party.encryption)
}

// noAdoptedAttempts is the durable half the registry consults for an attempt
// it is not running. This test only drives one it IS running.
type noAdoptedAttempts struct{}

func (noAdoptedAttempts) Attempt(context.Context, ids.AttemptID) (*account.Attempt, error) {
	return nil, nil //nolint:nilnil // "no such attempt"; the caller branches on it.
}

// endedByRefusal records every attempt a local refusal ended, which is the one
// piece of application state a delivery can reach.
type endedByRefusal struct {
	mu   sync.Mutex
	rows []account.AttemptState
}

func (e *endedByRefusal) record(state account.AttemptState) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rows = append(e.rows, state)
}

func (e *endedByRefusal) taken() []account.AttemptState {
	e.mu.Lock()
	defer e.mu.Unlock()

	return append([]account.AttemptState(nil), e.rows...)
}

type composedEnds struct {
	workersannouncementresponder.Ceremonies

	into *endedByRefusal
}

func (c composedEnds) Fail(
	_ context.Context, _ ids.AttemptID, state account.AttemptState, _ string,
) (bool, error) {
	c.into.record(state)

	return true, nil
}

type composedSigningEnds struct {
	workersannouncementresponder.Transactions

	into *endedByRefusal
}

func (s composedSigningEnds) FailSigning(
	_ context.Context, _ ids.AttemptID, state account.AttemptState, _ string,
) (bool, error) {
	s.into.record(state)

	return true, nil
}

// composed is one signer whose relay plane is the product's, wired behind the
// session under test.
type composed struct {
	self    composedParty
	peer    composedParty
	relay   *workersannouncementresponder.Relay
	worker  *workersannouncementresponder.Worker
	live    mpc.Transport
	binding mpc.AttemptBinding
	ended   *endedByRefusal
	now     time.Time
}

func newComposed(t *testing.T, self *harness) *composed {
	t.Helper()

	now := time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC)
	party := newComposedParty(t, self.identity.meta.SignerID)
	peer := newComposedParty(t, ids.SignerIDFromUUID(uuid.New()))
	ended := &endedByRefusal{mu: sync.Mutex{}, rows: nil}

	relay := workersannouncementresponder.NewRelay(
		realEnvelopes{party: party}, noAdoptedAttempts{}, func() time.Time { return now })

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Ceremonies:   composedEnds{Ceremonies: nil, into: ended},
		Transactions: composedSigningEnds{Transactions: nil, into: ended},
		Relay:        relay,
		Now:          func() time.Time { return now },
	})

	binding := mpc.AttemptBinding{
		AttemptID:           ids.AttemptIDFromUUID(uuid.New()),
		AccountID:           ids.AccountIDFromUUID(uuid.New()),
		AccountManifestHash: "sha256:" + strings.Repeat("0", 64),
		KeyEpoch:            0,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     now.Add(time.Hour).UnixMilli(),
	}

	opened, err := relay.Open(t.Context(), binding, pairing.Roster{
		peer.signerID: {IdentityPublicKey: peer.public, EncryptionPublicKey: peer.encPublic},
	}, party.signerID)
	require.NoError(t, err)
	t.Cleanup(opened.Release)

	return &composed{
		self: party, peer: peer, relay: relay, worker: worker,
		live: opened.Transport, binding: binding, ended: ended, now: now,
	}
}

// sealed is one envelope the peer sends, exactly as the wire carries it. The
// routing projection beside the header is copied from the header itself, so
// the two agree unless a test bends them apart on purpose.
func (c *composed) sealed(t *testing.T, sequence uint64, bend func(*envelope.Header)) pairing.Envelope {
	t.Helper()

	header := envelope.Header{
		MessageID:           uuid.New(),
		AccountID:           c.binding.AccountID.UUID(),
		AccountManifestHash: c.binding.AccountManifestHash,
		KeyEpoch:            c.binding.KeyEpoch,
		AttemptID:           c.binding.AttemptID.UUID(),
		Suite:               c.binding.Suite,
		SenderSignerID:      c.peer.signerID.UUID(),
		RecipientSignerID:   c.self.signerID.UUID(),
		Round:               sequence,
		Sequence:            sequence,
		CreatedAtUnixMs:     c.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     c.now.Add(time.Hour).UnixMilli(),
	}

	if bend != nil {
		bend(&header)
	}

	sealed, err := envelope.Seal(rand.Reader, header, c.peer.identity, c.self.encPublic, []byte("round one"))
	require.NoError(t, err)

	return pairing.Envelope{
		HeaderCanonical:     sealed.Header.Canonical(),
		Encapsulation:       sealed.Encapsulation,
		Ciphertext:          sealed.Ciphertext,
		SenderSignature:     sealed.SenderSignature,
		ProtocolVersion:     sealed.Header.ProtocolVersion,
		MessageID:           ids.MessageIDFromUUID(sealed.Header.MessageID),
		AccountID:           ids.AccountIDFromUUID(sealed.Header.AccountID),
		AccountManifestHash: []byte(sealed.Header.AccountManifestHash),
		KeyEpoch:            sealed.Header.KeyEpoch,
		AttemptID:           ids.AttemptIDFromUUID(sealed.Header.AttemptID),
		Suite:               sealed.Header.Suite,
		SenderSignerID:      ids.SignerIDFromUUID(sealed.Header.SenderSignerID),
		RecipientSignerID:   ids.SignerIDFromUUID(sealed.Header.RecipientSignerID),
		Round:               sealed.Header.Round,
		Sequence:            sealed.Header.Sequence,
		IssuedAtUnixMs:      sealed.Header.CreatedAtUnixMs,
		ExpiresAtUnixMs:     sealed.Header.ExpiresAtUnixMs,
	}
}

// A real sealed envelope arriving on the wire is admitted by the product's own
// relay plane and acknowledged on that same wire, and the bytes reach the
// transport a native computation reads from.
//
// One process, one path: stream, reader, MPC lane, strand, Worker.Deliver, the
// live attempt, the answer, the writer, and the stream again.
func TestAComposedSessionAdmitsARealEnvelopeAndAcknowledgesItOnTheWire(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)

	plane := newComposed(t, self)
	self.useMPCReactions(plane.worker)
	self.pairings.appear()
	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcement_responder.StatusConnected)

	env := plane.sealed(t, 1, nil)

	stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &env})

	require.Eventually(t, func() bool {
		for _, frame := range stream.written() {
			if frame.Kind == pairing.SignerFrameRelayAccepted &&
				frame.RelayAccepted.MessageID == env.MessageID {
				require.Equal(t, plane.binding.AttemptID, frame.RelayAccepted.AttemptID)

				return true
			}
		}

		return false
	}, patience, tick/2, "the acknowledgement never reached the wire")

	payload, err := plane.live.Receive(plane.peer.signerID)
	require.NoError(t, err)
	require.Equal(t, []byte("round one"), payload)
	require.Empty(t, plane.ended.taken(), "an admitted envelope ended the attempt")
}

// The same path carries a refusal, and the refusal ends the attempt locally as
// well as on the wire — the composition the relay plane's own tests can only
// assert one half of.
//
// The bend is a header field the sender SIGNED: the envelope authenticates
// under the peer's real key and then contradicts the attempt it belongs to,
// which is the only kind of refusal that may end one. The wire code and the
// row differ by design: what the Hub is told is the reason the ROW records
// (NATIVE_STATE_LOST, the one reason it may mint a replacement under), not the
// envelope-shaped one the relay plane chose for the bytes — telling the Hub
// the envelope was invalid would leave it holding a reason it cannot remint
// under, and the epoch would wait out its window over one contradictory frame.
func TestAComposedSessionRefusesABentEnvelopeAndEndsTheAttempt(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)

	plane := newComposed(t, self)
	self.useMPCReactions(plane.worker)
	self.pairings.appear()
	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcement_responder.StatusConnected)

	bent := plane.sealed(t, 1, func(header *envelope.Header) { header.KeyEpoch = 7 })

	stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &bent})

	require.Eventually(t, func() bool {
		for _, frame := range stream.written() {
			if frame.Kind == pairing.SignerFrameError &&
				frame.Error.Code == pairing.ErrorNativeStateLost {
				require.Equal(t, plane.binding.AttemptID, frame.Error.AttemptID)
				require.Equal(t, self.identity.meta.SignerID, frame.Error.SignerID,
					"the session did not stamp its own identity on a worker-produced refusal")

				return true
			}
		}

		return false
	}, patience, tick/2, "the refusal never reached the wire")

	require.Eventually(t, func() bool { return len(plane.ended.taken()) == 1 },
		patience, tick/2, "the refusal was sent and recorded nowhere")
	require.Equal(t, []account.AttemptState{account.AttemptStateNativeStateLost}, plane.ended.taken())
}

// A CeremonyAbort arriving over the real wire ends a real live run: the seam
// this composed suite exists for -- wire, reader, MPC lane, strand,
// Worker.Abort, the live attempt -- and nothing else covers it, because
// every other CeremonyAbort test either calls Worker.Abort directly
// (workers/announcement_responder's abort_test.go) or decodes a frame in
// isolation (hubclient's mapping_internal_test.go).
//
// The frame earns no answer either way: the Hub's statement is a fact, not a
// question, so nothing on the wire tells the difference between "ended" and
// "never arrived" except the attempt itself going quiet -- which is exactly
// what the transport carries no observable acknowledgement for, and exactly
// why plane.ended (the row a real Ceremonies.Fail would have written) is
// still the read this test takes.
func TestAComposedSessionEndsALiveRunOnACeremonyAbort(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)

	plane := newComposed(t, self)
	self.useMPCReactions(plane.worker)
	self.pairings.appear()
	self.start(t)

	stream := dialer.stream(t, 0)
	self.handshake(t, stream)
	self.awaitStatus(t, announcement_responder.StatusConnected)

	before := len(stream.written())

	abort := pairing.CeremonyAbort{
		AttemptID:           plane.binding.AttemptID,
		AccountID:           plane.binding.AccountID,
		AccountManifestHash: plane.binding.AccountManifestHash,
	}
	stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameCeremonyAbort, CeremonyAbort: &abort})

	require.Eventually(t, func() bool { return len(plane.ended.taken()) == 1 },
		patience, tick/2, "the abort was sent and recorded nowhere")
	require.Equal(t, []account.AttemptState{account.AttemptStateFailed}, plane.ended.taken())

	_, err := plane.live.Receive(plane.peer.signerID)
	require.Error(t, err, "the native run kept waiting after the Hub declared the attempt over")

	// Nothing beyond the session's own ambient heartbeats reached the wire:
	// a CeremonyAbort earns no answer, because the Hub's statement is a fact,
	// not a question.
	for _, frame := range stream.written()[before:] {
		require.Equal(t, pairing.SignerFrameHeartbeat, frame.Kind,
			"a CeremonyAbort earned an answer frame of kind %s", frame.Kind)
	}
}
