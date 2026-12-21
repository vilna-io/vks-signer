//nolint:testpackage // exercises the unexported relay inbox, dedupe window and live-attempt table (liveAttempt, relayRow, relayShape, inboxCapacity, dedupeCapacity).
package announcementresponder

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The relay plane's own tests, driven with REAL envelopes: every case below
// seals bytes the way a peer does and then bends exactly one thing about them,
// because a refusal proved against a fabricated envelope proves only that the
// fabrication was rejected.

// relayParty is one signer with real keys, on both sides of an envelope.
type relayParty struct {
	signerID   ids.SignerID
	identity   identity.PrivateKey
	public     identity.PublicKey
	encryption envelope.EncryptionPrivateKey
	encPublic  envelope.EncryptionPublicKey
}

func newRelayParty(t *testing.T) relayParty {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return relayParty{
		signerID:   ids.SignerID(uuid.New()),
		identity:   private,
		public:     public,
		encryption: encPrivate,
		encPublic:  encPublic,
	}
}

// realEnvelopes is the identity capability, with real crypto: what makes these
// tests meaningful is that a bent envelope actually fails to verify.
type realEnvelopes struct{ party relayParty }

func (e realEnvelopes) SealEnvelope(
	_ context.Context, header envelope.Header, recipient envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return envelope.Seal(rand.Reader, header, e.party.identity, recipient, plaintext)
}

func (e realEnvelopes) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, sender identity.PublicKey,
) ([]byte, error) {
	return envelope.Open(value, sender, e.party.encryption)
}

// storedAttempts is what the registry consults for an attempt it is not
// running. It holds one row, which is what every case here drives.
type storedAttempts struct{ row *account.Attempt }

func (s storedAttempts) Attempt(_ context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	if s.row == nil || s.row.AttemptID != attemptID {
		return nil, false, nil
	}

	return s.row, true, nil
}

// relayFixture is one live attempt between two real parties.
type relayFixture struct {
	self    relayParty
	peer    relayParty
	relay   *Relay
	live    *liveAttempt
	quiesce func()
	release func()
	binding mpc.AttemptBinding
	roster  pairing.Roster
	now     time.Time
}

func newRelayFixture(t *testing.T) *relayFixture {
	t.Helper()

	return newRelayFixtureWith(t, storedAttempts{row: nil})
}

func newRelayFixtureWith(t *testing.T, adopted AdoptedAttempts) *relayFixture {
	t.Helper()

	fixture := newUnopenedFixture(t, adopted)
	fixture.open(t)

	return fixture
}

// newUnopenedFixture is the same relay with the attempt NOT yet registered:
// the state a signer is in between the Hub announcing a ceremony and its own
// native run beginning, which is exactly when a faster peer's first envelope
// arrives.
func newUnopenedFixture(t *testing.T, adopted AdoptedAttempts) *relayFixture {
	t.Helper()

	return newUnopenedFixtureWith(t, adopted, nil)
}

// newUnopenedFixtureWith wraps the identity capability, which is how a test
// stops one delivery exactly where the registry lookup is already behind it.
func newUnopenedFixtureWith(
	t *testing.T, adopted AdoptedAttempts, wrap func(Envelopes) Envelopes,
) *relayFixture {
	t.Helper()

	self, peer := newRelayParty(t), newRelayParty(t)
	now := time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC)

	var envelopes Envelopes = realEnvelopes{party: self}
	if wrap != nil {
		envelopes = wrap(envelopes)
	}

	relay := NewRelay(envelopes, adopted, func() time.Time { return now })

	binding := mpc.AttemptBinding{
		AttemptID:           ids.AttemptID(uuid.New()),
		AccountID:           ids.AccountID(uuid.New()),
		AccountManifestHash: hash32(0x00),
		KeyEpoch:            0,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     now.Add(time.Hour).UnixMilli(),
	}

	roster := pairing.Roster{
		peer.signerID: {IdentityPublicKey: peer.public, EncryptionPublicKey: peer.encPublic},
	}

	return &relayFixture{
		self: self, peer: peer, relay: relay, live: nil, quiesce: nil, release: nil,
		binding: binding, roster: roster, now: now,
	}
}

// open registers the attempt, which is what the native run does before it
// starts computing. It opens under t.Context(), the session a test does not
// otherwise care about; use openWithContext for one that does.
func (r *relayFixture) open(t *testing.T) {
	t.Helper()

	r.openWithContext(t.Context(), t)
}

// openWithContext is open under an explicit session context, for a test that
// needs to end that context itself and check what the run does about it.
func (r *relayFixture) openWithContext(ctx context.Context, t *testing.T) {
	t.Helper()

	opened, err := r.relay.Open(
		ctx, r.binding, r.roster, r.self.signerID)
	require.NoError(t, err)

	live, isAttempt := opened.Transport.(*liveAttempt)
	require.True(t, isAttempt, "the registry handed back a transport of another shape")

	r.live = live
	r.quiesce = opened.Quiesce
	r.release = opened.Release

	t.Cleanup(opened.Release)
}

// header is the header the peer would sign for one message of this attempt.
func (r *relayFixture) header(sequence uint64) envelope.Header {
	return envelope.Header{
		MessageID:           uuid.New(),
		AccountID:           r.binding.AccountID.UUID(),
		AccountManifestHash: r.binding.AccountManifestHash,
		KeyEpoch:            r.binding.KeyEpoch,
		AttemptID:           r.binding.AttemptID.UUID(),
		Suite:               r.binding.Suite,
		SenderSignerID:      r.peer.signerID.UUID(),
		RecipientSignerID:   r.self.signerID.UUID(),
		Round:               sequence,
		Sequence:            sequence,
		CreatedAtUnixMs:     r.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     r.now.Add(time.Hour).UnixMilli(),
	}
}

// sealed is one envelope the peer sends, exactly as the wire carries it.
func (r *relayFixture) sealed(
	t *testing.T, header envelope.Header, payload []byte,
) pairing.Envelope {
	t.Helper()

	return r.sealedBy(t, header, r.peer, payload)
}

// sealedBy is the same envelope signed by somebody else, which is the one
// thing a case cannot bend by editing bytes: the signature has to be another
// party's real one, or the refusal it earns proves nothing.
func (r *relayFixture) sealedBy(
	t *testing.T, header envelope.Header, sender relayParty, payload []byte,
) pairing.Envelope {
	t.Helper()

	env, err := envelope.Seal(rand.Reader, header, sender.identity, r.self.encPublic, payload)
	require.NoError(t, err)

	return wireEnvelope(env)
}

// deliver hands one envelope to the relay and returns everything it answered:
// the frame AND the path that produced it.
//
// The path is returned rather than dropped because it decides what the worker
// above may do with the frame — end an attempt, report one, or neither — so a
// test that ignored it would pass just as happily against a plane that
// mislabelled its own answers.
func (r *relayFixture) deliver(t *testing.T, env pairing.Envelope) relayAnswer {
	t.Helper()

	answered, err := r.relay.deliver(t.Context(), env)
	require.NoError(t, err)

	return answered
}

// admitted is the answer of the LIVE attempt this fixture opened, asserted to
// have come from it.
func (r *relayFixture) admitted(t *testing.T, env pairing.Envelope) *pairing.SignerFrame {
	t.Helper()

	answered := r.deliver(t, env)
	require.Equal(t, relayLive, answered.Path, "the answer did not come from the live attempt")

	return answered.Frame
}

// fromRow is the answer the durable row earns for an attempt this process is
// not running.
func (r *relayFixture) fromRow(t *testing.T, env pairing.Envelope) *pairing.SignerFrame {
	t.Helper()

	answered := r.deliver(t, env)
	require.Equal(t, relayRow, answered.Path, "the answer did not come from the durable row")

	return answered.Frame
}

// fromShape is the answer a frame refused on its own shape earns, before any
// attempt is consulted.
func (r *relayFixture) fromShape(t *testing.T, env pairing.Envelope) *pairing.SignerFrame {
	t.Helper()

	answered := r.deliver(t, env)
	require.Equal(t, relayShape, answered.Path, "the answer did not come from the shape checks")

	return answered.Frame
}

// The happy path: a well-formed envelope is acknowledged AND reaches the
// transport the native computation reads from. The two are one claim — an
// acknowledgement stands for admission to the live attempt, and nothing else.
func TestAnAdmittedEnvelopeIsAcknowledgedAndReachesTheAttempt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	env := fixture.sealed(t, fixture.header(1), []byte("round one"))

	answer := fixture.admitted(t, env)
	require.NotNil(t, answer)
	require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind)
	require.Equal(t, env.MessageID, answer.RelayAccepted.MessageID)
	require.Equal(t, fixture.binding.AttemptID, answer.RelayAccepted.AttemptID)

	payload, err := fixture.live.Receive(fixture.peer.signerID)
	require.NoError(t, err)
	require.Equal(t, []byte("round one"), payload)
}

// Every hostile envelope, each bending ONE thing about a well-formed one, and
// each answered with the code whose action the relay contract fixes. None of them
// reaches the native computation.
func TestEveryHostileEnvelopeIsRefusedByItsOwnCode(t *testing.T) {
	t.Parallel()

	// Every case here names an attempt this process IS running: what a signer
	// answers about one it is NOT running depends on the durable row and is
	// pinned by TestWhatAnUnknownAttemptIsAnsweredComesFromItsRow instead.
	//
	// The expected MESSAGE is asserted beside the code, and it is what makes
	// each case isolating: several of these are refused a second time further
	// down the same path — a sender nobody resolved has no key to verify
	// against either — so a test that only compared codes would pass with the
	// check it names removed.
	cases := []struct {
		name string
		bend func(t *testing.T, fixture *relayFixture) pairing.Envelope
		code pairing.ErrorCode
		// path is where the refusal came from, and the two SHAPE rows are the
		// reason it is named per case: a frame refused before any attempt is
		// consulted answers the attempt-less form, while the live
		// attempt's own refusals name the attempt they are about.
		path   relayPath
		reason string
	}{
		{
			name:   "an envelope naming another key epoch",
			reason: "another key epoch",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.KeyEpoch = 7

				return fixture.sealed(t, header, []byte("wrong epoch"))
			},
		},
		{
			name:   "an envelope naming another account",
			reason: "another account",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.AccountID = uuid.New()

				return fixture.sealed(t, header, []byte("wrong account"))
			},
		},
		{
			name:   "an envelope naming another account manifest",
			reason: "another account manifest",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.AccountManifestHash = hash32(0x11)

				return fixture.sealed(t, header, []byte("wrong account manifest"))
			},
		},
		{
			name:   "an envelope naming another suite",
			reason: "another suite",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.Suite = protocol.Suite("some/other/suite/v1")

				return fixture.sealed(t, header, []byte("wrong suite"))
			},
		},
		{
			name:   "an envelope addressed to another signer",
			reason: "addressed to another signer",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.RecipientSignerID = uuid.New()

				return fixture.sealed(t, header, []byte("not mine"))
			},
		},
		{
			name:   "an envelope from a signer this attempt did not resolve",
			reason: "a sender this attempt did not resolve",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				stranger := newRelayParty(t)
				header := fixture.header(1)
				header.SenderSignerID = stranger.signerID.UUID()

				env, err := envelope.Seal(rand.Reader, header, stranger.identity, fixture.self.encPublic,
					[]byte("a stranger"))
				require.NoError(t, err)

				return wireEnvelope(env)
			},
		},
		{
			name:   "an envelope whose own window has closed",
			reason: "own window has closed",
			code:   pairing.ErrorAttemptExpired,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.CreatedAtUnixMs = fixture.now.Add(-2 * time.Hour).UnixMilli()
				header.ExpiresAtUnixMs = fixture.now.Add(-time.Hour).UnixMilli()

				return fixture.sealed(t, header, []byte("too late"))
			},
		},
		{
			name:   "an envelope issued far ahead of this signer's clock",
			reason: "outside this signer's clock skew",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.CreatedAtUnixMs = fixture.now.Add(time.Hour).UnixMilli()
				header.ExpiresAtUnixMs = fixture.now.Add(2 * time.Hour).UnixMilli()

				return fixture.sealed(t, header, []byte("from the future"))
			},
		},
		{
			name:   "an envelope with one ciphertext byte flipped",
			reason: "did not verify or did not decrypt",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				env := fixture.sealed(t, fixture.header(1), []byte("tampered"))
				env.Ciphertext[0] ^= 0x01

				return env
			},
		},
		{
			name:   "an envelope whose routing fields disagree with its header",
			reason: "disagree with its signed header",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				env := fixture.sealed(t, fixture.header(1), []byte("relabelled"))
				env.Sequence = 9

				return env
			},
		},
		{
			name:   "an envelope repeating a sequence this attempt already admitted",
			reason: "a sequence this attempt has already admitted",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				// Sequence one is admitted first, so the envelope below is
				// BEHIND rather than ahead: two different messages the sender
				// signed under one ordinal, which no redelivery can repair.
				admitted := fixture.admitted(t, fixture.sealed(t, fixture.header(1), []byte("round one")))
				require.Equal(t, pairing.SignerFrameRelayAccepted, admitted.Kind)

				// Read it back out, so the shared assertion below still means
				// "the REFUSED envelope reached nobody".
				_, err := fixture.live.Receive(fixture.peer.signerID)
				require.NoError(t, err)

				return fixture.sealed(t, fixture.header(1), []byte("the same ordinal again"))
			},
		},
		{
			name:   "an envelope carrying no sequence at all",
			reason: "carries no sequence",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				// Ordinals start at one, so zero is a sequence nobody issues.
				// It must not be answered as a repeat of something admitted:
				// this refusal ends the attempt, and the reason is what an
				// operator reads.
				return fixture.sealed(t, fixture.header(0), []byte("no ordinal"))
			},
		},
		{
			name:   "an envelope carrying the nil message id",
			reason: "names no message",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.MessageID = uuid.Nil

				return fixture.sealed(t, header, []byte("anonymous"))
			},
		},
		{
			name:   "an envelope whose signature alone was replaced",
			reason: "did not verify or did not decrypt",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				// Everything a projection can see is untouched, and so is the
				// ciphertext: only the signature over them is another party's.
				// The header checks all pass, which is what makes this case
				// reach the verification and nothing before it.
				env := fixture.sealed(t, fixture.header(1), []byte("signed by nobody"))
				stranger := newRelayParty(t)
				forged, err := envelope.Seal(rand.Reader, fixture.header(1), stranger.identity,
					fixture.self.encPublic, []byte("signed by nobody"))
				require.NoError(t, err)

				env.SenderSignature = forged.SenderSignature

				return env
			},
		},
		{
			name:   "an envelope a stranger signed over a header that names another key epoch",
			reason: "did not verify or did not decrypt",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				// Two things are wrong at once, and each is refused by a
				// different half: the epoch disagrees with the attempt's
				// binding, which only the live attempt can judge, and the
				// signature is a stranger's, which authentication refuses.
				// The sender is one the attempt DID resolve, so there is a
				// key to check the signature against.
				//
				// Which of the two answers comes back is the whole of the
				// order. Authenticating first refuses the bytes without
				// naming an attempt; judging the header first would end a
				// live attempt on a claim nobody the attempt trusts signed.
				header := fixture.header(1)
				header.KeyEpoch = 7

				return fixture.sealedBy(t, header, newRelayParty(t), []byte("a bent binding nobody signed"))
			},
		},
		{
			name:   "an envelope carrying the account manifest hash in upper case",
			reason: "another account manifest",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.AccountManifestHash = strings.ToUpper(header.AccountManifestHash)

				return fixture.sealed(t, header, []byte("shouted"))
			},
		},
		{
			name:   "an envelope carrying the raw digest instead of the canonical hash",
			reason: "another account manifest",
			code:   pairing.ErrorInvalidEnvelope,
			path:   relayLive,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				header := fixture.header(1)
				header.AccountManifestHash = strings.TrimPrefix(header.AccountManifestHash, "sha256:")

				return fixture.sealed(t, header, []byte("unprefixed"))
			},
		},
		{
			name:   "an envelope arriving after its attempt's own deadline",
			reason: "this attempt's deadline has passed",
			code:   pairing.ErrorAttemptExpired,
			// Local expiry precedes authentication, so it must not become an
			// attempt-terminal response to unauthenticated input.
			path: relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				// The envelope's OWN window is wide open; what has closed is
				// the attempt's, which is a different refusal with a different
				// meaning to the Hub. deadlineUnixMs, not binding.ExpiresAtUnixMs:
				// current() judges the one extend can move.
				fixture.live.deadlineUnixMs = fixture.now.Add(-time.Minute).UnixMilli()

				return fixture.sealed(t, fixture.header(1), []byte("after the deadline"))
			},
		},
		{
			name:   "an envelope whose header does not decode at all",
			reason: "header did not decode",
			code:   pairing.ErrorStaleAttempt,
			path:   relayShape,
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				env := fixture.sealed(t, fixture.header(1), []byte("truncated"))
				env.HeaderCanonical = env.HeaderCanonical[:len(env.HeaderCanonical)/2]

				return env
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newRelayFixture(t)

			answered := fixture.deliver(t, tc.bend(t, fixture))
			require.Equal(t, tc.path, answered.Path, "the refusal came from another half of the plane")

			answer := answered.Frame
			require.NotNil(t, answer, "a hostile envelope was silently ignored")
			require.Equal(t, pairing.SignerFrameError, answer.Kind)
			require.Equal(t, tc.code, answer.Error.Code)
			require.Contains(t, answer.Error.Message, tc.reason)

			if tc.path == relayShape {
				require.True(t, answer.Error.AttemptID.IsZero(),
					"a frame refused on its shape named an attempt for the Hub to terminate")
			}

			require.Empty(t, fixture.live.inbox[fixture.peer.signerID],
				"a refused envelope reached the native computation")
		})
	}
}

// A refusal takes its correlation from the SIGNED header, never from the
// routing fields beside it.
//
// It is a safety property rather than tidiness: a peer that bends the attempt
// projection and is answered from that projection has just made this signer
// name UNRELATED work for the Hub to terminate.
func TestARelayRefusalIsCorrelatedFromTheSignedHeader(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	header := fixture.header(1)
	env := fixture.sealed(t, header, []byte("relabelled"))

	stranger := ids.AttemptID(uuid.New())
	env.AttemptID = stranger

	answer := fixture.fromShape(t, env)
	require.Equal(t, pairing.ErrorStaleAttempt, answer.Error.Code)

	// It names NO attempt at all, which is the strongest form of
	// the property this test exists for: a peer that bends a projection
	// cannot make this signer name work for the Hub to terminate — not the
	// attempt it claimed, and not the one the sender signed either.
	require.True(t, answer.Error.AttemptID.IsZero(),
		"an unsigned projection made this signer name an attempt")
	require.NotEqual(t, stranger, answer.Error.AttemptID)

	// Everything else still comes from the SIGNED header rather than from the
	// projections beside it.
	require.Equal(t, ids.MessageID(header.MessageID), answer.Error.MessageID)
	require.Equal(t, ids.AccountID(header.AccountID), answer.Error.AccountID)
	require.Equal(t, []byte(header.AccountManifestHash), answer.Error.AccountManifestHash)

	require.NotNil(t, answer.Error.KeyEpoch, "a signed header names an epoch, and this refusal dropped it")
	require.Equal(t, header.KeyEpoch, *answer.Error.KeyEpoch)
}

// A refusal for a header this signer could not read names NO key epoch, and
// the absence is carried rather than filled in.
//
// Epoch zero is the real epoch of every initial key generation, so a present
// zero here would tell the Hub this signer read something it never read — the
// same reason the routing projections are labels rather than assertions.
func TestARefusalForAnUndecodableHeaderClaimsNoKeyEpoch(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	bad := fixture.sealed(t, fixture.header(1), []byte("truncated"))
	bad.HeaderCanonical = bad.HeaderCanonical[:len(bad.HeaderCanonical)/2]

	answer := fixture.fromShape(t, bad)
	require.Equal(t, pairing.ErrorStaleAttempt, answer.Error.Code)
	require.Nil(t, answer.Error.KeyEpoch,
		"a frame this signer could not read was reported as naming an epoch")

	// The label the Hub needs to find its own frame is still there; the
	// attempt is not, because nothing here was signed.
	require.True(t, answer.Error.AttemptID.IsZero())
	require.Equal(t, bad.MessageID, answer.Error.MessageID)
}

// Different bytes under one message ID are a terminal replay even when both
// envelopes have valid signatures.
func TestOneMessageIDCarryingDifferentBytesIsATerminalReplay(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	header := fixture.header(1)
	first := fixture.sealed(t, header, []byte("the first message"))
	second := fixture.sealed(t, header, []byte("a different message"))

	accepted := fixture.admitted(t, first)
	require.Equal(t, pairing.SignerFrameRelayAccepted, accepted.Kind)

	replay := fixture.admitted(t, second)
	require.Equal(t, pairing.SignerFrameError, replay.Kind)
	require.Equal(t, pairing.ErrorEnvelopeReplay, replay.Error.Code)

	require.Len(t, fixture.live.inbox[fixture.peer.signerID], 1,
		"the replayed envelope was delivered as well")
}

// An exact duplicate is acknowledged again and delivered once. The Hub may
// redeliver whatever it has not seen an acknowledgement for, and answering it
// twice is cheaper than leaving it redelivering forever.
func TestAnExactDuplicateIsAcknowledgedAgainAndDeliveredOnce(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	env := fixture.sealed(t, fixture.header(1), []byte("round one"))

	first := fixture.admitted(t, env)
	require.Equal(t, pairing.SignerFrameRelayAccepted, first.Kind)

	again := fixture.admitted(t, env)
	require.Equal(t, pairing.SignerFrameRelayAccepted, again.Kind)
	require.Equal(t, env.MessageID, again.RelayAccepted.MessageID)

	require.Len(t, fixture.live.inbox[fixture.peer.signerID], 1, "one envelope was delivered twice")
}

// A saturated ingress is not acknowledged, advances nothing, and admits the
// Hub's redelivery exactly once — which is only possible because a refused
// admission records neither the message nor its sequence.
func TestASaturatedIngressIsNotAcknowledgedAndAdmitsTheRedeliveryOnce(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	for sequence := range uint64(inboxCapacity) {
		answer := fixture.admitted(t, fixture.sealed(t, fixture.header(sequence+1), []byte("filling")))
		require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind)
	}

	overflow := fixture.sealed(t, fixture.header(inboxCapacity+1), []byte("one too many"))

	answer := fixture.admitted(t, overflow)
	require.Nil(t, answer, "a saturated ingress answered the Hub")

	// The native computation reads one message, and the Hub redelivers.
	_, err := fixture.live.Receive(fixture.peer.signerID)
	require.NoError(t, err)

	redelivered := fixture.admitted(t, overflow)
	require.NotNil(t, redelivered, "the redelivery was refused after the queue drained")
	require.Equal(t, pairing.SignerFrameRelayAccepted, redelivered.Kind)

	// And it ARRIVED. An acknowledgement stands for admission to the live
	// attempt: a refused admission that recorded the message anyway would
	// answer the redelivery as a duplicate and deliver it to nobody.
	require.Len(t, fixture.live.inbox[fixture.peer.signerID], inboxCapacity,
		"the redelivered envelope was acknowledged without being admitted")
}

// A hole in one sender's sequence is HELD, not refused: nothing is
// acknowledged, nothing is recorded, and the envelope is admitted when the
// Hub redelivers the sender's page in order.
//
// The commonest cause is this signer's own backpressure. A saturated queue
// drops a message without advancing the expected sequence — deliberately, so
// the redelivery is admitted once — and the very next envelope the Hub sends
// therefore looks like a gap. Answering that with INVALID_ENVELOPE would end
// the attempt over a condition this signer inflicted on itself, and
// INVALID_ENVELOPE is a reason the Hub may not mint a replacement from.
func TestASequenceGapIsHeldUntilTheMissingEnvelopeArrives(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	second := fixture.sealed(t, fixture.header(2), []byte("the second message"))

	held := fixture.admitted(t, second)
	require.Nil(t, held, "a sequence gap was answered instead of held")
	require.Empty(t, fixture.live.inbox[fixture.peer.signerID], "a held envelope reached the computation")

	first := fixture.admitted(t, fixture.sealed(t, fixture.header(1), []byte("the first message")))
	require.Equal(t, pairing.SignerFrameRelayAccepted, first.Kind)

	// The redelivery of the held envelope is admitted exactly once, which is
	// only possible because holding it recorded neither its id nor its
	// sequence.
	redelivered := fixture.admitted(t, second)
	require.Equal(t, pairing.SignerFrameRelayAccepted, redelivered.Kind)
	require.Len(t, fixture.live.inbox[fixture.peer.signerID], 2, "the held envelope never arrived")
}

// An attempt a restart destroyed says so, and says it distinctly: only
// NATIVE_STATE_LOST lets the Hub mint a replacement under the parent's own
// window, so answering STALE_ATTEMPT here would strand the ceremony.
func TestAnEnvelopeForARestartedAttemptSaysTheNativeStateIsLost(t *testing.T) {
	t.Parallel()

	lost := ids.AttemptID(uuid.New())
	fixture := newRelayFixtureWith(t, storedAttempts{row: &account.Attempt{
		AttemptID: lost, State: account.AttemptStateNativeStateLost,
	}})

	header := fixture.header(1)
	header.AttemptID = lost.UUID()

	answer := fixture.fromRow(t, fixture.sealed(t, header, []byte("after a restart")))
	require.Equal(t, pairing.ErrorNativeStateLost, answer.Error.Code)
	require.Equal(t, lost, answer.Error.AttemptID)
}

// hash32 is a canonical hash string over one repeated byte.
func hash32(fill byte) string {
	const digits = "0123456789abcdef"

	out := make([]byte, 0, 64)
	for range 32 {
		out = append(out, digits[fill>>4], digits[fill&0x0f])
	}

	return "sha256:" + string(out)
}

// Replay tracking covers the WHOLE attempt, and when it cannot the attempt
// ends rather than forgetting.
//
// An eviction policy is what makes a bounded set unsound here: a message id
// dropped to make room can be reused with new signed bytes and the next
// sequence, and the replay this signer promised to refuse is admitted. So the
// ceiling refuses instead — the attempt is over either way, and only one of
// the two outcomes is honest about it.
func TestReplayTrackingCoversTheWholeAttemptOrEndsIt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	first := fixture.header(1)

	for sequence := range uint64(dedupeCapacity) {
		header := fixture.header(sequence + 1)
		if sequence == 0 {
			header = first
		}

		answer := fixture.admitted(t, fixture.sealed(t, header, []byte("filling")))
		require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind,
			"message %d was not admitted", sequence+1)

		// Consume as we go: the queue is far smaller than the replay set, and
		// what is under test is the set rather than the queue.
		_, err := fixture.live.Receive(fixture.peer.signerID)
		require.NoError(t, err)
	}

	// One past the ceiling: refused, and refused as a replay condition rather
	// than as an ordinary invalid envelope.
	answer := fixture.admitted(t,
		fixture.sealed(t, fixture.header(dedupeCapacity+1), []byte("one too many")))
	require.Equal(t, pairing.SignerFrameError, answer.Kind)
	require.Equal(t, pairing.ErrorEnvelopeReplay, answer.Error.Code)
	require.Empty(t, fixture.live.inbox[fixture.peer.signerID], "the refused envelope was admitted")
}

// The oldest message id is still remembered after a full attempt's worth of
// traffic, so reusing it with different bytes is the replay it is — not an
// admission the set forgot how to refuse.
func TestTheOldestMessageIDIsStillRefusedAfterAFullAttempt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	first := fixture.header(1)

	for sequence := range uint64(dedupeCapacity - 1) {
		header := fixture.header(sequence + 1)
		if sequence == 0 {
			header = first
		}

		answer := fixture.admitted(t, fixture.sealed(t, header, []byte("filling")))
		require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind)

		_, err := fixture.live.Receive(fixture.peer.signerID)
		require.NoError(t, err)
	}

	// The very first message id, resent with different bytes under the next
	// sequence: the attack an eviction policy would have let through.
	replayed := first
	replayed.Round = dedupeCapacity
	replayed.Sequence = dedupeCapacity

	answer := fixture.admitted(t,
		fixture.sealed(t, replayed, []byte("a different message under an old id")))
	require.Equal(t, pairing.ErrorEnvelopeReplay, answer.Error.Code)
	require.Empty(t, fixture.live.inbox[fixture.peer.signerID], "a reused message id was admitted")
}

// What this signer says about an attempt it is NOT running comes from the row,
// and the two silences are the load-bearing entries.
//
// An attempt-terminal code is an INSTRUCTION to the Hub, not a description of
// this process's memory: answering one for an attempt that succeeded — or for
// one whose volatile state was released a moment before its outcome committed
// — closes a ceremony that had just finished.
func TestWhatAnUnknownAttemptIsAnsweredComesFromItsRow(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		state  account.AttemptState
		silent bool
		code   pairing.ErrorCode
	}{
		{name: "a succeeded attempt", state: account.AttemptStateSucceeded, silent: true},
		{name: "an attempt this signer has no row for", state: "", silent: true},
		{name: "an attempt still running", state: account.AttemptStateRunning, silent: true},
		{name: "an attempt not yet begun", state: account.AttemptStatePending, silent: true},
		{name: "a lost attempt", state: account.AttemptStateNativeStateLost, code: pairing.ErrorNativeStateLost},
		{name: "an expired attempt", state: account.AttemptStateExpired, code: pairing.ErrorAttemptExpired},
		{name: "a failed attempt", state: account.AttemptStateFailed, code: pairing.ErrorStaleAttempt},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			elsewhere := ids.AttemptID(uuid.New())

			row := &account.Attempt{AttemptID: elsewhere, State: tc.state}
			if tc.state == "" {
				// The row this signer has not written yet: the control that
				// would adopt this attempt has not been processed at all.
				row = nil
			}

			fixture := newRelayFixtureWith(t, storedAttempts{row: row})

			header := fixture.header(1)
			header.AttemptID = elsewhere.UUID()

			answer := fixture.fromRow(t, fixture.sealed(t, header, []byte("late")))

			if tc.silent {
				require.Nil(t, answer, "an attempt that is finishing or finished was told to close")

				return
			}

			require.NotNil(t, answer)
			require.Equal(t, tc.code, answer.Error.Code)
		})
	}
}

// An envelope arriving before its local attempt starts receives no terminal
// refusal. Redelivery must be admitted once the attempt exists.
func TestAnEnvelopeThatOutrunsItsAttemptIsAdmittedOnRedelivery(t *testing.T) {
	t.Parallel()

	cases := map[string]AdoptedAttempts{
		"before the control was even processed": storedAttempts{row: nil},
		"while the row is adopted but the native run has not begun": storedAttempts{
			row: &account.Attempt{State: account.AttemptStateRunning},
		},
	}

	for name, adopted := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := newUnopenedFixture(t, adopted)

			if stored, ok := adopted.(storedAttempts); ok && stored.row != nil {
				stored.row.AttemptID = fixture.binding.AttemptID
			}

			early := fixture.sealed(t, fixture.header(1), []byte("the first round"))

			answer := fixture.fromRow(t, early)
			require.Nil(t, answer,
				"an envelope that outran its own attempt was answered instead of left to redelivery")

			// The native run begins, and the Hub redelivers the very same
			// bytes: they are admitted once, in order.
			fixture.open(t)

			redelivered := fixture.admitted(t, early)
			require.NotNil(t, redelivered, "the redelivery was not acknowledged")
			require.Equal(t, pairing.SignerFrameRelayAccepted, redelivered.Kind)

			payload, err := fixture.live.Receive(fixture.peer.signerID)
			require.NoError(t, err)
			require.Equal(t, []byte("the first round"), payload)
		})
	}
}

// Fresh nonterminal attempts remain eligible for registration.
func TestAFreshPendingOrRunningRowStillOpensNormally(t *testing.T) {
	t.Parallel()

	cases := map[string]account.AttemptState{
		"pending": account.AttemptStatePending,
		"running": account.AttemptStateRunning,
	}

	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			row := &account.Attempt{State: state}
			fixture := newUnopenedFixture(t, storedAttempts{row: row})
			row.AttemptID = fixture.binding.AttemptID

			fixture.open(t)

			require.NotNil(t, fixture.live, "a fresh %s row was refused at Open", state)
		})
	}
}

// Every terminal state must refuse another native run, not just success.
func TestEveryTerminalStateRefusesASecondOpen(t *testing.T) {
	t.Parallel()

	cases := map[string]account.AttemptState{
		"succeeded":         account.AttemptStateSucceeded,
		"failed":            account.AttemptStateFailed,
		"expired":           account.AttemptStateExpired,
		"native_state_lost": account.AttemptStateNativeStateLost,
	}

	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			row := &account.Attempt{State: state}
			fixture := newUnopenedFixture(t, storedAttempts{row: row})
			row.AttemptID = fixture.binding.AttemptID

			_, err := fixture.relay.Open(t.Context(), fixture.binding, fixture.roster, fixture.self.signerID)
			require.ErrorIs(t, err, ErrAttemptRowSettled, "a %s row did not refuse a second Open", state)
		})
	}
}

// TestRunOutlivesTheSessionThatStartedIt is the task's central proof: a run's
// context is its own, not the transport session's that opened it. Before the
// fix, Relay.Open handed the caller's context straight to newLiveAttempt as
// the run's own, so a dropped gRPC stream -- which cancels that context --
// took a healthy round down with it, even though only the transport, not the
// ceremony, had failed.
func TestRunOutlivesTheSessionThatStartedIt(t *testing.T) {
	t.Parallel()

	// The fixture's registry has a lease timer, so the test runs on the bubble's clock:
	// waiting for Receive to block is a wait for the bubble to go quiet, not a sleep.
	synctest.Test(t, func(t *testing.T) {
		fixture := newUnopenedFixture(t, storedAttempts{row: nil})

		session, cancelSession := context.WithCancel(t.Context())
		fixture.openWithContext(session, t)

		// Receive starts blocked -- nothing has been delivered yet -- so the
		// select inside it has exactly one path to take once the session below
		// is cancelled: whichever the run's context makes ready. Racing delivery
		// against it after cancellation would leave two paths ready at once and
		// prove nothing either way.
		type received struct {
			payload []byte
			err     error
		}

		results := make(chan received, 1)
		go func() {
			payload, err := fixture.live.Receive(fixture.peer.signerID)
			results <- received{payload: payload, err: err}
		}()
		synctest.Wait()

		// The session that opened the attempt ends -- a dropped stream, in
		// production -- but the run it started must not notice.
		cancelSession()

		roundOne := fixture.sealed(t, fixture.header(1), []byte("the round survives"))
		answer := fixture.admitted(t, roundOne)
		require.NotNil(t, answer, "the session's cancellation ended a live run before the envelope arrived")
		require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind)

		select {
		case result := <-results:
			require.NoError(t, result.err, "Receive took the run's cancelled-context branch after the session ended")
			require.Equal(t, []byte("the round survives"), result.payload)
		case <-time.After(5 * time.Second):
			t.Fatal("Receive never returned the envelope delivered after the session ended")
		}
	})
}

// Receive must unblock when its attempt lease expires, without an extra timeout.
func TestReceiveEndsAtTheLeaseNotAFixedMinute(t *testing.T) {
	t.Parallel()

	// The lease is a timer on a clock the test does not control in real time: on a loaded
	// runner an elapsed-time bound is a guess. In the bubble the clock moves only when
	// everything waits, so Receive must end at exactly the lease.
	synctest.Test(t, func(t *testing.T) {
		fixture := newUnopenedFixture(t, storedAttempts{row: nil})
		// The lease's DURATION is measured from the fixture's own clock, the same
		// one settleLive and current() judge this deadline by -- so 50ms here
		// means 50ms of fixture.now, and time.AfterFunc still fires in real time
		// that many milliseconds after Open arms it.
		fixture.binding.ExpiresAtUnixMs = fixture.now.Add(50 * time.Millisecond).UnixMilli()
		fixture.open(t)

		started := time.Now()

		_, err := fixture.live.Receive(fixture.peer.signerID)

		elapsed := time.Since(started)

		require.ErrorIs(t, err, errorz.CeremonyAborted)
		require.Equal(t, 50*time.Millisecond, elapsed,
			"Receive did not end at the lease -- receiveDeadline or some other fixed bound is still governing it")
	})
}

// Renewing the lease must keep Receive alive beyond the original deadline.
//
// The envelope that ends Receive here is delivered AFTER the original 50ms
// term would have fired. If Extend had not moved the lease, the lease's own
// AfterFunc would already have cancelled ctx by the time the envelope
// arrives, and Receive would have returned an error well before this test
// ever calls admitted.
func TestExtendMovesTheLeaseForward(t *testing.T) {
	t.Parallel()

	// On the wall clock the 50 ms lease can lapse before Extend is even called when the
	// runner stalls between Open and Extend. On the bubble's clock no time passes there.
	synctest.Test(t, func(t *testing.T) {
		fixture := newUnopenedFixture(t, storedAttempts{row: nil})
		fixture.binding.ExpiresAtUnixMs = fixture.now.Add(50 * time.Millisecond).UnixMilli()
		fixture.open(t)

		fixture.relay.Extend(fixture.binding.AttemptID, fixture.now.Add(500*time.Millisecond).UnixMilli())

		type received struct {
			payload []byte
			err     error
		}

		results := make(chan received, 1)
		go func() {
			payload, err := fixture.live.Receive(fixture.peer.signerID)
			results <- received{payload: payload, err: err}
		}()

		// Past the ORIGINAL 50ms term, well inside the extended 500ms one.
		time.Sleep(200 * time.Millisecond)

		round := fixture.sealed(t, fixture.header(1), []byte("delivered past the original term"))
		answer := fixture.admitted(t, round)
		require.NotNil(t, answer, "the extension did not keep the attempt open past its original term")

		select {
		case result := <-results:
			require.NoError(t, result.err, "Receive ended at the original term instead of the extended one")
			require.Equal(t, []byte("delivered past the original term"), result.payload)
		case <-time.After(5 * time.Second):
			t.Fatal("Receive never returned the envelope delivered after the original term")
		}
	})
}

// Earlier deadlines must neither shorten nor extend an existing lease.
// Start timing before Open arms the timer so setup latency is measured equally
// for the original and incorrectly shortened deadline.
func TestExtendIgnoresAnEarlierDeadline(t *testing.T) {
	t.Parallel()

	// The lease fires at exactly its own term on the bubble's clock, so the two bounds a
	// wall clock needs (not sooner than 30 ms, not later than a second) become one equality.
	synctest.Test(t, func(t *testing.T) {
		fixture := newUnopenedFixture(t, storedAttempts{row: nil})
		fixture.binding.ExpiresAtUnixMs = fixture.now.Add(50 * time.Millisecond).UnixMilli()

		started := time.Now()
		fixture.open(t)

		fixture.relay.Extend(fixture.binding.AttemptID, fixture.now.Add(-400*time.Millisecond).UnixMilli())

		_, err := fixture.live.Receive(fixture.peer.signerID)

		elapsed := time.Since(started)

		require.ErrorIs(t, err, errorz.CeremonyAborted)
		// Dropping extend's comparison entirely feeds Reset a negative duration,
		// which fires at once: the lease would end at zero, not at its own term.
		require.Equal(t, 50*time.Millisecond, elapsed,
			"an earlier Extend moved the lease off its own 50ms term")
	})
}

// Admission and Send must observe the renewed deadline, not the original binding.
// Advance the clock so an envelope actually arrives after the original deadline.
func TestExtendedLeaseAdmitsAnEnvelopePastTheOriginalDeadline(t *testing.T) {
	t.Parallel()

	// The fixture clock follows the wall clock here, so a stall between Extend and the
	// envelope's sealing could end the 60 ms lease before the property is reached. On the
	// bubble's clock only the test's own sleep moves it.
	synctest.Test(t, func(t *testing.T) {
		self, peer := newRelayParty(t), newRelayParty(t)

		wallStart := time.Now()
		fixtureStart := time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC)
		clock := func() time.Time { return fixtureStart.Add(time.Since(wallStart)) }

		relay := NewRelay(realEnvelopes{party: self}, storedAttempts{row: nil}, clock)

		binding := mpc.AttemptBinding{
			AttemptID:           ids.AttemptID(uuid.New()),
			AccountID:           ids.AccountID(uuid.New()),
			AccountManifestHash: hash32(0x00),
			KeyEpoch:            0,
			Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
			Kind:                account.AttemptKindDKG,
			ExpiresAtUnixMs:     clock().Add(60 * time.Millisecond).UnixMilli(),
		}
		roster := pairing.Roster{
			peer.signerID: {IdentityPublicKey: peer.public, EncryptionPublicKey: peer.encPublic},
		}

		opened, err := relay.Open(t.Context(), binding, roster, self.signerID)
		require.NoError(t, err)
		t.Cleanup(opened.Release)

		// Extend minutes past the original 60ms term, well before anything below
		// reads the clock again.
		relay.Extend(binding.AttemptID, clock().Add(time.Minute).UnixMilli())

		// Past the ORIGINAL term before this envelope is even sealed: its own
		// CreatedAtUnixMs is stamped from the clock right here, genuinely after
		// the term current() would have refused it against before this fix.
		time.Sleep(120 * time.Millisecond)

		header := envelope.Header{
			MessageID:           uuid.New(),
			AccountID:           binding.AccountID.UUID(),
			AccountManifestHash: binding.AccountManifestHash,
			KeyEpoch:            binding.KeyEpoch,
			AttemptID:           binding.AttemptID.UUID(),
			Suite:               binding.Suite,
			SenderSignerID:      peer.signerID.UUID(),
			RecipientSignerID:   self.signerID.UUID(),
			Round:               1,
			Sequence:            1,
			CreatedAtUnixMs:     clock().UnixMilli(),
			ExpiresAtUnixMs:     clock().Add(time.Second).UnixMilli(),
		}

		sealed, err := envelope.Seal(rand.Reader, header, peer.identity, self.encPublic,
			[]byte("delivered past the original term"))
		require.NoError(t, err)

		answered, err := relay.deliver(t.Context(), wireEnvelope(sealed))
		require.NoError(t, err)
		require.Equal(t, relayLive, answered.Path, "the answer did not come from the live attempt")
		require.NotNil(t, answered.Frame,
			"the extended attempt refused an envelope its own renewed deadline still covers")
		require.Equal(t, pairing.SignerFrameRelayAccepted, answered.Frame.Kind)

		payload, err := opened.Transport.Receive(peer.signerID)
		require.NoError(t, err)
		require.Equal(t, []byte("delivered past the original term"), payload)
	})
}
