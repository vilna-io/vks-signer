// Package sessiontest composes a signer's Hub session the way the entrypoint
// does, around a Hub double, so a test can drive the WHOLE transport as one
// piece: the supervisor, the fence, the handshake, the reader, the serialized
// writer, the two control strands and the MPC strand.
//
// It exists because every other harness in this repository stops at one of
// those seams. The relay plane's own tests attach a hand-made link, the
// session's tests answer from a double, and the ceremony proofs call the
// registry directly — so the composition production runs was, until this
// package, never run at all.
package sessiontest

import (
	"context"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/relayhubtest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// Hub is the Hub's own identity: the key a signer pins at pairing and the
// signature that authenticates every handshake under it.
type Hub struct {
	ID      ids.HubID
	Public  identity.PublicKey
	private identity.PrivateKey

	// Release is the Hub's own release and Support what it tells every
	// signer about the signer's release. NewHub sets a supported status; a
	// test about another status sets these on a Hub of its own, never on the
	// shared Pinned one.
	Release support.Release
	Support support.Status
}

// SupportedRelease is the release a Hub double runs and reports as the newest
// it knows.
//
//nolint:gochecknoglobals // a fixed value, the default of every Hub double.
var SupportedRelease = support.Release{Major: 1, Minor: 0, Patch: 0}

// NewHub mints a Hub identity.
func NewHub(t *testing.T) *Hub {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	return &Hub{
		ID: ids.HubID(uuid.New()), Public: public, private: private,
		Release: SupportedRelease,
		Support: support.Status{
			State: support.StateSupported, LatestRelease: SupportedRelease,
			SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
		},
	}
}

// Pinned is the ONE Hub identity a test process pins. A signer pins the Hub's
// key at pairing, so two signers talking to two different Hubs would not be
// one deployment -- every relay double a package builds is built around this
// one identity.
//
//nolint:gochecknoglobals // one Hub identity per process, mirrored by the one relay double each test builds.
var (
	pinnedOnce  sync.Once
	pinnedValue *Hub
)

// Pinned returns the process's Hub identity, minting it on first use.
func Pinned(t *testing.T) *Hub {
	t.Helper()

	pinnedOnce.Do(func() { pinnedValue = NewHub(t) })

	return pinnedValue
}

// Hello is the Hub's half of the handshake, signed and echoing the challenge
// the signer just sent — which is the freshness the signer's own verification
// rests on.
func (h *Hub) Hello(signerID ids.SignerID, challenge []byte) *pairing.HubHello {
	body, err := artifacts.NewHubHelloBody(
		h.private, h.ID.UUID(), signerID.UUID(), h.Public, challenge,
		// Real time, not the ceremony's fixed clock: the supervisor reads the
		// wall clock for freshness, and the two are independent.
		time.Now().UnixMilli(),
		h.Release, h.Support,
	)
	if err != nil {
		// A harness that cannot sign the Hub's half has nothing to test.
		panic(err)
	}

	return &pairing.HubHello{
		HubID:                h.ID,
		SignerID:             signerID,
		HubIdentityPublicKey: h.Public,
		Nonce:                body.Nonce,
		SentAtUnixMs:         body.SentAtUnixMs,
		ProtocolVersion:      body.ProtocolVersion,
		HubRelease:           body.HubRelease,
		Support:              body.Support,
		IdentitySignature:    body.IdentitySignature,
		// This Hub answers nothing about the name: the harnesses built on it
		// are about the session, and a name never gates one. The tests that
		// ARE about a name build their own hello.
		SignerName:       "",
		SignerNameStatus: pairing.SignerNameUnspecified,
	}
}

// Pairings is the durable singleton as the supervisor reads it: present from
// the start, and a fence that strictly increases on every connection.
type Pairings struct {
	hub *Hub

	mu         sync.Mutex
	generation int64
}

// NewPairings builds a repository already paired with hub.
func NewPairings(hub *Hub) *Pairings {
	return &Pairings{hub: hub, mu: sync.Mutex{}, generation: 1}
}

func (p *Pairings) Get(context.Context) (*pairing.HubPairing, bool, error) {
	snapshot := p.snapshot()

	return snapshot, snapshot != nil, nil
}

// AdvanceSessionGeneration follows the repository's rule: the greater of the
// stored generation plus one and now in Unix milliseconds.
func (p *Pairings) AdvanceSessionGeneration(
	_ context.Context, now time.Time,
) (*pairing.HubPairing, error) {
	p.mu.Lock()
	p.generation = max(p.generation+1, now.UnixMilli())
	p.mu.Unlock()

	return p.snapshot(), nil
}

func (p *Pairings) snapshot() *pairing.HubPairing {
	p.mu.Lock()
	defer p.mu.Unlock()

	//nolint:exhaustruct_v5 // the axes the fence and the handshake read.
	return &pairing.HubPairing{
		HubID:             p.hub.ID,
		IdentityPublicKey: p.hub.Public,
		Endpoint:          "hub.invalid:9443",
		SessionGeneration: p.generation,
	}
}

// Transactions is the transaction boundary the fence needs, with no database
// under it.
type Transactions struct{}

func (Transactions) Do(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

// Identity is one signer's session identity: who it is, and its signature over
// the canonical hello body. It signs nothing else.
type Identity struct {
	SignerID ids.SignerID
	Public   identity.PublicKey
	Private  identity.PrivateKey
}

func (i Identity) Metadata(context.Context) (domainsigner.Identity, error) {
	//nolint:exhaustruct_v5 // the two fields the handshake reads.
	return domainsigner.Identity{SignerID: i.SignerID, IdentityPublicKey: i.Public}, nil
}

func (i Identity) SignSessionHello(
	_ context.Context, value domainsigner.SessionHelloCanonical,
) ([]byte, error) {
	return identity.Sign(i.Private, canonical.DomainSignerHello, value) //nolint:wrapcheck // a double.
}

// Silent is the control plane for a test that drives no control announcement:
// it answers nothing, and reaching it at all would mean the Hub double sent
// something this harness does not model.
type Silent struct{}

func (Silent) Announce(
	context.Context, pairing.Control, pairing.Deadline,
) (*pairing.SignerFrame, error) {
	return nil, nil //nolint:nilnil // nothing committed to say.
}

// IdleAttachment is the relay attachment of a harness that retransmits nothing:
// it never comes due, and withdrawing it calls Withdrawn when the test sets one.
type IdleAttachment struct{ Withdrawn func() }

func (IdleAttachment) Retry() {}

func (IdleAttachment) Due() time.Duration { return time.Hour }

// Failed never delivers: an idle attachment has no attach pass to fail.
func (IdleAttachment) Failed() <-chan error { return nil }

func (a IdleAttachment) Withdraw() {
	if a.Withdrawn != nil {
		a.Withdrawn()
	}
}

// NoDrain is the worker-owned shutdown, for a harness whose worker owns no
// database.
type NoDrain struct{}

func (NoDrain) AbortNativeAttempts(context.Context) error       { return nil }
func (NoDrain) QuarantinePendingMaterial(context.Context) error { return nil }

// Settings is the settings singleton for a harness that is not about a name:
// it answers a fixed one and drops what the Hub says back.
//
// The name is non-empty because a paired signer always has one -- the API
// process refuses to pair before its manager names it -- so a harness that
// announced nothing would be exercising a state a deployment cannot reach.
type Settings struct{ Name string }

// NewSettings is the double every harness here uses.
func NewSettings() Settings { return Settings{Name: "harness-signer"} }

func (s Settings) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return &domainsettings.Settings{
		Name:          domainsettings.Name(s.Name),
		MaxAccounts:   domainsettings.DefaultMaxAccounts,
		HubName:       "",
		HubNameStatus: domainsettings.HubNameStatusUnknown,
		UpdatedAt:     time.Now(),
	}, true, nil
}

func (Settings) SetHubName(
	context.Context, string, domainsettings.HubNameStatus, time.Time,
) error {
	return nil
}

// Support is a support record that keeps nothing: the harnesses here prove
// the relay, not what the Hub said about this build's release.
type Support struct{}

func (Support) RecordAnswer(context.Context, ids.HubID, pairing.Announcement, pairing.SupportAnswer) error {
	return nil
}

func (Support) RecordPolicy(context.Context, ids.HubID, pairing.SupportPolicy) (pairing.PolicyRecord, error) {
	return pairing.PolicyRecordUnanswered, nil
}

// Dialer hands the supervisor the one channel this harness built for it.
type Dialer struct{ Stream announcementresponder.Stream }

func (d Dialer) Connect(context.Context, string) (announcementresponder.Stream, error) {
	return d.Stream, nil
}

// Config is the session configuration a harness runs under: normative where
// the architecture fixes a value, and generous where a test would otherwise
// race its own scheduler.
func Config() announcementresponder.Config {
	config := announcementresponder.NormativeConfig()
	config.HandshakeTimeout = handshakeBudget
	config.HeartbeatInterval = beatInterval
	// An hour, because nothing here is testing liveness: a ceremony that pauses
	// inside cb-mpc must not lose its session to this signer's own clock.
	config.HeartbeatTimeout = time.Hour
	config.BackoffInitial = reconnectFloor
	config.BackoffMax = reconnectCeiling
	// An hour, because no harness here is refused: a refusal it did not
	// expect would show up as a session that never comes back.
	config.HubRefusedRetry = time.Hour
	config.MPCQueueCapacity = inboundCapacity
	config.DrainTimeout = drainBudget

	return config
}

// The four durations a harness needs to differ on, named rather than spelled
// at the assignment: a test's session must connect quickly, retry quickly and
// stop quickly, and none of the three is a value the architecture fixes.
const (
	handshakeBudget  = 10 * time.Second
	beatInterval     = 50 * time.Millisecond
	reconnectFloor   = 10 * time.Millisecond
	reconnectCeiling = 50 * time.Millisecond
	drainBudget      = 5 * time.Second
)

// inboundCapacity bounds one signer's inbound lane. The Hub double redelivers
// on its own tick, so a full lane costs a retry rather than a message.
const inboundCapacity = 512

// Channel is one signer's end of the Hub relay as a announcementresponder.Stream.
//
// Outbound: the handshake and the heartbeat are answered by the Hub double
// itself; everything else — envelopes, acknowledgements, refusals — is handed
// to the relay double exactly as the signer wrote it.
//
// Inbound: whatever the relay double delivers to this signer, pushed as the
// frame the wire would carry.
type Channel struct {
	hub   *Hub
	relay *relayhubtest.Hub
	self  ids.SignerID

	inbound   chan pairing.HubFrame
	done      chan struct{}
	closeOnce sync.Once
}

// NewChannel builds one signer's channel and enrols it with the relay double,
// so the double delivers to this signer by pushing frames at its session.
func NewChannel(
	hub *Hub,
	relay *relayhubtest.Hub,
	self ids.SignerID,
	identityKey identity.PublicKey,
	encryptionKey []byte,
) *Channel {
	channel := &Channel{
		hub: hub, relay: relay, self: self,
		inbound: make(chan pairing.HubFrame, inboundCapacity),
		done:    make(chan struct{}), closeOnce: sync.Once{},
	}

	relay.Enrol(self, injector{channel: channel}, identityKey, encryptionKey)

	return channel
}

// Send answers or forwards one frame the session wrote.
//
//nolint:exhaustive // the default arm is every frame the relay double takes verbatim.
func (c *Channel) Send(frame pairing.SignerFrame) error {
	switch frame.Kind {
	case pairing.SignerFrameHello:
		c.push(helloFrame(c.hub.Hello(frame.Hello.SignerID, frame.Hello.HubNonce)))
	case pairing.SignerFrameHeartbeat:
		// Echoed under the session's own generation, which is what keeps the
		// signer's liveness clock from ending a healthy session.
		c.push(beatFrame(frame.Heartbeat))
	default:
		c.relay.Link(c.self).Send(frame)
	}

	return nil
}

func (c *Channel) Recv() (pairing.HubFrame, error) {
	select {
	case frame := <-c.inbound:
		return frame, nil
	case <-c.done:
		return pairing.HubFrame{}, io.EOF
	}
}

func (c *Channel) Close() error {
	c.closeOnce.Do(func() { close(c.done) })

	return nil
}

// ResolveSigners is the directory, ungated, exactly as the Hub answers it.
func (c *Channel) ResolveSigners(
	ctx context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	return c.relay.ResolveSigners(ctx, signerIDs) //nolint:wrapcheck // a test double.
}

// Announce pushes one control announcement at the signer, exactly as the Hub
// does: through the wire, into the reader, onto the control lane.
func (c *Channel) Announce(control pairing.Control) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	c.push(pairing.HubFrame{Kind: pairing.HubFrameControl, Control: &control})
}

// Deliver pushes one relay envelope at the signer without going through the
// relay double's own spool, which is what a test that wants ONE delivery — and
// no redelivery behind it — needs.
func (c *Channel) Deliver(value pairing.Envelope) {
	c.push(envelopeFrame(value))
}

// push offers one frame to the session, dropping it when the lane is full.
// The Hub double redelivers whatever it has not seen acknowledged, so a drop
// costs a tick rather than a message — the same trade the real ingress makes.
func (c *Channel) push(frame pairing.HubFrame) {
	select {
	case c.inbound <- frame:
	case <-c.done:
	default:
	}
}

// injector is the relay double's view of a signer that runs a real session:
// there is no answer to return inline, because the answer comes back as a
// frame the session's own writer sends.
type injector struct{ channel *Channel }

func (i injector) Deliver(_ context.Context, value pairing.Envelope) (*pairing.SignerFrame, error) {
	i.channel.push(envelopeFrame(value))

	return nil, nil //nolint:nilnil // the answer travels the wire, not this return.
}

func (i injector) Stored(_ context.Context, receipt pairing.RelayReceipt) error {
	i.channel.push(storedFrame(receipt))

	return nil
}

func helloFrame(hello *pairing.HubHello) pairing.HubFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return pairing.HubFrame{Kind: pairing.HubFrameHello, Hello: hello}
}

func beatFrame(beat *pairing.Heartbeat) pairing.HubFrame {
	//nolint:exhaustruct_v5 // as above.
	return pairing.HubFrame{Kind: pairing.HubFrameHeartbeat, Heartbeat: &pairing.Heartbeat{
		SignerID: beat.SignerID, SessionGeneration: beat.SessionGeneration,
		SentAtUnixMs: time.Now().UnixMilli(),
	}}
}

func envelopeFrame(value pairing.Envelope) pairing.HubFrame {
	//nolint:exhaustruct_v5 // as above.
	return pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &value}
}

func storedFrame(receipt pairing.RelayReceipt) pairing.HubFrame {
	//nolint:exhaustruct_v5 // as above.
	return pairing.HubFrame{Kind: pairing.HubFrameRelayStored, RelayStored: &receipt}
}
