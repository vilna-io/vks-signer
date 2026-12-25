package announcementresponder

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gokern/taskgroup"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// session is one established Hub connection and everything scoped to it: the
// stream, the two bounded queues, the outbound lane and the liveness clock.
// Nothing here survives a reconnect, which is the point — a session's lifetime
// starts and ends independently of the process.
type session struct {
	stream   Stream
	config   Config
	control  *controlQueue
	mpc      *mpcQueue
	outbound chan outbound
	signerID ids.SignerID

	// The two reaction ports a session calls. Of the supervisor's
	// dependencies a session holds these, the settings and the configuration;
	// the ones it does not hold are the point: a session cannot advance the
	// durable fence it was opened under, cannot dial a second stream, and
	// cannot record what the Hub said about this build.
	controlReactions ControlReactions
	mpcReactions     MPCReactions
	// vaultSessions is the vault plane this session publishes itself to, or
	// nil when none is composed.
	vaultSessions VaultSessions
	// backupSessions is the backup plane this session's backup strand
	// attaches to, or nil when none is composed; backup is the session's
	// backup lane. backupAnnounced is whether this session's hello announced
	// share backups: until it did, no backup strand runs and every backup
	// frame is dropped without a word, before it takes a place in the lane.
	// restoreAnnounced is whether it announced share restore: until it did,
	// the hub's aborts of attempts go to the relay lane alone and every
	// restore frame is dropped without a word (takesRestores).
	backupSessions   BackupSessions
	backup           *backupQueue
	backupAnnounced  bool
	restoreAnnounced bool

	// generation is the durable fence this session was opened under. The Hub
	// echoes it on every heartbeat, and a beat naming another one says this
	// stream is no longer the authoritative session.
	generation uint64

	// settings is the manager-owned singleton, and announcedName is the name
	// THIS session's hello carried. The pair is what makes a rename reach a
	// live session: the writer's tick re-reads the row and compares, because
	// the database is the only channel the two processes share.
	//
	// announcedName is fixed for the session's whole life on purpose. It is
	// not "the current name" -- it is the name the Hub was told, which is the
	// only thing a comparison against the row can be about.
	settings      SettingsRepository
	announcedName string

	// lastInbound stores the last received frame's Unix nanoseconds. The reader
	// updates it; the writer's existing ticker enforces the heartbeat deadline.
	lastInbound atomic.Int64

	// admission is the generation this session admits work under: sessionOpen
	// while it takes frames, and zero once the shutdown sequence has withdrawn
	// admission. The withdrawal is the FOURTH step of that sequence — readiness,
	// cancel, bounded close, leased withdrawal, then the worker drains — because
	// it takes the send lease and only a closed stream frees a send that is
	// holding it (Supervisor.drainSequence). A frame that arrives afterwards is
	// neither queued nor acknowledged, which leaves it due on the Hub for the
	// next process.
	//
	// It is a generation rather than a flag because it is also carried BY the
	// frames this session produces: an acknowledgement is stamped with the
	// admission it was earned under and the writer refuses a stamp that is no
	// longer current, which is what makes withdrawal and the promise that
	// acknowledgement makes one decision instead of two.
	admission atomic.Uint64

	// envelopeRefusals and controlRefusals count the frames this session could
	// not decode, so the log line each one produces can be throttled: it is a
	// line an untrusted peer can ask for as fast as the socket allows.
	//
	// They are two counters rather than one because they answer for two
	// planes: a Hub flooding malformed envelopes would otherwise spend the
	// whole session budget and silence the FIRST malformed control
	// announcement, which is the line an operator most needs.
	envelopeRefusals atomic.Int64
	controlRefusals  atomic.Int64
	// unknownFrames counts the frames this session did not recognise, for the
	// same throttle, on a plane of its own.
	unknownFrames atomic.Int64
	// ignoredErrors counts the protocol errors this session does not act on,
	// for the same throttle, on a plane of its own.
	ignoredErrors atomic.Int64
	// backupDrops counts the backup frames the lane dropped -- full, already
	// handling the round, or outside the contract -- and backupRefusals the
	// ones refused or failed at their stage, for the same throttle, each on a
	// plane of its own: a hub flooding the lane must not silence the first
	// refusal of a round.
	backupDrops    atomic.Int64
	backupRefusals atomic.Int64
	// restoreRefusals counts the transfer frames -- try aborts and restore
	// frames -- refused, failed or over a budget at their stage, on a plane
	// of their own: a flood of them must not silence the first refusal of a
	// round, nor the reverse. inventoryRefusals counts the inventory
	// requests left unlisted or failed at their stage the same way: a hub
	// asks for lists in bulk, so a flood of them must silence neither.
	restoreRefusals   atomic.Int64
	inventoryRefusals atomic.Int64
	// controlOverloads counts the controls answered with overload because
	// the control lane was full, and relaySaturations the relay frames the
	// relay lane could not take, for the same throttle, each on a plane of
	// its own: either lane fills as fast as a hub sends.
	controlOverloads atomic.Int64
	relaySaturations atomic.Int64

	// refusals is the session-scope refusalMemory: a reconnect forgets it,
	// which costs one re-run per control per session and no more.
	refusals refusalMemory

	// sendLease holds one token: whoever has it may send, and whoever has it
	// may withdraw admission. It is a channel rather than a sync.Mutex because
	// the shutdown must be able to stop waiting for it (refuseAdmission).
	sendLease chan struct{}

	cancel context.CancelFunc
	clock  func() time.Time

	// runner is where a control reaction's native call actually runs:
	// process-owned, shared by every session the
	// supervisor ever serves rather than held per session, which is what
	// lets a run this session submitted keep going after this session itself
	// has ended. announce (strands.go) submits to it and returns the instant
	// EITHER the result arrives OR this session's own context ends — never
	// waits on the run itself.
	runner *ceremonyRunner

	// paced is the vault plane's attach pass handing frames to the writer one
	// at a time. It is unbuffered and apart from outbound, so the pass waits
	// on the writer itself and never takes the room the workers' frames need.
	paced chan outbound

	// attached carries the relay attachment the MPC strand published to the
	// retry strand, which drives its later passes. It holds the one hand-over.
	attached chan workersannouncementresponder.Attachment
}

// sessionOpen is the admission generation a session runs under. There is
// exactly one per session and it only ever falls to zero: a session that
// stopped admitting never starts again, because the next one is a new session
// with a new durable fence.
const sessionOpen uint64 = 1

// refuseAdmission withdraws admission UNDER THE SEND LEASE, so no frame can be
// between its admission check and its send while this runs. It reports whether
// it got the fence.
//
// It is the second half of a fence whose first half is the shutdown ORDER
// (Supervisor.drainSequence): the stream is cancelled and closed BEFORE this
// is called, so a send held in flow control has already returned with an error
// and the lease it holds is free. Taking the lease first and closing after
// would be the deadlock this ordering exists to avoid — a peer that stopped
// reading would hold process exit open for as long as it liked.
//
// THE FENCE HAS ONE RESIDUAL, and this is it. When the deadline
// passes — a send that has not returned for a whole drain budget after the
// stream was cancelled and closed — admission is withdrawn anyway, without the
// lease. That is strictly better than not withdrawing: the only frame that can
// still escape is the ONE already inside that send, while every frame queued
// behind it is refused from this moment on; leaving admission up would let all
// of them through. It is bounded because it costs at most one frame, it is
// announced because the caller is told and the log says why, and it is the
// only path here that does not hold the lease.
//
// A CANCELLED context is different and writes nothing: the caller abandoned
// the shutdown before the fence could be taken, so there is no withdrawal to
// make on its behalf.
func (s *session) refuseAdmission(ctx context.Context) bool {
	select {
	case s.sendLease <- struct{}{}:
		s.admission.Store(0)
		<-s.sendLease

		return true

	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			log.Warn().Uint64("session_generation", s.generation).
				Msg("the shutdown was abandoned before admission could be withdrawn under the send lease")

			return false
		}

		log.Warn().Dur("budget", s.config.DrainTimeout).
			Uint64("session_generation", s.generation).
			Msg("a send did not return within the drain deadline after cancel and close; " +
				"withdrawing admission without the send lease")

		s.admission.Store(0)

		return false
	}
}

// deliverUnderLease is the writer's send path, and the two steps of it are one
// operation: nothing can withdraw admission between the check and the send,
// because withdrawal takes this same lease.
//
// An acknowledgement refused here is left due on the Hub, which redelivers it
// to whichever process takes over. Every other frame states a fact the
// shutdown does not make untrue and is written regardless.
func (s *session) deliverUnderLease(item outbound) error {
	s.sendLease <- struct{}{}
	defer func() { <-s.sendLease }()

	if !s.stillAdmitted(item) {
		log.Warn().Str("frame", item.frame.Kind.String()).
			Msg("admission was withdrawn before this frame reached the Hub, leaving it due there")

		return nil
	}

	return s.stream.Send(item.frame) //nolint:wrapcheck // the writer classifies it; a wrap here would hide io.EOF.
}

// admits reports whether this session still takes new work.
func (s *session) admits() bool { return s.admission.Load() != 0 }

// outbound is one frame on its way to the writer, together with the admission
// generation it was produced under.
type outbound struct {
	frame     pairing.SignerFrame
	admission uint64
}

// runSession fences, dials, shakes hands and runs the session's own
// task group. settled reports whether the session, once connected, lasted at
// least one heartbeat interval, which is what resets the reconnect backoff. A
// session that never connected must not reset it, and neither may one that
// ended at once: a Hub that accepts every hello and closes the stream would
// otherwise have this signer reconnecting at the first step forever.
func (s *Supervisor) runSession(ctx context.Context, pinned *pairing.HubPairing) (bool, error) {
	s.status.set(StatusConnecting)

	fenced, err := s.fence(ctx, pinned)
	if err != nil {
		return false, err
	}

	metadata, err := s.deps.Identity.Metadata(ctx)
	if err != nil {
		// Local identity that cannot be read is a local invariant failure,
		// not a connection problem: reconnecting cannot fix it and would
		// spin forever.
		return false, terminalWrap(werr.Wrapf(err, "reading this signer's identity"))
	}

	announced, err := s.readAnnouncedName(ctx)
	if err != nil {
		return false, err
	}

	// Let the shutdown sequence own session cancellation. Inheriting run
	// cancellation would race stream closure against ordered withdrawal.
	sessionContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()

	// Published before the dial, not after the handshake: everything from
	// here to an established session is a wait the shutdown sequence has to
	// be able to end. Without it a stop that arrived while the channel was
	// still connecting would wait out the dial bound instead of returning.
	s.holdCancel(cancel)
	defer s.releaseCancel()

	stream, err := s.deps.Dialer.Connect(sessionContext, fenced.Endpoint)
	if err != nil {
		return false, werr.Wrapf(err, "connecting to the Hub relay")
	}

	defer func() { _ = stream.Close() }()

	err = s.handshake(sessionContext, stream, fenced, metadata, announced)
	if err != nil {
		return false, err
	}

	s.status.set(StatusConnected)

	connected := s.clock()
	err = s.serve(sessionContext, cancel, stream, fenced, metadata, announced)
	settled := s.clock().Sub(connected) >= s.deps.Config.HeartbeatInterval

	return settled, err
}

// readAnnouncedName reads the name this session's hello will carry. The name
// itself becomes session.announcedName once the handshake is past; the verb is
// what keeps the two apart.
//
// A row that is not there yet is an empty name rather than a failure: absence
// is the never-named state, and the API process refuses to pair an unnamed
// signer, so a paired one has a row. A row that cannot be READ is a different
// thing and ends the attempt as an ordinary connection failure -- this signer
// reconnects and reads again, exactly as it does when the pairing row is
// briefly unreadable. Announcing an empty name instead would state something
// about the manager's intent that a failed read does not support, and the Hub
// would read that as "nothing to say" and keep a name that may be stale.
func (s *Supervisor) readAnnouncedName(ctx context.Context) (string, error) {
	settings, found, err := s.deps.Settings.Get(ctx)
	if err != nil {
		return "", werr.Wrapf(err, "reading this signer's settings")
	}

	if !found {
		return "", nil
	}

	return string(settings.Name), nil
}

// fence advances the durable session generation before the connection exists,
// so the value the hello signs is already persisted.
// A generation that did not strictly increase is a violated persisted
// invariant: the fence is the only thing that preempts an older stream, and a
// fence that stands still cannot.
func (s *Supervisor) fence(ctx context.Context, pinned *pairing.HubPairing) (*pairing.HubPairing, error) {
	var fenced *pairing.HubPairing

	err := s.deps.Transactions.Do(ctx, func(txContext context.Context) error {
		advanced, advanceErr := s.deps.Pairings.AdvanceSessionGeneration(txContext, s.clock())
		if advanceErr != nil {
			return werr.Wrapf(advanceErr, "incrementing the persisted session generation")
		}

		fenced = advanced

		return nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "advancing the session generation")
	}

	if fenced == nil || fenced.SessionGeneration <= pinned.SessionGeneration {
		return nil, terminal("the session generation did not advance past %d", pinned.SessionGeneration)
	}

	return fenced, nil
}

// handshake sends this signer's signed hello and validates the Hub's.
//
// The signer speaks first, and it speaks a CHALLENGE. The relay contract gives
// SignerHello a hub_nonce field and HubHello a nonce field; this signer fills
// the first with fresh random bytes and requires the second to echo them
// byte-for-byte. Because HubHelloBody signs the nonce, that echo is what makes
// the Hub's signature fresh: without it, any HubHello ever captured from this
// signer's identity would authenticate every future handshake, since every
// other field the body binds — hub id, signer id, hub key, version — is
// constant across connections.
//
// The signer's own hello needs no nonce from the Hub for the same job: its
// freshness is the durable session generation, which strictly increases and
// which the Hub fences on, so a replayed SignerHello carries a generation the
// Hub has already seen.
//
// Every refusal of the Hub's hello below fails closed: nothing it says is
// trusted or recorded, and the attempt ends. None of them ends the process --
// an invalid signed handshake, a pinned identity that does not match, an
// unsupported protocol version or a hello this signer cannot read all end
// the attempt (errHubHelloFailed), logged at Error, and the worker connects
// again at the ordinary backoff. The management API keeps serving, and a Hub
// that is fixed or replaced is picked up without a restart. Only local
// invariants -- the fence, the identity read, the signing -- end the process.
//
// The Hub's own refusal of THIS signer's hello never ends the process either
// (refuse, support.go): one that verifies ends the attempt as refused, and one
// that does not is an ordinary failed attempt. Any other frame in place of the
// hello -- a protocol error, whatever its code, or a frame this build does not
// recognise -- ends the attempt the same way: until the handshake completes,
// nothing else is a valid answer, and the UNSUPPORTED_MESSAGE answer belongs
// to an established session.
func (s *Supervisor) handshake(
	ctx context.Context,
	stream Stream,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	announced string,
) error {
	// ONE bound over the whole exchange, not one per direction: the phase this
	// signer is unreachable for is send plus receive, and that is the number
	// HandshakeTimeout names.
	bounded, release := context.WithTimeout(ctx, s.deps.Config.HandshakeTimeout)
	defer release()

	challenge, err := freshChallenge()
	if err != nil {
		return terminalWrap(err)
	}

	hello, err := s.signHello(bounded, pinned, metadata, challenge, announced)
	if err != nil {
		return err
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	err = sendWithin(bounded, stream,
		pairing.SignerFrame{Kind: pairing.SignerFrameHello, Hello: hello},
		s.deps.Config.HandshakeTimeout)
	if err != nil {
		return werr.Wrapf(err, "sending the signer hello")
	}

	frame, err := recvWithin(bounded, stream, s.deps.Config.HandshakeTimeout)
	if err != nil {
		return helloReadFailure(frame, err)
	}

	if frame.Kind == pairing.HubFrameUpdateRequired {
		return s.refuse(ctx, frame, pinned, metadata, challenge)
	}

	if frame.Kind != pairing.HubFrameHello {
		return unansweredHello(frame)
	}

	err = verifyHubHello(frame, pinned, metadata, challenge, s.clock())
	if err != nil {
		return err
	}

	// Only now, and in this order. What the Hub says about a name and about
	// this build's release is data an authenticated peer reported; reading it
	// before the body verified would let anything that can open a socket
	// write a row. Both are recorded before the session serves, so the API
	// never shows an earlier answer beside a session this one replaced. The
	// policy fetch starts after the answer is recorded, so the policy finds
	// the record it is stored beside, and runs off the session path. Each
	// record has a bound of its own (answerRecordBound) rather than what is
	// left of the handshake's: a slow exchange must not leave the record no
	// time at all. The two writes run one after the other, so a slow database
	// delays the session start by up to twice that bound.
	s.recordHubName(ctx, *frame.Hello)
	s.recordAdmission(ctx, pinned.HubID, *frame.Hello)
	s.fetchPolicy(ctx, pinned)

	return nil
}

// recordHubName stores an authenticated peer's name verdict. Failure is logged
// without ending the session; the next hello can supply it again. The write
// runs under answerRecordBound because the shared settings row can be locked
// by an API request, and this write must not make the connect phase unbounded.
func (s *Supervisor) recordHubName(ctx context.Context, hello pairing.HubHello) {
	ctx, cancel := context.WithTimeout(ctx, answerRecordBound)
	defer cancel()

	name, status := usableHubAnswer(hello)

	err := s.deps.Settings.SetHubName(ctx, name, status, s.clock())
	if err != nil {
		log.Warn().Err(err).Str("hub_name_status", hello.SignerNameStatus.String()).
			Msg("recording the Hub's answer about this signer's name failed; the next hello will answer again")
	}
}

// usableHubAnswer validates untrusted display data through ParseName.
// Store its normalized result, not the original input: validation trims spaces,
// so storing raw input would allow unbounded padding despite the name limit.
// Invalid names become UNKNOWN without ending the session; logs omit their bytes.
// An empty CONFLICT remains meaningful, but empty ACCEPTED cannot identify a name.
func usableHubAnswer(hello pairing.HubHello) (string, domainsettings.HubNameStatus) {
	status := hubNameStatus(hello.SignerNameStatus)

	if hello.SignerName == "" {
		// A conflict can leave the signer unnamed; acceptance must name a value.
		if status == domainsettings.HubNameStatusConflict {
			return "", domainsettings.HubNameStatusConflict
		}

		if status != domainsettings.HubNameStatusUnknown {
			log.Warn().Str("hub_name_status", hello.SignerNameStatus.String()).
				Msg("the Hub answered ACCEPTED with no name; recording that nothing is known")
		}

		return "", domainsettings.HubNameStatusUnknown
	}

	parsed, err := domainsettings.ParseName(hello.SignerName)
	if err != nil {
		log.Warn().Err(err).Int("name_length_bytes", len(hello.SignerName)).
			Str("hub_name_status", hello.SignerNameStatus.String()).
			Msg("the Hub answered a name this signer will not store; recording that nothing is known")

		return "", domainsettings.HubNameStatusUnknown
	}

	return string(parsed), status
}

// hubNameStatus maps the wire's verdict onto the stored one. An answer this
// build has no name for is stored as UNKNOWN, which is what it means: a Hub
// speaking a later contract said something about the name that this signer
// cannot interpret, and nothing here decides anything on it.
func hubNameStatus(status pairing.SignerNameStatus) domainsettings.HubNameStatus {
	switch status {
	case pairing.SignerNameAccepted:
		return domainsettings.HubNameStatusAccepted
	case pairing.SignerNameConflict:
		return domainsettings.HubNameStatusConflict
	case pairing.SignerNameUnspecified:
		return domainsettings.HubNameStatusUnknown
	}

	// The closed set is covered above; this is the answer a LATER contract
	// could bring, and it is the same one: nothing is known about the name.
	return domainsettings.HubNameStatusUnknown
}

// challengeBytes is the width of the freshness challenge this signer sends.
// Thirty-two bytes is the width every other nonce in this protocol family uses
// and leaves no useful birthday margin over a signer's lifetime.
const challengeBytes = 32

// helloSkew is how far the Hub's own clock may sit from this signer's before
// its hello is refused as stale.
//
// It is a constant rather than configuration, and it is deliberately generous:
// the value bounds REPLAY WINDOW, not correctness, and the echo of this
// signer's challenge is what actually establishes freshness. A minute is wide
// enough that two machines with ordinary NTP drift never fail a handshake, and
// narrow enough that a captured hello is useless long before anyone could use
// it. Nothing else in this repository had a skew constant to reuse.
const helloSkew = time.Minute

func freshChallenge() ([]byte, error) {
	challenge := make([]byte, challengeBytes)

	_, err := rand.Read(challenge)
	if err != nil {
		return nil, werr.Wrapf(err, "drawing a handshake challenge")
	}

	return challenge, nil
}

// signHello builds the canonical hello body and has the identity custodian
// sign it. The private key never reaches this package.
// announced is NOT part of what is signed, and the two lines that put it on
// the returned frame are deliberately after the signature: the
// name is a label the manager may change at any moment, and a signed body that
// carried it would make every rename a new canonical artifact.
func (s *Supervisor) signHello(
	ctx context.Context,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	challenge []byte,
	announced string,
) (*pairing.SignerHello, error) {
	announcement := s.deps.Announcement

	body := artifacts.SignerHelloBody{
		Version:           artifacts.SignerHelloBodyVersion,
		ProtocolVersion:   protocol.SignerProtocolV2,
		SignerID:          metadata.SignerID.UUID(),
		HubID:             pinned.HubID.UUID(),
		HubNonce:          challenge,
		SessionGeneration: generationOf(pinned),
		SentAtUnixMs:      s.clock().UnixMilli(),
		Release:           announcement.Release,
		Capabilities:      slices.Clone(announcement.Capabilities),
		IdentitySignature: nil,
	}

	// The key is behind the custodian, so the body is filled in here rather
	// than by the constructor, and checked the way the constructor would
	// check it before anything is signed. A release or capability list it
	// refuses is a build this process cannot announce, which no reconnect
	// repairs.
	err := body.Validate()
	if err != nil {
		return nil, terminalWrap(werr.Wrapf(err, "building the signer hello"))
	}

	signature, err := s.deps.Identity.SignSessionHello(
		ctx, domainsigner.SessionHelloCanonical(body.Canonical()))
	if err != nil {
		return nil, terminalWrap(werr.Wrapf(err, "signing the signer hello"))
	}

	return &pairing.SignerHello{
		SignerID:          metadata.SignerID,
		HubID:             pinned.HubID,
		HubNonce:          body.HubNonce,
		SessionGeneration: body.SessionGeneration,
		SentAtUnixMs:      body.SentAtUnixMs,
		ProtocolVersion:   body.ProtocolVersion,
		Release:           body.Release,
		Capabilities:      body.Capabilities,
		IdentitySignature: signature,
		Name:              announced,
	}, nil
}

// verifyHubHello is the trust decision this whole handshake exists for.
//
// The comparisons come before the signature, and the signature is verified
// against values this signer already holds rather than the ones the frame
// carries: reconstructing the signed body from the sender's own claims would
// make the binding circular, so the Hub id, the identity key and the signer id
// below are the pinned ones and the wire's copies are only checked for
// agreement.
func verifyHubHello(
	frame pairing.HubFrame,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	challenge []byte,
	now time.Time,
) error {
	hello := frame.Hello

	switch {
	case hello.HubID != pinned.HubID:
		return helloFailed("hub hello names hub %s, this signer is paired with %s", hello.HubID, pinned.HubID)
	case !bytes.Equal(hello.HubIdentityPublicKey, pinned.IdentityPublicKey):
		return helloFailed("hub hello carries an identity key this signer did not pin")
	case !protocol.SupportsSignerProtocol(hello.ProtocolVersion):
		return helloFailed("hub speaks signer protocol %d, this signer speaks %v",
			hello.ProtocolVersion, protocol.SignerProtocolVersions())
	case hello.SignerID != metadata.SignerID:
		return helloFailed("hub hello is addressed to signer %s, this signer is %s", hello.SignerID, metadata.SignerID)

	// The freshness pair. The echo is the load-bearing half: every other
	// field this body binds is constant across connections, so without it a
	// captured hello authenticates forever. The window is the cheap half,
	// and it is checked separately so a stale hello is named as stale
	// rather than reported as a signature failure.
	case !bytes.Equal(hello.Nonce, challenge):
		return helloFailed("hub hello does not echo this session's challenge")
	case absSkew(now.UnixMilli(), hello.SentAtUnixMs) > helloSkew:
		return helloFailed("hub hello was sent outside the %s freshness window", helloSkew)
	}

	// The Hub's release and its support status come from the frame: they
	// are what the Hub says, and the signature below is what makes them its
	// words. Their wire form is checked first, so a malformed status is named
	// as malformed rather than reported as a signature failure.
	err := validHubSupport(hello.HubRelease, hello.Support)
	if err != nil {
		return werr.Wrapf(errors.Join(errHubHelloFailed, err), "validating the hub hello")
	}

	// The signature covers the values exactly as received, a state this
	// build does not name included: HubHelloBody.Validate is not called,
	// because it refuses such a state, and the schema only grows.
	body := artifacts.HubHelloBody{
		Version:              artifacts.HubHelloBodyVersion,
		ProtocolVersion:      hello.ProtocolVersion,
		HubID:                pinned.HubID.UUID(),
		SignerID:             metadata.SignerID.UUID(),
		HubIdentityPublicKey: identity.PublicKey(pinned.IdentityPublicKey),
		Nonce:                hello.Nonce,
		SentAtUnixMs:         hello.SentAtUnixMs,
		HubRelease:           hello.HubRelease,
		Support:              hello.Support,
		IdentitySignature:    hello.IdentitySignature,
	}

	err = body.Verify(identity.PublicKey(pinned.IdentityPublicKey))
	if err != nil {
		return werr.Wrapf(errors.Join(errHubHelloFailed, err), "verifying the hub hello")
	}

	return nil
}

// helloReadFailure classifies a read that failed in place of the Hub's hello.
// A frame the contract refuses -- a hello this signer could not read, a frame
// of any other class whose payload breaks the contract, or a failed read of a
// frame of a kind this build does not know -- is named as the Hub's failure
// rather than left to read as a broken connection: the attempt ends all the
// same, but the line says why at Error.
func helloReadFailure(frame pairing.HubFrame, err error) error {
	if frame.Kind == pairing.HubFrameUnknown || refusedByContract(err) {
		return werr.Wrapf(errors.Join(errHubHelloFailed, err), "reading the hub hello")
	}

	return err
}

// errHubHelloFailed ends an attempt whose hello exchange failed on the Hub's
// side: a hello that does not verify, does not decode or is not this
// pairing's, or a protocol error saying the Hub will not serve this signer.
// It is never process-terminal; the supervisor logs it at Error, because a
// reconnect alone will not repair it.
var errHubHelloFailed = errors.New("the Hub's hello failed")

// helloFailed builds an errHubHelloFailed with the reason.
func helloFailed(format string, args ...any) error {
	return werr.Wrapf(errHubHelloFailed, format, args...)
}

// errHelloUnanswered ends an attempt whose hello the Hub answered with a
// frame other than its hello or its refusal. It is an ordinary failed attempt.
var errHelloUnanswered = errors.New("the Hub did not answer this signer's hello")

// unansweredHello names what came instead of the hello: the frame's kind, and
// for a protocol error its code's number, and nothing the Hub wrote. The two
// codes that say the Hub will not serve this signer at all carry a hint and
// are logged at Error; the attempt ends either way.
func unansweredHello(frame pairing.HubFrame) error {
	if frame.Kind != pairing.HubFrameError || frame.Error == nil {
		return werr.Wrapf(errHelloUnanswered, "the Hub sent a frame of kind %q in place of its hello", frame.Kind)
	}

	code := uint32(frame.Error.Code)

	switch frame.Error.Code { //nolint:exhaustive // only the two codes that refuse the signer outright carry a hint.
	case pairing.ErrorUnsupportedProtocol:
		return werr.Wrapf(errors.Join(errHelloUnanswered, errHubHelloFailed),
			"the Hub answered the hello with protocol error code %d: it does not speak this signer's protocol "+
				"version, so this release or the Hub needs an update", code)
	case pairing.ErrorIdentityMismatch:
		return werr.Wrapf(errors.Join(errHelloUnanswered, errHubHelloFailed),
			"the Hub answered the hello with protocol error code %d: it does not recognise this signer, "+
				"which is not enrolled with it or was removed from its catalogue", code)
	default:
		return werr.Wrapf(errHelloUnanswered, "the Hub sent protocol error code %d in place of its hello", code)
	}
}

// errSupportMalformed is the leaf of a support status that cannot be a valid
// wire value.
var errSupportMalformed = errors.New("the hub hello's support status is malformed")

// validHubSupport refuses only what cannot be a valid wire value: a release
// with a number above support.MaxReleaseNumber, and a reason or detail beyond
// its byte limit or not valid UTF-8. The state is not checked: one this build
// does not name, the zero value included, is read as unknown and recorded so.
// vks-core keeps these checks inside HubHelloBody.Validate, which refuses an
// unknown state as well, so the signer spells out the part it needs.
func validHubSupport(hubRelease support.Release, status support.Status) error {
	for _, release := range []support.Release{hubRelease, status.LatestRelease} {
		err := release.Validate()
		if err != nil {
			return werr.Wrapf(errors.Join(errSupportMalformed, err), "a release")
		}
	}

	switch {
	case len(status.Reason) > support.MaxReasonBytes:
		return werr.Wrapf(errSupportMalformed, "the reason is longer than %d bytes", support.MaxReasonBytes)
	case !utf8.ValidString(string(status.Reason)):
		return werr.Wrapf(errSupportMalformed, "the reason is not valid UTF-8")
	case len(status.Detail) > support.MaxDetailBytes:
		return werr.Wrapf(errSupportMalformed, "the detail is longer than %d bytes", support.MaxDetailBytes)
	case !utf8.ValidString(status.Detail):
		return werr.Wrapf(errSupportMalformed, "the detail is not valid UTF-8")
	}

	return nil
}

// absSkew is how far apart two wall-clock instants are, whichever is ahead.
func absSkew(left, right int64) time.Duration {
	delta := left - right
	if delta < 0 {
		delta = -delta
	}

	return time.Duration(delta) * time.Millisecond
}

// recvWithin reads one frame under a fixed bound, or until ctx ends.
//
// The read itself takes no context — the stream's Recv is the blocking call a
// gRPC stream gives — so both the bound and the cancellation are enforced by
// closing the stream, which is what unblocks it. The goroutine is joined
// before returning, so a timed-out handshake leaves nothing running behind it.
func recvWithin(ctx context.Context, stream Stream, bound time.Duration) (pairing.HubFrame, error) {
	type result struct {
		frame pairing.HubFrame
		err   error
	}

	received := make(chan result, 1)

	go func() {
		frame, err := stream.Recv()
		received <- result{frame: frame, err: err}
	}()

	timer := time.NewTimer(bound)
	defer timer.Stop()

	var cause error

	select {
	case got := <-received:
		return got.frame, got.err
	case <-timer.C:
		cause = context.DeadlineExceeded
	case <-ctx.Done():
		cause = ctx.Err()
	}

	_ = stream.Close()
	<-received

	return pairing.HubFrame{}, werr.Wrapf(cause, "waiting for the hub hello")
}

// sendWithin writes one frame under a fixed bound, or until ctx ends.
//
// It is recvWithin's mirror, and it exists for the same reason: gRPC's SendMsg
// blocks until flow control admits the message, so a Hub that completes the
// connection and then advertises a zero-sized window -- or a path that wedges
// after the connection is Ready -- parks this call forever. Left unbounded it
// parked the supervisor inside the handshake with readiness and liveness both
// up, no reconnect and no backoff, and recovery needed an operator.
//
// The write takes no context, exactly as the read does not, so both the bound
// and the cancellation are enforced by closing the stream -- which is what
// unblocks it. The goroutine is joined before returning, so a timed-out
// handshake leaves nothing running behind it.
func sendWithin(
	ctx context.Context, stream Stream, frame pairing.SignerFrame, bound time.Duration,
) error {
	sent := make(chan error, 1)

	go func() { sent <- stream.Send(frame) }()

	timer := time.NewTimer(bound)
	defer timer.Stop()

	var cause error

	select {
	case err := <-sent:
		return err
	case <-timer.C:
		cause = context.DeadlineExceeded
	case <-ctx.Done():
		cause = ctx.Err()
	}

	_ = stream.Close()
	//nolint:errcheck // Join the closed send; the admission timeout or cancellation remains the returned cause.
	<-sent

	return werr.Wrapf(cause, "waiting for the send to be admitted")
}

// errHubHelloRepeated is what a second hello mid-session reads as. It ends
// the session; the next attempt makes the trust decision afresh.
var errHubHelloRepeated = errors.New("the Hub sent a second hello inside an established session")

// errUpdateRequiredInSession is what a refusal inside an established session
// reads as. A refusal answers a hello and nothing else, so it is handled the
// way a second hello is.
var errUpdateRequiredInSession = errors.New("the Hub sent a refusal inside an established session")

// serve runs the session's own task group: one reader, one serialized writer,
// the control strands, one MPC strand, the relay retry strand and, when a
// vault plane is composed, the vault strand.
//
// The nested task group is deliberate. These tasks have a lifetime that starts and
// ends independently of the process, which is exactly what a reconnect is;
// process-lifetime tasks stay in the root task group. The COMPLETE inner result is
// what the supervisor classifies, which is why it is returned untouched: a
// recovered panic travels inside it, and turning it into a reconnect here
// would bury a bug behind a retry loop that looks like an unreachable Hub.
func (s *Supervisor) serve(
	ctx context.Context,
	cancel context.CancelFunc,
	stream Stream,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	announced string,
) error {
	sess := s.newSession(stream, cancel, pinned, metadata, announced)

	// Adoption can lose to a shutdown that already ran its interrupt. Losing
	// means the session must not start at all: nothing would ever close it.
	if !s.adopt(sess) {
		return nil
	}

	defer s.retire()

	inner := taskgroup.New()

	// The reader is the one task that cannot be stopped by cancelling a
	// context: it is blocked inside a stream read. Closing the stream is what
	// unblocks it, and the interrupt is where that belongs.
	inner.Add(taskgroup.NewTask(sess.readLoop).Interrupt(func(error) { _ = stream.Close() }))
	inner.AddFunc(sess.writeLoop)

	for range s.deps.Config.ControlConcurrency {
		inner.AddFunc(sess.controlStrand)
	}

	inner.AddFunc(sess.mpcStrand)
	inner.AddFunc(sess.retryStrand)

	if sess.vaultSessions != nil {
		inner.AddFunc(sess.vaultStrand)
	}

	if sess.takesBackups() {
		inner.AddFunc(sess.backupStrand)
	}

	err := inner.Run(ctx)
	if err != nil {
		return werr.Wrapf(err, "running the Hub session")
	}

	return nil
}

func (s *Supervisor) newSession(
	stream Stream,
	cancel context.CancelFunc,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	announced string,
) *session {
	sess := &session{
		stream:            stream,
		config:            s.deps.Config,
		control:           newControlQueue(s.deps.Config.ControlQueueCapacity),
		mpc:               newMPCQueue(s.deps.Config.MPCQueueCapacity),
		outbound:          make(chan outbound, s.deps.Config.ControlQueueCapacity),
		signerID:          metadata.SignerID,
		controlReactions:  s.deps.Control,
		mpcReactions:      s.deps.MPC,
		vaultSessions:     s.deps.Vault,
		backupSessions:    s.deps.Backup,
		backup:            newBackupQueue(s.deps.Config.BackupQueueCapacity),
		backupAnnounced:   s.deps.Announcement.AnnouncesShareBackups(),
		restoreAnnounced:  s.deps.Announcement.AnnouncesShareRestore(),
		generation:        generationOf(pinned),
		settings:          s.deps.Settings,
		announcedName:     announced,
		lastInbound:       atomic.Int64{},
		admission:         atomic.Uint64{},
		envelopeRefusals:  atomic.Int64{},
		controlRefusals:   atomic.Int64{},
		unknownFrames:     atomic.Int64{},
		ignoredErrors:     atomic.Int64{},
		backupDrops:       atomic.Int64{},
		backupRefusals:    atomic.Int64{},
		restoreRefusals:   atomic.Int64{},
		inventoryRefusals: atomic.Int64{},
		controlOverloads:  atomic.Int64{},
		relaySaturations:  atomic.Int64{},
		refusals:          refusalMemory{mu: sync.Mutex{}, answers: nil},
		sendLease:         make(chan struct{}, 1),
		cancel:            cancel,
		clock:             s.clock,
		runner:            s.runner,
		attached:          make(chan workersannouncementresponder.Attachment, 1),
		paced:             make(chan outbound),
	}

	sess.admission.Store(sessionOpen)
	sess.lastInbound.Store(s.clock().UnixNano())

	return sess
}

// generationOf converts the persisted counter to the wire's unsigned one. The
// column is a monotonically increasing counter that starts at zero and is only
// ever incremented, so no value it can hold is outside the wire's range.
func generationOf(pinned *pairing.HubPairing) uint64 {
	return uint64(pinned.SessionGeneration)
}
