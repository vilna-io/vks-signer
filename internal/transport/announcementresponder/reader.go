package announcementresponder

import (
	"context"
	"errors"
	"io"
	"sync/atomic"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// readLoop is the session's one reader. It never performs business work and
// never blocks on it: every frame it accepts is handed to a bounded lane and
// the loop goes straight back to reading.
func (s *session) readLoop(ctx context.Context) error {
	for {
		frame, err := s.stream.Recv()
		if err != nil {
			// A frame the contract refuses is one frame refused, not a session
			// ended: when its class survived the failure the answer is scoped
			// to it, and a frame with no class this build handles is answered
			// as unsupported. A hello or a refusal is the exception: inside a
			// session it is out of place whether or not it decoded
			// (classifyReadFailure).
			if !handshakeKind(frame.Kind) && refusedByContract(err) {
				s.lastInbound.Store(s.clock().UnixNano())
				s.refuseFrame(ctx, frame, err)

				continue
			}

			return s.classifyReadFailure(ctx, frame, err)
		}

		s.lastInbound.Store(s.clock().UnixNano())

		err = s.route(ctx, frame)
		if err != nil {
			return err
		}
	}
}

// refusedByContract reports a read failure that names one frame the relay
// contract refuses, rather than the stream it arrived on.
func refusedByContract(err error) bool {
	return errors.Is(err, pairing.ErrUndecodableFrame) || errors.Is(err, pairing.ErrUnmappableFrame)
}

// refuseFrame answers a frame whose payload did not decode, scoped to the
// class the adapter preserved through the failure. A frame that kept no class
// this build handles is answered as unsupported, as a well-formed one is.
//
// An envelope is answered with the attempt-terminal INVALID_ENVELOPE the V1
// table names, carrying every correlation value that survived decoding -- an
// answer naming nothing would leave the Hub redelivering the same bytes until
// the attempt's deadline. A control announcement has no attempt- or
// resource-scoped code in the closed V1 vocabulary, so it is dropped instead:
// nothing local is mutated, and the Hub's next reconciliation pass
// re-announces whatever is still due, which is exactly what an unanswered
// control already means.
func (s *session) refuseFrame(ctx context.Context, frame pairing.HubFrame, cause error) {
	if frame.Kind == pairing.HubFrameUnknown || frame.Kind == "" {
		s.refuseUnknown(ctx, frame.Kind)

		return
	}

	if frame.Kind == pairing.HubFrameBackup {
		s.dropRefusedBackup()

		return
	}

	if frame.Kind != pairing.HubFrameEnvelope || frame.Envelope == nil {
		s.logDroppedControl(frame, cause)

		return
	}

	bad := frame.Envelope

	// Throttled, because this is a line an untrusted peer can ask for. A Hub
	// that sent malformed envelopes as fast as the socket allows would
	// otherwise turn one refusal per frame into the session's log budget; the
	// refusal itself still goes out on every frame, which is what the Hub
	// acts on.
	count, speak := s.countEnvelopeRefusal()

	switch {
	case speak:
		log.Warn().Err(cause).Str("attempt_id", bad.AttemptID.String()).
			Str("message_id", bad.MessageID.String()).Str("account_id", bad.AccountID.String()).
			Msg("refusing an undecodable relay envelope")
	case count%refusalLogInterval == 0:
		log.Warn().Int64("refused_so_far", count).
			Msg("the Hub keeps sending undecodable relay envelopes")
	default:
		// Past the budget and not on a reporting tick: counted, not spoken
		// about. The refusal still went out on the wire.
	}

	// The correlation is the claimed one: this frame's SIGNED header was never
	// read — it is the payload that did not decode — so what it names are
	// routing labels, and the epoch stays absent because this signer read
	// none. The message is this signer's own words, never the peer's, and it
	// names no bytes: the identifiers beside it are the whole answer.
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	answer := pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: pairing.NewEnvelopeRefusal(relayCodeFor(cause),
			"the relay envelope did not decode", pairing.ClaimedCorrelation(*bad)),
	}

	s.answer(ctx, s.stamped(answer))
}

// classifyReadFailure treats a hello or a refusal that did not decode as the
// out-of-place handshake frame it still is, which ends the session. Clean
// closure, cancellation and connection failures end the session too, and the
// worker reconnects. Nothing read from the Hub ends the process: a frame the
// contract refuses never reaches this (readLoop refuses it and reads on).
func (*session) classifyReadFailure(ctx context.Context, frame pairing.HubFrame, err error) error {
	if handshakeKind(frame.Kind) {
		return handshakeFrameInSession(frame.Kind)
	}

	// A read that failed because the session was cancelled is the stop, not a
	// failure: the shutdown sequence closed this stream on purpose.
	if ctx.Err() != nil {
		return nil //nolint:nilerr // a cancelled session's read failure is the stop it was told to make.
	}

	if errors.Is(err, io.EOF) {
		return errStreamClosed
	}

	return werr.Wrapf(err, "reading from the Hub")
}

// route hands one frame to its plane.
func (s *session) route(ctx context.Context, frame pairing.HubFrame) error {
	switch frame.Kind {
	case pairing.HubFrameHello, pairing.HubFrameUpdateRequired:
		return handshakeFrameInSession(frame.Kind)
	case pairing.HubFrameHeartbeat:
		return s.acceptHeartbeat(frame.Heartbeat)
	case pairing.HubFrameControl:
		s.admitControl(ctx, *frame.Control)
	case pairing.HubFrameEnvelope, pairing.HubFrameRelayStored, pairing.HubFrameCeremonyAbort:
		s.admitRelayFrame(frame)
	case pairing.HubFrameError:
		return s.acceptProtocolError(frame.Error)
	case pairing.HubFrameBackup:
		s.admitBackup(frame.Backup)
	case pairing.HubFrameDirectoryActivity:
	case pairing.HubFrameUnknown, "":
		// A frame this build does not recognise, or one that never said what
		// it is: the schema only grows, so it is a Hub speaking a newer
		// contract.
		s.refuseUnknown(ctx, frame.Kind)
	default:
		// No adapter produces a kind outside the enum: this is a bug here,
		// not something the Hub sent.
		return terminal("the session was handed frame kind %q, which no adapter produces", frame.Kind)
	}

	return nil
}

// admitRelayFrame hands one relay-plane frame to the MPC lane. An abort also
// goes to the backup lane, beside the MPC lane and never instead of it
// (offerTryAbort).
//
//nolint:exhaustive // route hands this the three relay-plane kinds and nothing else.
func (s *session) admitRelayFrame(frame pairing.HubFrame) {
	switch frame.Kind {
	case pairing.HubFrameEnvelope:
		s.admitMPC(mpcItem{envelope: frame.Envelope, receipt: nil, terminal: nil, extend: nil, abort: nil}, "envelope")
	case pairing.HubFrameRelayStored:
		s.admitMPC(
			mpcItem{envelope: nil, receipt: frame.RelayStored, terminal: nil, extend: nil, abort: nil}, "relay_stored")
	case pairing.HubFrameCeremonyAbort:
		s.admitMPC(
			mpcItem{envelope: nil, receipt: nil, terminal: nil, extend: nil, abort: frame.CeremonyAbort},
			"ceremony_abort")
		s.offerTryAbort(frame.CeremonyAbort)
	default:
	}
}

// takesRestores reports whether this session takes the frames of transfers
// on the backup lane -- the hub's aborts of attempts, offered as try aborts,
// and the frames of restores of seats: it takes backup frames, and its hello
// announced share restore.
func (s *session) takesRestores() bool { return s.restoreAnnounced && s.takesBackups() }

// offerTryAbort offers the hub's abort of an attempt to the backup lane as
// the abort of a transfer try it may name. The MPC strand ends only the live
// ceremonies it holds and does no database work for any other attempt, so a
// try's abort is judged on the backup strand. The offer never blocks: a
// full lane drops it, and an abort of an attempt already waiting replaces
// the waiting one, so what waits at once is bounded by the lane's capacity.
// Aborts have no budget of their own: a sustained flood costs one indexed
// read per abort frame the session delivers to the strand, for as long as
// the hub sends them -- reads only, nothing stored or signed, since only an
// abort that names a stored try exactly opens a unit, the one that drops
// that try. No rule of the node waits for an abort, so a dropped one costs
// nothing but the shortcut. The line a drop logs is throttled with the
// lane's budget (backupDrops) and names nothing the hub sent.
func (s *session) offerTryAbort(abort *pairing.CeremonyAbort) {
	if abort == nil || !s.takesRestores() || !s.admits() {
		return
	}

	held := *abort

	//nolint:exhaustruct_v5 // a try abort carries its abort and its turn; the round fields stay empty.
	frame := pairing.BackupFrame{Class: pairing.BackupClassTryAbort, AccountID: held.AccountID, Abort: &held}
	if s.backup.offer(frame) {
		return
	}

	s.budgeted(&s.backupDrops, func() {
		log.Warn().Str("class", pairing.BackupClassTryAbort.String()).
			Msg("the backup lane is full or already handling the attempt, dropping the abort")
	})
}

// takesBackups reports whether this session takes backup frames at all: a
// backup plane is composed and the session's hello announced share backups.
// A session that does not drops each one without a word.
func (s *session) takesBackups() bool { return s.backupSessions != nil && s.backupAnnounced }

// admitBackup hands one backup frame to the backup lane. A restore frame is
// taken only while this session takes restores, and dropped without a word
// otherwise, like every backup frame before share backups are announced; an
// inventory request belongs to share backups and is taken with them. A
// frame the lane cannot take -- it is full, or the work it names is being
// handled -- is dropped, and the hub repeats what is still due. The log
// line is throttled with the lane's own budget (backupDrops) and names the
// class and the round and nothing else the hub sent.
func (s *session) admitBackup(frame *pairing.BackupFrame) {
	if frame == nil || !s.takesBackups() || !s.admits() {
		return
	}

	if frame.Class.Group() == pairing.BackupGroupRestore && !s.takesRestores() {
		return
	}

	if s.backup.offer(*frame) {
		return
	}

	s.budgeted(&s.backupDrops, func() {
		log.Warn().Str("class", frame.Class.String()).Str("round_id", frame.RoundID.String()).
			Msg("the backup lane is full or already handling the frame's work, dropping the backup frame")
	})
}

// dropRefusedBackup drops a backup frame outside the relay contract. It
// carried nothing inland but its kind, so the line names nothing else, and
// it is throttled with the lane's own budget.
func (s *session) dropRefusedBackup() {
	if !s.takesBackups() {
		return
	}

	s.budgeted(&s.backupDrops, func() {
		log.Warn().Str("frame", pairing.HubFrameBackup.String()).
			Msg("the Hub sent a backup frame outside the relay contract, dropping it")
	})
}

// budgeted counts one backup frame that came to nothing on counter's plane
// and logs it with spoken while the budget lasts, then only a tally on every
// reporting tick.
func (*session) budgeted(counter *atomic.Int64, spoken func()) {
	throttled(counter, spoken, func(count int64) {
		log.Warn().Int64("refused_so_far", count).
			Msg("the Hub keeps sending backup frames this signer drops or refuses")
	})
}

// throttled counts one frame on counter's plane and logs it with spoken
// while the budget lasts, then only tally, on every reporting tick.
func throttled(counter *atomic.Int64, spoken func(), tally func(count int64)) {
	count, speak := countRefusal(counter)

	switch {
	case speak:
		spoken()
	case count%refusalLogInterval == 0:
		tally(count)
	default:
		// Past the budget and not on a reporting tick: counted, not spoken
		// about.
	}
}

// refuseUnknown answers a frame this build does not recognise with
// UNSUPPORTED_MESSAGE, and the session goes on.
//
// Every such frame is answered, as every undecodable envelope is: the Hub
// learns about each frame it sent, and the answers wait for the writer like
// any other refusal, so a Hub sending them faster than the writer drains holds
// up its own reader rather than growing a queue here. The log line is
// throttled with the same per-session budget, on a plane of its own, and names
// only the kind: nothing the Hub wrote reaches it.
func (s *session) refuseUnknown(ctx context.Context, kind pairing.HubFrameKind) {
	count, speak := countRefusal(&s.unknownFrames)

	switch {
	case speak:
		log.Warn().Str("frame", kind.String()).
			Msg("the Hub sent a frame this signer does not recognise, answering that it is unsupported")
	case count%refusalLogInterval == 0:
		log.Warn().Int64("refused_so_far", count).
			Msg("the Hub keeps sending frames this signer does not recognise")
	default:
		// Past the budget and not on a reporting tick: counted, not spoken
		// about. The answer still goes out.
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	s.answer(ctx, s.stamped(pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: pairing.NewSessionRefusal(pairing.ErrorUnsupportedMessage, "this signer does not recognise the frame"),
	}))
}

// handshakeKind reports whether a frame may only come during the handshake.
func handshakeKind(kind pairing.HubFrameKind) bool {
	return kind == pairing.HubFrameHello || kind == pairing.HubFrameUpdateRequired
}

// handshakeFrameInSession names a frame that may only come during the
// handshake, and ends the session it arrived in. The handshake is over; a
// second hello is not part of an established session and cannot be told from
// an attempt to restart the trust decision inside one. A refusal answers a
// hello, and inside a session there is no hello for it to answer, so it is out
// of place in the same way and is never acted on or recorded. Neither ends the
// process: the next attempt makes the trust decision afresh, on a challenge of
// its own.
func handshakeFrameInSession(kind pairing.HubFrameKind) error {
	if kind == pairing.HubFrameUpdateRequired {
		return errUpdateRequiredInSession
	}

	return errHubHelloRepeated
}

// acceptHeartbeat records liveness and checks that the beat is this session's.
//
// A beat naming another generation says this stream is no longer the
// authoritative session for this identity. That ends the session and mutates
// no domain state; it never ends the process,
// because the next connection fences a higher generation and wins.
//
// A beat naming another SIGNER ends the session as well, and it is logged at
// Error: the peer speaks on this stream as if to somebody else, so nothing
// more it sends on it can be taken as meant for this signer. The process
// stays up: the next connection proves both identities afresh, and a Hub
// that keeps confusing them is paced by the reconnect backoff.
func (s *session) acceptHeartbeat(beat *pairing.Heartbeat) error {
	if beat.SessionGeneration != s.generation {
		return werr.Wrapf(
			errSessionSuperseded,
			"the Hub beat for generation %d, this session holds %d",
			beat.SessionGeneration,
			s.generation,
		)
	}

	// Not the same failure as the one above: a beat for ANOTHER generation
	// says this stream lost a race it is allowed to lose, while a beat for
	// another SIGNER says the peer believes it is talking to somebody else,
	// inside a session whose handshake already verified.
	if beat.SignerID != s.signerID {
		return werr.Wrapf(errHubDisownedSession,
			"the Hub beat for signer %s on signer %s's stream", beat.SignerID, s.signerID)
	}

	return nil
}

// acceptProtocolError applies the protocol's code-to-action mapping. The two
// codes that say the Hub will not serve this signer end the session, logged at
// Error; preemption ends the session; attempt codes are handed to workers
// without terminating unrelated work. UNSUPPORTED_MESSAGE and a code this
// build does not declare are logged and change nothing. No code ends the
// process: whatever the Hub says, the next connection asks it again. No arm
// answers: a protocol error is never answered with one.
//
// Never copy untrusted peer message text into errors or logs. Codes and
// correlation identifiers provide the required local context. The adapter
// rejects unspecified codes before this method.
func (s *session) acceptProtocolError(peer *pairing.ProtocolError) error {
	event := log.Warn().
		Str("code", peer.Code.String()).
		Str("attempt_id", peer.AttemptID.String()).
		Str("account_id", peer.AccountID.String()).
		Str("message_id", peer.MessageID.String())

	switch peer.Code {
	case pairing.ErrorUnsupportedProtocol, pairing.ErrorIdentityMismatch:
		return werr.Wrapf(errors.Join(errHubDisownedSession, errorFromRelayCode(peer.Code)),
			"the Hub refused this session with %s", peer.Code)
	case pairing.ErrorSessionPreempted:
		return werr.Wrapf(errSessionSuperseded, "%s", peer.Code)
	case pairing.ErrorStaleAttempt, pairing.ErrorAttemptExpired, pairing.ErrorEnvelopeReplay,
		pairing.ErrorInvalidEnvelope, pairing.ErrorNativeStateLost, pairing.ErrorPublicKeyMismatch,
		pairing.ErrorAccountStateInvalid, pairing.ErrorIntentInvalid:
		// The named attempt is closed by the relay plane, which owns both the
		// live computation and the row. The session deliberately survives: an
		// attempt-scoped failure is not a statement about the connection.
		//
		// A report that names NO attempt is informational and goes no
		// further: the Hub answers a resource-level refusal that
		// way, and there is nothing here to close.
		event.Msg("the Hub reported an attempt-terminal condition")

		if peer.AttemptID.IsZero() {
			return nil
		}

		s.admitMPC(mpcItem{envelope: nil, receipt: nil, terminal: peer, extend: nil, abort: nil}, "protocol_error")

		return nil
	case pairing.ErrorControlOverload:
		event.Msg("the Hub reported a retryable condition")

		return nil
	case pairing.ErrorUnsupportedMessage:
		// The Hub did not recognise a frame this signer sent. Nothing here
		// waits on an answer to it, so there is nothing to undo.
		s.noteUnsupportedMessage()

		return nil
	// The adapter refuses an error frame carrying no code at all, so this arm
	// is unreachable from the wire. Were one to arrive, it says nothing this
	// signer can act on and is dropped like a code a later contract added.
	case pairing.ErrorUnspecified:
		fallthrough
	default:
		// A later contract's code. Its number is all this build can say
		// about it, and the name would only read UNKNOWN.
		s.noteUnknownCode(peer.Code)

		return nil
	}
}

// noteUnsupportedMessage and noteUnknownCode log a protocol error this
// signer does not act on: UNSUPPORTED_MESSAGE, or a code a later contract
// added. Nothing about either changes the session, so a Hub repeating one
// could otherwise turn every frame into a log line: the lines share the
// per-session budget, on a plane of their own (countIgnoredError), and name
// the numeric code and the frame kind and nothing the Hub chose beside them.
func (s *session) noteUnsupportedMessage() {
	count, speak := s.countIgnoredError()

	switch {
	case speak:
		log.Warn().Uint32("code", uint32(pairing.ErrorUnsupportedMessage)).
			Str("frame", pairing.HubFrameError.String()).
			Msg("the Hub did not recognise a frame this signer sent, carrying on")
	case count%refusalLogInterval == 0:
		log.Warn().Int64("ignored_so_far", count).
			Msg("the Hub keeps reporting protocol errors this signer does not act on")
	default:
		// Past the budget and not on a reporting tick: counted, not spoken
		// about.
	}
}

func (s *session) noteUnknownCode(code pairing.ErrorCode) {
	count, speak := s.countIgnoredError()

	switch {
	case speak:
		log.Warn().Uint32("code", uint32(code)).Str("frame", pairing.HubFrameError.String()).
			Msg("the Hub reported an error code this signer does not know, carrying on")
	case count%refusalLogInterval == 0:
		log.Warn().Int64("ignored_so_far", count).
			Msg("the Hub keeps reporting protocol errors this signer does not act on")
	default:
		// Past the budget and not on a reporting tick: counted, not spoken
		// about.
	}
}

// countIgnoredError counts one protocol error this session does not act on.
func (s *session) countIgnoredError() (int64, bool) { return countRefusal(&s.ignoredErrors) }

// admitControl queues an announcement or reports retryable overload for a new
// key. Refusal leaves local state unchanged; shutdown drops new controls.
// Coalesced controls offer their later deadline to the relay lane so database
// work cannot block the reader.
func (s *session) admitControl(ctx context.Context, control pairing.Control) {
	if !s.admits() {
		return
	}

	switch s.control.offer(control) {
	case admissionQueued:
		return

	case admissionCoalesced:
		s.offerLeaseExtension(control.AttemptID)

	case admissionFull:
		// Every such control is answered; the line is throttled with a
		// budget of its own, since a hub can send controls past the lane's
		// capacity as fast as the socket allows.
		throttled(&s.controlOverloads, func() {
			log.Warn().Str("control", control.String()).Msg("control lane is full, answering overload")
		}, func(count int64) {
			log.Warn().Int64("overloaded_so_far", count).
				Msg("the Hub keeps sending controls past the control lane's capacity")
		})
		s.emitOverload(ctx, control)

	case admissionConflict:
		s.refuseConflict(ctx, control)

	default:
		log.Error().Str("control", control.String()).Msg("the control lane answered an admission nobody declared")
	}
}

// offerLeaseExtension queues the deadline the control lane currently holds
// for one attempt onto the relay lane, for the MPC strand to reach through
// ExtendLease. A control with no attempt -- a vault invitation -- has nothing
// to extend. A saturated relay lane drops it exactly as it would an
// envelope: nothing here is acknowledged, so nothing is lost that the Hub's
// own reconciliation pass will not offer again.
func (s *session) offerLeaseExtension(attemptID ids.AttemptID) {
	if attemptID.IsZero() {
		return
	}

	held, ok := s.control.deadlineOf(attemptID)
	if !ok {
		return
	}

	extend := &leaseExtension{attemptID: attemptID, announcedUnixMs: held}
	s.admitMPC(mpcItem{envelope: nil, receipt: nil, terminal: nil, extend: extend, abort: nil}, "lease_extension")
}

// refuseConflict answers changed bytes under one semantic key with an
// attempt-scoped STALE_ATTEMPT refusal, without mutating local state.
// Attempt-less announcements are keyed by their own byte digest, so different
// bytes cannot create this kind of semantic-key conflict.
func (s *session) refuseConflict(ctx context.Context, control pairing.Control) {
	log.Error().Str("control", control.String()).
		Msg("the Hub announced conflicting bytes under one control key")

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	s.answer(ctx, s.stamped(pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: pairing.NewControlRefusal(pairing.ErrorStaleAttempt,
			"two different announcements arrived under one control key", control.Correlation()),
	}))
}

// admitMPC queues one relay unit. A saturated lane is not acknowledged, and
// the Hub redelivers while the attempt is inside its deadline; repeated
// saturation alone never aborts an attempt.
func (s *session) admitMPC(item mpcItem, kind string) {
	if !s.admits() {
		return
	}

	if s.mpc.offer(item) {
		return
	}

	// Throttled with a budget of its own: a hub can send relay frames past
	// the lane's capacity as fast as the socket allows.
	throttled(&s.relaySaturations, func() {
		log.Warn().Str("frame", kind).Msg("relay lane is saturated, leaving the frame unacknowledged")
	}, func(count int64) {
		log.Warn().Int64("saturated_so_far", count).
			Msg("the Hub keeps sending relay frames past the relay lane's capacity")
	})
}

// answer hands one outbound frame to the writer.
//
// It waits for the writer or for the session to end, and for nothing else. The
// wait is bounded by the writer's own contract -- it drains this lane on every
// pass and never blocks on business work -- so the only way out is a session
// that is ending, which the reader has to stop for anyway.
//
// The tempting third arm, a default that drops the frame when the lane is
// momentarily full, is what this must NOT have: it turns a scheduling race
// into a silently unanswered refusal, and the Hub would go on redelivering
// bytes this signer had already decided to reject.
//
// One frame is checked against the session's admission, and only one: an
// ACKNOWLEDGEMENT is a promise that the message reached a live attempt and
// will be worked, so a delivery that was already in flight when the shutdown
// withdrew admission must not keep making it. The Hub holds an acknowledged
// message as delivered and never redelivers it, which would lose it for the
// process taking over. Every other frame states a fact that stays true after
// the shutdown -- a refusal, an overload, a committed response -- and is still
// worth sending.
//
// The check here is not the decision: it is the cheap half. The frame carries
// the admission generation it was produced under, and the send itself happens
// under the session's send lease (session.deliverUnderLease), which the
// withdrawal must take — so a withdrawal cannot land between the check made
// there and the wire. Checking only here would leave that window open;
// checking only there would queue frames nobody will send.
func (s *session) answer(ctx context.Context, frame pairing.SignerFrame) bool {
	item := outbound{frame: frame, admission: s.admission.Load()}

	if !s.stillAdmitted(item) {
		log.Warn().Str("frame", frame.Kind.String()).
			Msg("admission was withdrawn while a delivery was in flight, leaving it due on the Hub")

		return false
	}

	select {
	case s.outbound <- item:
		return true
	case <-ctx.Done():
		return false
	}
}

// stillAdmitted reports whether one queued frame may still be written.
//
// It is the whole rule, in one place, so the two sites that ask it -- the
// enqueue above and the writer's own last look before the stream send -- ask
// exactly the same question of exactly the same generation.
func (s *session) stillAdmitted(item outbound) bool {
	if item.frame.Kind != pairing.SignerFrameRelayAccepted {
		return true
	}

	return item.admission != 0 && item.admission == s.admission.Load()
}

// emitOverload hands the retryable error to the writer when the writer can
// take it.
//
// It is the one refusal in this package built from a literal rather than
// through pairing's constructors, and the reason is on the wire: this frame
// says nothing about the announcement it could not take, not even the epoch an
// account-manifest frame declares. A lane that is full has read no artifact and
// judged no work, so it names only what routes the answer back.
func (s *session) emitOverload(ctx context.Context, control pairing.Control) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set; unknown axes stay zero.
	frame := pairing.SignerFrame{
		Kind: pairing.SignerFrameError,
		Error: &pairing.ProtocolError{
			Code:              pairing.ErrorControlOverload,
			Message:           "the control lane is full",
			AccountID:         control.AccountID,
			AttemptID:         control.AttemptID,
			SignerID:          s.signerID,
			SessionGeneration: s.generation,
		},
	}

	s.answer(ctx, frame)
}

// logDroppedControl records a control announcement that did not decode,
// WITH the correlation the class-preserving decode kept.
//
// A line naming only "control" would be useless to whoever has to find the
// announcement the Hub keeps failing to deliver; the account and attempt are
// exactly what survived the failure, and printing them is what makes the drop
// diagnosable. The same throttle applies, for the same reason.
func (s *session) logDroppedControl(frame pairing.HubFrame, cause error) {
	count, speak := s.countControlRefusal()
	if !speak {
		if count%refusalLogInterval == 0 {
			log.Warn().Int64("refused_so_far", count).
				Msg("the Hub keeps sending frames this signer cannot decode")
		}

		return
	}

	describeDropped(log.Warn().Err(cause), frame).
		Msg("the Hub sent a frame this signer could not decode, leaving it due")
}

// describeDropped puts the correlation that SURVIVED the decode failure on an
// event.
//
// It is separate from the logging call so it can be exercised without touching
// the global logger, and it is the whole value of the class-preserving decode
// at this end: a line saying only "a control failed" tells whoever has to find
// the announcement the Hub keeps failing to deliver nothing at all, while the
// account and the attempt are exactly what the adapter managed to keep.
func describeDropped(event *zerolog.Event, frame pairing.HubFrame) *zerolog.Event {
	described := event.Str("frame", frame.Kind.String())

	if frame.Control == nil {
		return described
	}

	return described.Str("class", frame.Control.Class.String()).
		Str("account_id", frame.Control.AccountID.String()).
		Str("attempt_id", frame.Control.AttemptID.String()).
		Uint64("key_epoch", frame.Control.KeyEpoch)
}

// countEnvelopeRefusal and countControlRefusal count one refused frame of
// their own plane and say whether it should be spoken about in full.
//
// The budget is per session AND per plane, and the second half of that is the
// point: a Hub flooding malformed relay envelopes as fast as the socket allows
// would otherwise spend the whole session budget before the first malformed
// control announcement arrived, and that line is the one an operator needs to
// see. One shared counter made the two planes compete for it.
func (s *session) countEnvelopeRefusal() (int64, bool) { return countRefusal(&s.envelopeRefusals) }

func (s *session) countControlRefusal() (int64, bool) { return countRefusal(&s.controlRefusals) }

// countRefusal holds the rule both planes follow: the first few refusals are
// what an operator needs, and everything after them is a peer repeating
// itself. Counting is separate from logging so the rule can be tested without
// reading a log.
func countRefusal(counter *atomic.Int64) (int64, bool) {
	count := counter.Add(1)

	return count, count <= maxLoggedRefusals
}

// The refusal log budget for one session, applied to each plane on its own.
const (
	maxLoggedRefusals  = 8
	refusalLogInterval = 1024
)

// errHubDisownedSession ends a session in which the Hub, after the handshake,
// said it will not serve this signer or spoke as if to another signer. Neither
// can be continued past on this stream, and a reconnect alone may not repair
// it, so the supervisor logs it at Error; it never ends the process.
var errHubDisownedSession = errors.New("the Hub disowned this session")

// errSessionSuperseded ends a session that is no longer the authoritative one.
// It is an ordinary reconnect and mutates nothing.
var errSessionSuperseded = errors.New("this session is no longer the authoritative one")
