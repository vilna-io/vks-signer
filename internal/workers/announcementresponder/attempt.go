package announcementresponder

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The bounded volatile state of ONE live attempt:
// a deduplication set keyed by (message id, full wire hash), the expected
// sequence per sender, and the bounded admitted queue each sender's messages
// wait in. It exists only while the attempt is live and is destroyed with it.
// It is neither a generic inbox nor restart state: a process that restarts has
// none of it, which is exactly what native_state_lost records.

const (
	// inboxCapacity bounds one sender's admitted queue. The MPC protocols push
	// several messages at a peer before reading anything back, so a queue of
	// one would stall the first party that got ahead.
	inboxCapacity = 64
	// dedupeCapacity is the CEILING on the (message id, wire hash) set, not a
	// window: nothing is ever evicted from it. A whole ceremony is a few dozen
	// messages per peer, so the bound exists because an untrusted Hub decides
	// how many arrive rather than because a real attempt approaches it — and
	// an attempt that does reach it ends, because forgetting a message id is
	// forgetting how to refuse its replay.
	dedupeCapacity = 512
	// outstandingCapacity bounds the envelopes this signer holds waiting for
	// the Hub's RelayStored. Reaching it means the Hub has stopped confirming
	// anything, which is a failure of the attempt rather than something to
	// grow memory over.
	outstandingCapacity = 512
	// issuedAtSkew is how far ahead of this signer's clock an envelope may
	// claim to have been issued. It bounds a clock disagreement, not
	// correctness: what makes an envelope current is its own expiry.
	issuedAtSkew = time.Minute
)

// liveAttempt is one attempt's relay state and its cb-mpc transport at once.
//
// The two are one object because they are one lifetime: the transport's peers
// are the verified roster this attempt resolved, its ordering counters are the
// ones admission advances, and both die when the attempt does.
type liveAttempt struct {
	binding   mpc.AttemptBinding
	roster    pairing.Roster
	self      ids.SignerID
	envelopes Envelopes
	relay     *Relay
	now       func() time.Time

	// The run context survives session disconnects. Its lease and Quiesce
	// cancel it; process drain also unblocks Receive through done.
	// Native transport callbacks cannot accept a separate context.
	ctx context.Context //nolint:containedctx // the cb-mpc transport seam takes no context of its own.

	// cancel ends ctx. Quiesce calls it once the native call using ctx has
	// returned; the lease below calls it itself, when nobody renewed this
	// attempt's binding in time.
	cancel context.CancelFunc

	// lease is what calls cancel when this attempt's binding expires and
	// nothing has renewed it: a timer rather than ctx's own deadline, because
	// the Hub moves ExpiresAtUnixMs forward as the attempt makes progress
	// and a context deadline cannot be moved once set. extend is
	// what renews it; deadlineUnixMs below is the term it is currently armed
	// against.
	lease *time.Timer

	// done is closed when the attempt is aborted or finished. It is what
	// unblocks a Receive that is waiting for a peer that will never answer.
	done chan struct{}

	mu sync.Mutex
	// deadlineUnixMs is the ONE term this attempt is currently bounded by:
	// what the lease timer is armed against, what current() judges an
	// inbound envelope's attempt-level expiry by, and what Send stamps an
	// outbound envelope's own window with. It starts at the binding's term
	// and only ever moves forward: extend compares an announced deadline to
	// it before resetting the lease, so a Hub restamping the same or an
	// earlier deadline leaves an already-extended term exactly where it is

	//
	// It is one field, not a copy beside the binding's own ExpiresAtUnixMs:
	// a renewed run must not refuse its peers' envelopes, or stamp its own
	// outbound ones, at the original deadline. The control lane's strand calls
	// extend while the MPC strand calls current and Send, so every read goes
	// through deadline() under a.mu, the lock the write takes.
	deadlineUnixMs int64
	seen           map[ids.MessageID][32]byte
	expected       map[ids.SignerID]uint64
	lastRound      map[ids.SignerID]uint64
	outbound       map[ids.SignerID]uint64
	outboundPairs  map[ids.SignerID]*outboundPair
	unstored       map[ids.MessageID]*retainedEnvelope
	unstoredCursor *retainedEnvelope
	retryPrev      *liveAttempt
	retryNext      *liveAttempt
	closed         bool
	// aborted is set when the registry ends the attempt instead of its native
	// run finishing: whatever the Hub has not confirmed is never offered again.
	aborted bool
	// Record at most one abort-binding mismatch per live attempt. Replayed
	// hostile frames must not amplify into unbounded serialized audit writes.
	mismatchRecorded bool

	// inbox is built once, at construction, and read-only afterwards: one
	// buffered channel per peer, so a Receive from one sender is never
	// blocked by another sender's backlog.
	inbox map[ids.SignerID]chan []byte
}

// admitted is what admission answers with, and it is not a bool because the
// three outcomes are three different frames on the wire.
type admitted uint8

const (
	// admittedNew means the message reached the live attempt for the first
	// time. It is the only outcome that advances the sequence.
	admittedNew admitted = iota
	// admittedAgain allows an exact redelivery to be acknowledged without being
	// delivered to native execution a second time.
	admittedAgain
	// admittedNot means no acknowledgement at all: a saturated queue, a hole
	// in the sender's sequence, or an attempt that closed underneath the
	// delivery. The Hub redelivers while the attempt is inside its deadline.
	admittedNot
)

// wireHash binds all four length-prefixed wire fields, including the signature.
// Deduplication compares exact delivery bytes, not just signature validity:
// independently valid envelopes with one message ID are still a terminal replay
// if their ciphertext or signature differs.
func wireHash(env pairing.Envelope) [32]byte {
	return canonical.Hash(canonical.DomainRelayEnvelope, canonical.New().
		Bytes(env.HeaderCanonical).
		Bytes(env.Encapsulation).
		Bytes(env.Ciphertext).
		Bytes(env.SenderSignature).
		Finish())
}

// newLiveAttempt builds the volatile state of one attempt over an already
// verified roster. Nothing here reaches the network or the database.
//
// cancel is ctx's own cancel function, passed in rather than derived here so
// the caller keeps it: Relay.Open needs it too, to stop the lease early once
// the native call that was using ctx has returned.
func newLiveAttempt(
	ctx context.Context,
	cancel context.CancelFunc,
	relay *Relay,
	binding mpc.AttemptBinding,
	roster pairing.Roster,
	self ids.SignerID,
	envelopes Envelopes,
	now func() time.Time,
) *liveAttempt {
	inbox := make(map[ids.SignerID]chan []byte, len(roster))
	pairs := make(map[ids.SignerID]*outboundPair, len(roster))
	for peer := range roster {
		inbox[peer] = make(chan []byte, inboxCapacity)
		pairs[peer] = newOutboundPair()
	}

	// Armed against the binding's CURRENT deadline, and renewed by extend as
	// the Hub pushes it forward. The duration is measured from
	// now(), the same clock settleLive and current() judge this attempt's
	// deadline by, and not from time.Now(): a real timer is still what fires
	// (there is no seam to inject one), but two clocks judging one deadline
	// would disagree wherever now() is injected away from the wall clock,
	// arming instantly against a deadline a faked clock still sees as hours
	// away. extend measures every later Reset the same way.
	lease := time.AfterFunc(time.UnixMilli(binding.ExpiresAtUnixMs).Sub(now()), cancel)

	return &liveAttempt{
		binding: binding, roster: roster, self: self, envelopes: envelopes, relay: relay, now: now,
		ctx: ctx, cancel: cancel, lease: lease, done: make(chan struct{}),
		mu:             sync.Mutex{},
		deadlineUnixMs: binding.ExpiresAtUnixMs,
		seen:           make(map[ids.MessageID][32]byte, dedupeCapacity),
		expected:       make(map[ids.SignerID]uint64, len(roster)),
		lastRound:      make(map[ids.SignerID]uint64, len(roster)),
		outbound:       make(map[ids.SignerID]uint64, len(roster)),
		outboundPairs:  pairs,
		unstored:       make(map[ids.MessageID]*retainedEnvelope, outstandingCapacity),
		unstoredCursor: nil, retryPrev: nil, retryNext: nil,
		closed:           false,
		aborted:          false,
		mismatchRecorded: false,
		inbox:            inbox,
	}
}

// Send seals payload to one peer, retains the exact bytes and offers them to
// the live session.
//
// It reports success once the envelope is sealed and retained, not once the
// Hub has it: what makes a message eventually arrive is the retention until
// RelayStored names it, plus bounded same-session and reconnect retries. A Send that
// failed to reach a session is therefore not an error -- there is no session
// to fail against, and the next one will carry it.
func (a *liveAttempt) Send(to ids.SignerID, payload []byte) error {
	peer, member := a.roster[to]
	if !member {
		return werr.Wrapf(errorz.BackendFailure, "signer %s is not a peer this attempt resolved", to)
	}

	pair := a.outboundPairs[to]
	pair.sendMu.Lock()
	defer pair.sendMu.Unlock()
	if pair.failure != nil {
		return pair.failure
	}
	contextErr := a.ctx.Err()
	if contextErr != nil {
		return werr.Wrapf(errors.Join(errorz.CeremonyAborted, contextErr), "sending on an ended attempt")
	}

	messageID := ids.NewMessageID().UUID()

	ordinal, err := a.nextOutbound(to)
	if err != nil {
		return err
	}

	//nolint:exhaustruct_v5 // Seal fixes the two version fields itself.
	header := envelope.Header{
		MessageID:           messageID,
		AccountID:           a.binding.AccountID.UUID(),
		AccountManifestHash: a.binding.AccountManifestHash,
		KeyEpoch:            a.binding.KeyEpoch,
		AttemptID:           a.binding.AttemptID.UUID(),
		Suite:               a.binding.Suite,
		SenderSignerID:      a.self.UUID(),
		RecipientSignerID:   to.UUID(),
		// One message per pairwise round, so the round ordinal and the
		// sequence coincide. Both are bound by the signature, and the
		// recipient checks the sequence exactly and the round for going
		// backwards: this seam cannot observe a native round boundary, so
		// claiming more precision than that would be inventing it.
		Round:           ordinal,
		Sequence:        ordinal,
		CreatedAtUnixMs: a.now().UnixMilli(),
		// The current term, not the binding's original one:
		// a peer whose own lease has been extended judges OUR envelope's
		// window by this same field on ITS side, and stamping the original
		// term here would have every message sent after it expire on
		// arrival, however alive this attempt still is.
		ExpiresAtUnixMs: a.deadline(),
	}

	sealed, err := a.envelopes.SealEnvelope(a.ctx, header, peer.EncryptionPublicKey, payload)
	if err != nil {
		pair.failure = werr.Wrapf(errors.Join(errorz.BackendFailure, err), "sealing a relay envelope to signer %s", to)

		return pair.failure
	}

	env := wireEnvelope(sealed)

	err = a.retain(env)
	if err != nil {
		pair.failure = err

		return err
	}

	a.relay.offerNew(a, env)

	return nil
}

// Receive waits for an admitted peer message or attempt termination.
// The attempt lease bounds the wait; there is no independent per-read timeout.
func (a *liveAttempt) Receive(from ids.SignerID) ([]byte, error) {
	inbox, member := a.inbox[from]
	if !member {
		return nil, werr.Wrapf(errorz.BackendFailure, "signer %s is not a peer this attempt resolved", from)
	}

	select {
	case payload := <-inbox:
		return payload, nil
	case <-a.done:
		return nil, werr.Wrapf(errorz.CeremonyAborted, "this attempt ended while waiting for signer %s", from)
	case <-a.ctx.Done():
		return nil, werr.Wrapf(
			errors.Join(errorz.CeremonyAborted, a.ctx.Err()),
			"this attempt was cancelled while waiting for signer %s",
			from,
		)
	}
}

// close ends the attempt's volatile life: every Receive still waiting is
// released, and nothing is admitted afterwards. It is safe to call twice.
func (a *liveAttempt) close() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return
	}

	a.closed = true
	close(a.done)
}

// abort ends the attempt for good. It closes like Quiesce does and also forbids
// any further offer: the registry, not the native run, ended it, so nothing the
// Hub has not confirmed is worth resending.
func (a *liveAttempt) abort() {
	a.mu.Lock()
	a.aborted = true
	a.mu.Unlock()

	a.close()
}

// owesEnvelopes reports whether a finished attempt still has envelopes to get
// to the Hub: Quiesce ran and nothing aborted it, the Hub has not confirmed
// every envelope, and the lease term has not ended. It is what keeps a released
// attempt in the registry's retry rotation.
func (a *liveAttempt) owesEnvelopes() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.closed && !a.aborted && len(a.unstored) > 0 && a.now().UnixMilli() < a.deadlineUnixMs
}

// isClosed reports whether Quiesce has already run for this attempt, under
// the same lock close and extend take: Open's Release no
// longer removes the registry entry at the same instant Quiesce ends the
// run, so a delivery that finds the entry present (Relay.deliver's own
// attemptFor lookup) cannot assume the run behind it is still live. admit
// reads this before it decrypts anything, which is the one caller that
// needs it — place (below) already re-checks the same field under the same
// lock for the narrower race Quiesce running WHILE admit is still working.
func (a *liveAttempt) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.closed
}

// extend moves the shared lease deadline forward, never backward. Measure the
// timer reset against the same clock used when the attempt was opened.
//
// A closed attempt is left alone: Quiesce stops the lease once the native
// call using ctx has returned, and close (called first, under this same
// mutex) is what tells extend that stop is coming.
//
// a.ctx.Err() is checked BESIDE a.closed, and not folded into it, because the
// lease's own natural expiry never sets closed at all: newLiveAttempt arms
// the timer's action as cancel directly, not close, so a run that outlived
// its deadline with nobody having called Abort or released it yet is
// cancelled but not closed. Without this, a re-announcement's coalesced
// extension landing in that window would find closed still false, see a
// later deadline than the one already passed, and re-arm a lease over a run
// whose context is already done -- reporting the attempt live again for a
// computation that has already stopped reading from it, a state nothing
// downstream expects.
func (a *liveAttempt) extend(deadlineUnixMs int64) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if deadlineUnixMs <= a.deadlineUnixMs || (a.closed || a.ctx.Err() != nil) {
		return
	}

	a.deadlineUnixMs = deadlineUnixMs
	a.lease.Reset(time.UnixMilli(deadlineUnixMs).Sub(a.now()))
}

// deadline reads the one term extend moves and current() and Send judge
// their work by, under the lock that makes those two goroutines -- the
// control lane's strand calling extend, and the MPC strand admitting
// envelopes or sealing them -- agree on it rather than race over it.
func (a *liveAttempt) deadline() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.deadlineUnixMs
}

// recordMismatchOnce reports whether THIS call is the first to observe a
// CeremonyAbort naming a binding this attempt does not hold, and marks the
// attempt as having earned its one audit record either way.
//
// It is called only from the single MPC strand, so nothing here actually
// races -- but it shares a.mu with fields other goroutines do read and
// write (deadline, extend) rather than adding a second lock for one bool.
//
// Unlike every other method here that mutates under a.mu, it does not check
// or set closed. That is deliberate, not an oversight: a caller that raced
// this attempt's own end (Quiesce, or a full Abort) and lost still gets true
// on its first call, sets the flag on an attempt already ending, and writes
// the evidence anyway. The mismatch it observed was real against a binding
// this process really held, so recording it is the correct outcome
// regardless of who wins that race, and there is no live computation left
// for a closed check to protect.
func (a *liveAttempt) recordMismatchOnce() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.mismatchRecorded {
		return false
	}

	a.mismatchRecorded = true

	return true
}

// admit authenticates before applying attempt-terminal validation. Before
// OpenEnvelope succeeds, a refusal must neither name nor terminate an attempt.
// After authentication, binding and sequence checks remain necessary: a valid
// signature does not prove that its header belongs to this attempt.
//
// A run whose native work has finished is checked first, then the local
// deadline, because its expiry cancels the decryption context. A passed deadline is this node's own fact, judged by its own clock
// and not by anything the envelope says: the attempt ends deadline_passed and
// the envelope is answered with the verdict its row then earns, about the
// session the registry entry's own binding names.
//
// Whether an answer ends the attempt is stated by the answer itself (liveEnd),
// never inferred from what it names.
//
// Advance sequence state only after queue admission so dropped messages remain
// eligible for redelivery.
func (a *liveAttempt) admit(
	env pairing.Envelope, header envelope.Header, now time.Time,
) relayAnswer {
	about := signedCorrelation(header)

	// First, before the deadline: a run whose native work has finished is
	// storing its result while Quiesce keeps its registry slot. A late
	// envelope must never end it over its own success; it is dropped, and a
	// redelivery later receives the stored outcome.
	if a.isClosed() {
		return liveAnswer(nil)
	}

	if deadline := a.deadline(); deadline > 0 && deadline <= now.UnixMilli() {
		return liveEnding(nil, a.endedFromRow())
	}

	peer, member := a.roster[ids.SignerID(header.SenderSignerID)]
	if !member {
		// No key to check it against, so nothing here is anybody's word.

		return shapeAnswer(refuseShape(
			"the relay envelope names a sender this attempt did not resolve", about.MessageID))
	}

	plaintext, err := a.envelopes.OpenEnvelope(a.ctx, &envelope.Envelope{
		Header:          header,
		Encapsulation:   env.Encapsulation,
		Ciphertext:      env.Ciphertext,
		SenderSignature: env.SenderSignature,
	}, peer.IdentityPublicKey)
	if err != nil {
		// One refusal for both halves of Open. The stream codes have none for
		// "decrypted badly" distinct from "did not verify", and the action
		// is the same either way: nobody this attempt trusts wrote this. The
		// cause is never put on the wire.

		return shapeAnswer(refuseShape(
			"the relay envelope did not verify or did not decrypt", about.MessageID))
	}

	return a.judge(env, header, plaintext, about, now)
}

// judge answers an AUTHENTICATED envelope: refused against the attempt's
// binding and timing, or placed in its queue.
func (a *liveAttempt) judge(
	env pairing.Envelope, header envelope.Header, plaintext []byte, about relayAbout, now time.Time,
) relayAnswer {
	refusal, ends := a.agrees(header, about, now)
	if refusal != nil {
		if ends {
			return liveEnding(refusal, a.endedContradicted())
		}

		return liveAnswer(refusal)
	}

	outcome, refusal := a.place(env, header, plaintext, about)
	if outcome == admittedNot {
		// Either a refusal, which ends the attempt, or the deliberate silence
		// of a saturated queue or a hole, which leaves the Hub free to
		// redeliver.
		if refusal != nil {
			return liveEnding(refusal, a.endedContradicted())
		}

		return liveAnswer(nil)
	}

	return liveAnswer(acceptRelay(about.MessageID, about.AttemptID))
}

// agrees checks the AUTHENTICATED header against this live attempt, and
// answers the first thing that does not hold, with whether that refusal ends
// the attempt. Every check reads the header, never the routing projections
// beside it, and so judges bytes the sender signed.
func (a *liveAttempt) agrees(
	header envelope.Header,
	about relayAbout,
	now time.Time,
) (*pairing.SignerFrame, bool) {
	refusal := a.bound(header, about)
	if refusal != nil {
		return refusal, true
	}

	return current(header, about, now)
}

// endedContradicted ends this attempt over an authenticated envelope that
// contradicts it: its live state is destroyed, and no redelivery repairs it.
func (a *liveAttempt) endedContradicted() liveEnd {
	return liveEnd{attemptID: a.binding.AttemptID, outcome: nativeStateLost(), fromRow: nil}
}

// endedFromRow ends this attempt because its own deadline passed by this
// node's clock. The answer is the verdict the row then earns, about the
// session the registry entry's binding names.
func (a *liveAttempt) endedFromRow() liveEnd {
	subject := attemptSubject(a.binding.AccountID.UUID(), a.binding.AttemptID)

	return liveEnd{
		attemptID: a.binding.AttemptID,
		outcome:   terminalOutcome{state: account.AttemptStateExpired, failure: account.AttemptFailureDeadlinePassed},
		fromRow:   &subject,
	}
}

// bound checks authenticated account, manifest, epoch, suite, and recipient
// fields against the attempt. admit already resolved and authenticated the sender.
func (a *liveAttempt) bound(header envelope.Header, about relayAbout) *pairing.SignerFrame {
	invalid := func(message string) *pairing.SignerFrame {
		return refuseRelay(pairing.ErrorInvalidEnvelope, message, about)
	}

	if header.MessageID == uuid.Nil {
		// The one signed identifier whose zero value is also this product's
		// spelling of "absent": every correlation field the contract carries
		// is a typed id whose zero means unknown, so an envelope with no
		// message id cannot be acknowledged, deduplicated or named in a
		// refusal that means anything.

		return invalid("the relay envelope names no message")
	}

	if header.Sequence == 0 {
		// Ordinals start at one (nextOutbound), so zero is not a sequence any
		// participant issues. It is refused HERE rather than by the ordering
		// check below, which would answer that it repeats something already
		// admitted — and this refusal is attempt-terminal, so the reason it
		// gives is what a diagnostician has to work from.

		return invalid("the relay envelope carries no sequence")
	}

	switch {
	case ids.AccountID(header.AccountID) != a.binding.AccountID:
		return invalid("the relay envelope names another account than its attempt")
	case header.AccountManifestHash != a.binding.AccountManifestHash:
		return invalid("the relay envelope names another account manifest than its attempt")
	case header.KeyEpoch != a.binding.KeyEpoch:
		return invalid("the relay envelope names another key epoch than its attempt")
	case header.Suite != a.binding.Suite:
		return invalid("the relay envelope names another suite than its attempt")
	case ids.SignerID(header.RecipientSignerID) != a.self:
		return invalid("the relay envelope is addressed to another signer")
	}

	return nil
}

// current is the timing half, answering with whether its refusal ends the
// attempt: an envelope signed with an impossible window ends it, while one
// whose own window has merely closed is refused alone -- a late delivery says
// nothing against the attempt.
//
// A free function, not a method: it reads nothing of the attempt's own. The
// attempt's own deadline is judged by admit before OpenEnvelope, ahead of
// authentication, and re-checking it here against the same now would only repeat
// that answer for a window narrower than OpenEnvelope's own latency — one the
// attempt's multi-second lease granularity does not try to close.
func current(
	header envelope.Header, about relayAbout, now time.Time,
) (*pairing.SignerFrame, bool) {
	if header.CreatedAtUnixMs >= header.ExpiresAtUnixMs {
		return refuseRelay(pairing.ErrorInvalidEnvelope,
			"the relay envelope expires no later than it was issued", about), true
	}

	if header.CreatedAtUnixMs > now.Add(issuedAtSkew).UnixMilli() {
		return refuseRelay(pairing.ErrorInvalidEnvelope,
			"the relay envelope was issued outside this signer's clock skew", about), true
	}

	if header.ExpiresAtUnixMs <= now.UnixMilli() {
		// The envelope's own window, not the attempt's: the message is
		// refused and the attempt goes on.
		return refuseRelay(pairing.ErrorInvalidEnvelope, "the relay envelope's own window has closed", about), false
	}

	return nil, false
}

// place is the ordering and dedupe half, under one lock: what is already here,
// what comes next, and whether the queue took it.
func (a *liveAttempt) place(
	env pairing.Envelope, header envelope.Header, plaintext []byte, about relayAbout,
) (admitted, *pairing.SignerFrame) {
	sender := ids.SignerID(header.SenderSignerID)
	hash := wireHash(env)

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return admittedNot, nil
	}

	if seen, known := a.seen[about.MessageID]; known {
		if seen != hash {
			return admittedNot, refuseRelay(pairing.ErrorEnvelopeReplay,
				"this message id already arrived carrying different bytes", about)
		}

		return admittedAgain, nil
	}

	if len(a.seen) >= dedupeCapacity {
		// The replay set is full, and it does not forget: an id dropped to
		// make room could be reused with new signed bytes and the next
		// sequence, which is exactly the replay this attempt promised to
		// refuse. Ending the attempt is the only answer that stays true.
		return admittedNot, refuseRelay(pairing.ErrorEnvelopeReplay,
			"this attempt has admitted every message its replay tracking can account for", about)
	}

	if header.Sequence > a.expected[sender]+1 {
		// A HOLE, and the commonest cause is this signer's own backpressure:
		// a saturated queue below drops a message without advancing the
		// expected sequence, so the very next envelope the Hub delivers looks
		// like a gap. It gets the same answer saturation gets -- none at all,
		// nothing recorded, nothing advanced -- and the Hub redelivers this
		// sender's page in order until the missing one is admitted.
		//
		// Refusing it instead would end the attempt over a condition this
		// signer inflicted on itself.
		return admittedNot, nil
	}

	if header.Sequence != a.expected[sender]+1 {
		// BEHIND: this sender signed two different messages under one ordinal
		// (its bytes are new, or the dedupe above would have answered first).
		// No redelivery repairs that, so it is refused rather than held.
		return admittedNot, refuseRelay(pairing.ErrorInvalidEnvelope,
			"the relay envelope carries a sequence this attempt has already admitted from its sender", about)
	}

	if header.Round < a.lastRound[sender] {
		return admittedNot, refuseRelay(pairing.ErrorInvalidEnvelope,
			"the relay envelope's round is behind one this attempt already admitted", about)
	}

	select {
	case a.inbox[sender] <- plaintext:
	default:
		// Saturated. No acknowledgement, nothing recorded, nothing advanced:
		// the Hub redelivers while the attempt is inside its deadline, and
		// that redelivery is admitted exactly once.
		//
		// Leaving the expected sequence where it is means the message that
		// follows this one arrives as a HOLE, which is why a hole is held
		// above rather than refused: this drop is the ordinary cause of one.
		return admittedNot, nil
	}

	a.remember(about.MessageID, hash)
	a.expected[sender] = header.Sequence
	a.lastRound[sender] = header.Round

	return admittedNew, nil
}

// remember records one admitted message id and its wire hash, for as long as
// the attempt lives. The caller has already refused anything past the ceiling.
func (a *liveAttempt) remember(messageID ids.MessageID, hash [32]byte) {
	a.seen[messageID] = hash
}

// nextOutbound is the strictly increasing per-recipient ordinal, starting at 1.
//
// The local counter deliberately stops at MaxInt64; the current wire fields
// are uint64. Keep this sender bound and refuse exhaustion instead of wrapping
// into a previously signed ordinal.
func (a *liveAttempt) nextOutbound(to ids.SignerID) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return 0, werr.Wrapf(errorz.CeremonyAborted, "this attempt has already ended")
	}

	if a.outbound[to] >= math.MaxInt64 {
		return 0, werr.Wrapf(
			errorz.BackendFailure,
			"this attempt has sent signer %s every ordinal the relay contract can carry",
			to,
		)
	}

	a.outbound[to]++

	return a.outbound[to], nil
}

// retain keeps exact envelope bytes in memory until RelayStored confirms them.
// The outbox cannot survive restart because its native attempt cannot resume.
func (a *liveAttempt) retain(env pairing.Envelope) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.unstored) >= outstandingCapacity {
		return werr.Wrapf(
			errorz.BackendFailure,
			"the Hub has confirmed none of the last %d envelopes this attempt sent",
			outstandingCapacity,
		)
	}

	retained := &retainedEnvelope{
		envelope:     env,
		nextEligible: a.relay.retryNow().Add(relayRetryInterval),
		pair:         a.outboundPairs[env.RecipientSignerID],
		pairPrev:     nil, pairNext: nil,
		prev: nil,
		next: nil,
	}
	if a.unstoredCursor == nil {
		retained.prev, retained.next = retained, retained
		a.unstoredCursor = retained
	} else {
		tail := a.unstoredCursor.prev
		retained.prev, retained.next = tail, a.unstoredCursor
		tail.next, a.unstoredCursor.prev = retained, retained
	}
	retained.pair.append(retained)
	a.unstored[env.MessageID] = retained

	return nil
}

// stored drops the retained copy the Hub has confirmed. A receipt for a
// message this attempt never sent, or has already had confirmed, changes
// nothing at all.
func (a *liveAttempt) stored(messageID ids.MessageID) {
	a.mu.Lock()
	defer a.mu.Unlock()

	retained, held := a.unstored[messageID]
	if !held {
		return
	}

	delete(a.unstored, messageID)
	retained.pair.remove(retained)
	if retained.next == retained {
		a.unstoredCursor = nil
	} else {
		retained.prev.next, retained.next.prev = retained.next, retained.prev
		if a.unstoredCursor == retained {
			a.unstoredCursor = retained.next
		}
	}
	retained.prev, retained.next = nil, nil
}

// wireEnvelope projects a sealed envelope onto the frame the contract carries:
// the four signed fields exactly as Seal produced them, and the routing values
// read back out of the header they came from, so a projection cannot disagree
// with the bytes it summarises.
func wireEnvelope(sealed *envelope.Envelope) pairing.Envelope {
	header := sealed.Header

	return pairing.Envelope{
		HeaderCanonical: header.Canonical(),
		Encapsulation:   sealed.Encapsulation,
		Ciphertext:      sealed.Ciphertext,
		SenderSignature: sealed.SenderSignature,
		ProtocolVersion: header.ProtocolVersion,
		MessageID:       ids.MessageID(header.MessageID),
		AccountID:       ids.AccountID(header.AccountID),
		// The routing projection of the signed header's own manifest hash:
		// the Hub compares the two before it stores anything, and an envelope
		// that omitted it would disagree with every header there is.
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
