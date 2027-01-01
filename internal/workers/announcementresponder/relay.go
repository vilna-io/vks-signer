package announcementresponder

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Envelopes is the identity capability the relay plane needs and no more: seal
// one envelope to a peer, open one from a peer. It cannot sign an artifact and
// cannot reach key material.
type Envelopes interface {
	SealEnvelope(
		ctx context.Context,
		header envelope.Header,
		recipient envelope.EncryptionPublicKey,
		plaintext []byte,
	) (*envelope.Envelope, error)
	OpenEnvelope(ctx context.Context, value *envelope.Envelope, sender identity.PublicKey) ([]byte, error)
}

// AdoptedAttempts answers for an attempt this process is NOT running, which is
// the only question the relay plane asks storage: a Hub relaying into an
// attempt no live registry knows is either talking about work that finished,
// or about work a restart destroyed, and those are two different answers.
type AdoptedAttempts interface {
	Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
}

// Relay is the process-owned registry of live native attempts and the one
// path an outbound envelope takes.
//
// It outlives any single session on purpose: an
// ordinary disconnect does not destroy a running computation, so the registry
// survives the reconnect and its retained envelopes are resent when the next
// session attaches. What it never survives is the PROCESS -- there is no
// persistence here at all, and that absence is what native_state_lost records.
//
// An attempt whose native run has finished (Quiesce) and was released while the
// Hub still had not confirmed some envelope it sent stays in the retry rotation,
// in lingering, with no other role: it is not running, accepts nothing and
// answers nothing. It leaves when the Hub confirms its last envelope, when its
// lease term ends, or when the process stops. Without it the last envelope of a
// ceremony that never reached the Hub would be lost with the run, and the peers
// waiting on it would wait for the whole lease.
type Relay struct {
	envelopes Envelopes
	adopted   AdoptedAttempts
	now       func() time.Time

	mu             sync.Mutex
	attempts       map[ids.AttemptID]*liveAttempt
	lingering      map[ids.AttemptID]*liveAttempt
	link           *Link
	attachmentMu   sync.Mutex
	attachment     *relayAttachment
	retryCursor    *liveAttempt
	retryAfter     time.Time
	retryNow       func() time.Time
	retryPreferred *retryPreference

	// stopped is set once by Stop before the shutdown sweep. Open checks it
	// under the same lock, preventing a call that resolved earlier from registering
	// after the sweep and retaining decrypted material until its lease expires.
	stopped bool

	// early counts the envelopes that arrived for an attempt this process is
	// not running, so the log line each one produces can be throttled.
	early atomic.Int64
}

// NewRelay builds the registry. It holds no session: one is published by the
// runtime for the life of each connection.
func NewRelay(envelopes Envelopes, adopted AdoptedAttempts, now func() time.Time) *Relay {
	return &Relay{
		envelopes: envelopes, adopted: adopted, now: now,
		mu:           sync.Mutex{},
		attempts:     make(map[ids.AttemptID]*liveAttempt),
		lingering:    make(map[ids.AttemptID]*liveAttempt),
		link:         nil,
		stopped:      false,
		early:        atomic.Int64{},
		attachmentMu: sync.Mutex{}, attachment: nil, retryCursor: nil,
		retryAfter: time.Time{}, retryNow: time.Now, retryPreferred: nil,
	}
}

// Attach publishes a session and offers a bounded retransmission pass for
// still-live attempts. Retransmission uses the original sealed envelope bytes.
// It starts no goroutine: the returned attachment is what the transport's retry
// strand calls for every later pass, and what withdraws the session.
func (r *Relay) Attach(link Link) Attachment {
	r.attachmentMu.Lock()
	defer r.attachmentMu.Unlock()
	r.withdrawAttachment(nil)
	r.mu.Lock()
	attached := newRelayAttachment(r, link)
	if r.stopped {
		r.mu.Unlock()

		return attached
	}
	r.attachment = attached
	r.link = &attached.link
	r.mu.Unlock()
	r.retryPass(attached)

	return attached
}

// relayPath names which half of the relay plane produced an answer, and the
// three are not bookkeeping: they can carry the same code and mean different
// things, so what the worker may do with an answer depends on where it came
// from.
type relayPath uint8

const (
	// relayPathUnset is the zero value and is never a valid answer. It exists
	// so that a relayAnswer nobody built through a constructor below cannot
	// pass for the safest-looking path by accident: a mislabelled answer is
	// how a live attempt gets ended by something that never authenticated.
	relayPathUnset relayPath = iota
	// relayShape is a frame refused on bytes nobody's key stands behind:
	// before the header decoded, before its projections agreed, or before the
	// signature over it verified. Its answer never names an attempt and never
	// ends one.
	relayShape
	// relayRow is an answer derived from the durable row of an attempt this
	// process is NOT running. It is a report about work already over, and it
	// is what stops the Hub redelivering.
	relayRow
	// relayLive answers input for a running attempt: authenticated input,
	// or the attempt's own deadline passing by this node's clock. Whether an
	// answer ends the attempt is the answer's own property (liveEnd).
	relayLive
)

// relayAnswer is what the relay plane produced for one inbound envelope: the
// frame to send, and which path produced it.
//
// It is built through the constructors below and nowhere else. The fields are
// independently assignable, and the whole safety of the plane rests on them
// agreeing: only the live path carries an end.
type relayAnswer struct {
	Frame *pairing.SignerFrame
	Path  relayPath
	// End is set when the answer ends the live attempt it is about; nil
	// leaves the attempt running.
	End *liveEnd
}

// liveEnd is how one answer of the live path ends its attempt: the attempt,
// named from the registry entry's own binding and never from the envelope,
// the outcome the row records, and, when the answer is the row's own verdict
// rather than the envelope's stream error, the subject it names.
type liveEnd struct {
	attemptID ids.AttemptID
	outcome   terminalOutcome
	// fromRow, when set, is the subject of the answer the row earns once it
	// is written; the envelope's own frame is then not sent.
	fromRow *pairing.AnswerSubject
}

// shapeAnswer is a refusal of bytes this signer could not authenticate.
func shapeAnswer(frame *pairing.SignerFrame) relayAnswer {
	return relayAnswer{Frame: frame, Path: relayShape, End: nil}
}

// rowAnswer is what the durable row of an attempt this process is not running
// earns. The frame may be nil: an attempt that has not begun here yet is
// answered with silence.
func rowAnswer(frame *pairing.SignerFrame) relayAnswer {
	return relayAnswer{Frame: frame, Path: relayRow, End: nil}
}

// liveAnswer is what the attempt this process is running answered about an
// envelope it authenticated. The frame may be nil: a saturated queue, a hole
// in the sender's sequence and an attempt closed underneath the delivery are
// all answered with silence.
func liveAnswer(frame *pairing.SignerFrame) relayAnswer {
	return relayAnswer{Frame: frame, Path: relayLive, End: nil}
}

// liveEnding is a live answer that ends its attempt.
func liveEnding(frame *pairing.SignerFrame, end liveEnd) relayAnswer {
	return relayAnswer{Frame: frame, Path: relayLive, End: &end}
}

// Stored releases the retained copy of an envelope the Hub confirms it holds.
// A receipt naming an attempt or a message this process is not holding changes
// nothing: it is a repeat, or it belongs to an attempt already over.
func (r *Relay) Stored(_ context.Context, receipt pairing.RelayReceipt) error {
	attempt, held := r.holder(receipt.AttemptID)
	if !held {
		return nil
	}

	attempt.stored(receipt.MessageID)
	r.retireIfDone(attempt)

	return nil
}

// Extend moves one live attempt's lease forward. It does nothing for an
// attempt this process is not, or not yet, running: an early control for an
// attempt that has not opened here yet and a late one for an attempt already
// gone both need no lease to move, and neither is an error -- the Hub's own
// deadline for either is still what the row or the next Open will honour.
func (r *Relay) Extend(attemptID ids.AttemptID, deadlineUnixMs int64) {
	attempt, live := r.attemptFor(attemptID)
	if !live {
		return
	}

	attempt.extend(deadlineUnixMs)
}

// Stop marks the registry itself as shutting down, refusing every Open from
// here on. It is separate from AbortNativeAttempts on purpose:
// that sweep is called repeatedly in this package's own tests, as a
// synchronous "has the attempt I am waiting for registered yet" probe
// (relay_live_test.go, product_live_test.go), and folding stopped into it
// would make the FIRST such probe — routinely issued before the attempt
// under test has opened at all — refuse every Open after it for the rest of
// the process, not just the ones a real shutdown means to refuse. Worker's
// own AbortNativeAttempts (service.go), the one this registry's caller
// actually reaches from the shutdown sequence, calls both; nothing here
// requires them to run together.
//
// Safe to call more than once and concurrently with Open: both take r.mu, and
// stopped only ever goes false-to-true, never back.
func (r *Relay) Stop() {
	r.attachmentMu.Lock()
	defer r.attachmentMu.Unlock()
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.withdrawAttachment(nil)
}

// AbortedAttempt names a live attempt this process ended: what the caller
// needs to move its row to a terminal state -- its id and its kind. The row
// itself is the persisting service's, not the registry's.
type AbortedAttempt struct {
	AttemptID ids.AttemptID
	Kind      account.AttemptKind
}

// AbortNativeAttempts ends every live computation and reports which attempts
// were running, so their rows can be moved to a terminal state.
//
// It is the native half of shutdown step 6. The database work
// belongs to the caller: this registry owns no transaction and no attempt
// row.
func (r *Relay) AbortNativeAttempts() []*AbortedAttempt {
	r.mu.Lock()

	live := r.live()

	// Closed BEFORE they leave the registry, and under the lock a delivery
	// takes to find one. That order is the whole guarantee: a delivery holding
	// a pointer it looked up a moment ago finds the attempt already closed and
	// answers nothing, where removing first would leave a window in which it
	// acknowledged a message to a computation that no longer exists — and the
	// Hub, holding that acknowledgement, would never redeliver it.
	for _, attempt := range live {
		attempt.abort()
	}

	// A finished attempt still waiting for the Hub's confirmation goes with the
	// process: its envelopes belong to a native state nothing can resume.
	for _, attempt := range r.lingering {
		attempt.abort()
	}

	r.attempts = make(map[ids.AttemptID]*liveAttempt)
	r.lingering = make(map[ids.AttemptID]*liveAttempt)
	r.retryCursor = nil
	r.retryPreferred = nil
	r.mu.Unlock()

	aborted := make([]*AbortedAttempt, 0, len(live))

	for _, attempt := range live {
		// Stopped and cancelled AFTER close, outside the lock: close is what
		// the registry's own race with a concurrent delivery needs under the
		// lock (above), but the run itself -- whatever is still inside
		// Send/Receive under opened.Context -- has been waiting on THIS,
		// not on close, all along. Without it, a session no goroutine is
		// waiting on any more would sit through its own
		// lease before this shutdown step's effect ever reached it. Stop
		// before cancel, matching Open's own release, so goleak never
		// observes an armed timer this attempt no longer owns.
		attempt.lease.Stop()
		attempt.cancel()

		aborted = append(aborted, abortedOf(attempt.binding))
	}

	return aborted
}

// Abort ends ONE live attempt: the native computation stops, every Receive
// still waiting is released, and the registry forgets it. What comes back is
// the attempt the caller must move terminal, or nil when this process was not
// running it at all.
func (r *Relay) Abort(attemptID ids.AttemptID) *AbortedAttempt {
	r.mu.Lock()
	attempt, live := r.attempts[attemptID]

	if live {
		// Closed under the same lock and before the removal, for the reason
		// AbortNativeAttempts states: once this returns, nothing can still
		// acknowledge a message into the attempt it ended.
		attempt.abort()
		delete(r.attempts, attemptID)
		r.removeRetryAttempt(attempt)
	} else if finished, waiting := r.lingering[attemptID]; waiting {
		finished.abort()
		r.retire(finished)
	}

	r.mu.Unlock()

	if !live {
		return nil
	}

	// Same reason as AbortNativeAttempts' own pair, and the same order:
	// close under the lock above is the registry's own guarantee, and
	// stop-then-cancel here is what actually ends the native call using
	// opened.Context, which nothing else does for a run no session is
	// waiting on any more.
	attempt.lease.Stop()
	attempt.cancel()

	return abortedOf(attempt.binding)
}

// abortedOf names the attempt of binding as ended.
func abortedOf(binding mpc.AttemptBinding) *AbortedAttempt {
	return &AbortedAttempt{AttemptID: binding.AttemptID, Kind: binding.Kind}
}

// Registered reports whether this process runs the attempt: a live run is
// registered from its Open until its release or abort.
func (r *Relay) Registered(attemptID ids.AttemptID) bool {
	_, live := r.attemptFor(attemptID)

	return live
}

// LiveDeadline is the deadline the lease of the attempt's live run is held
// to; false when this process runs no such attempt.
func (r *Relay) LiveDeadline(attemptID ids.AttemptID) (time.Time, bool) {
	attempt, live := r.attemptFor(attemptID)
	if !live {
		return time.Time{}, false
	}

	return time.UnixMilli(attempt.deadline()).UTC(), true
}

// Open registers an attempt over a verified roster after a fresh persisted-state
// check, made before the registration and again after it. Duplicate
// registrations are refused, including while results commit.
//
// Quiesce ends native transport activity; Release frees the registry slot after
// outcome handling. Keeping these separate prevents both duplicate execution
// during commit and decryption after the native computation has finished.
//
// The returned context survives session disconnects and ends through the attempt
// lease or Quiesce. Native calls must use it rather than the announcement context.
func (r *Relay) Open(
	ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
) (OpenedAttempt, error) {
	// Read outside r.mu; repository I/O must not hold the registry lock.
	refusal := r.refuseSettledRow(ctx, binding.AttemptID, "reading the attempt row before registering it")
	if refusal != nil {
		return OpenedAttempt{Transport: nil, Context: ctx, Quiesce: nil, Release: nil}, refusal
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	attempt := newLiveAttempt(runCtx, cancel, r, binding, roster, self, r.envelopes, r.now)

	r.mu.Lock()

	// Checked before the registration it guards, under the same lock
	// AbortNativeAttempts sets it under: a caller that resolved before the
	// shutdown sweep ran and reaches here after it finished would otherwise
	// register anyway, WithoutCancel having already stripped the one
	// cancellation that could have ended it, and run to its own lease rather
	// than this shutdown's bound -- for a signing attempt, holding its
	// already-decrypted share in memory the whole time.
	if r.stopped {
		r.mu.Unlock()
		attempt.lease.Stop()
		cancel()

		return OpenedAttempt{Transport: nil, Context: ctx, Quiesce: nil, Release: nil},
			werr.Wrapf(
				ErrRelayStopped,
				"this process is shutting down and refuses to start attempt %s",
				binding.AttemptID,
			)
	}

	if _, running := r.attempts[binding.AttemptID]; running {
		r.mu.Unlock()
		attempt.lease.Stop()
		cancel()

		// Context: ctx, not the zero value: a caller that used this without
		// checking the error would otherwise carry a nil context into cb-mpc
		// and fail deep inside it instead of at the call site it ignored.
		return OpenedAttempt{Transport: nil, Context: ctx, Quiesce: nil, Release: nil},
			werr.Wrapf(ErrJobBusy, "attempt %s is already running in this process", binding.AttemptID)
	}

	if finished, waiting := r.lingering[binding.AttemptID]; waiting {
		finished.abort()
		r.retire(finished)
	}

	r.attempts[binding.AttemptID] = attempt
	r.addRetryAttempt(attempt)
	r.mu.Unlock()

	refusal = r.settledOnceRegistered(ctx, binding.AttemptID)
	if refusal != nil {
		return OpenedAttempt{Transport: nil, Context: ctx, Quiesce: nil, Release: nil}, refusal
	}

	// Stop transport, lease and context when native execution returns, without
	// releasing its registry slot during the caller's outcome handling.
	quiesce := sync.OnceFunc(func() {
		attempt.close()

		// Stop before cancel, so goleak never observes an armed timer this
		// attempt no longer owns.
		attempt.lease.Stop()
		cancel()
	})

	// Remove only this registration. A late release must not delete another
	// run that reopened the same attempt ID after an abort.
	release := sync.OnceFunc(func() { r.forgetAttempt(attempt) })

	return OpenedAttempt{Transport: attempt, Context: runCtx, Quiesce: quiesce, Release: release}, nil
}

// Directory is the live session's discovery half. Resolving without a session
// is not a failure to retry around: there is no Hub to ask, and the control
// that started this attempt is still due there.
func (r *Relay) Directory() (Directory, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.link == nil {
		return nil, werr.Wrap(errors.Join(ErrNoHubSession, errorz.BackendFailure))
	}

	return r.link.Directory, nil
}

// settledOnceRegistered reads the row again once the attempt is registered.
// A unit that ended the row between Open's first read and the registration,
// and whose caller's Abort found nothing to end, is seen here: the attempt
// is aborted and refused, and never runs beside the run that replaced it.
// An Abort after the registration finds it registered.
func (r *Relay) settledOnceRegistered(ctx context.Context, attemptID ids.AttemptID) error {
	refusal := r.refuseSettledRow(ctx, attemptID, "reading the attempt row again once it is registered")
	if refusal != nil {
		r.Abort(attemptID)
	}

	return refusal
}

// refuseSettledRow checks for an outcome committed since admission. The registry
// membership check cannot detect a completed run whose slot was already freed.
// Keep database IO outside the relay lock so it cannot block envelope delivery.
// A missing row is not treated as a terminal outcome. read names which of
// Open's two reads this is, for the error of a read that fails.
func (r *Relay) refuseSettledRow(ctx context.Context, attemptID ids.AttemptID, read string) error {
	fresh, present, err := r.adopted.Attempt(ctx, attemptID)
	if err != nil {
		return werr.Wrapf(err, "%s", read)
	}

	if present && fresh.State.Terminal() {
		return werr.Wrapf(ErrAttemptRowSettled, "attempt %s is now %s", attemptID, fresh.State)
	}

	return nil
}

// deliver validates one inbound envelope against the live attempt it names and
// admits it, answering with the frame the outcome earns.
//
// A nil frame means "say nothing": a saturated queue, a hole in the sender's
// sequence, an attempt that has not begun here yet or one that closed
// underneath the delivery. The Hub retries all four by redelivering while the
// attempt is inside its deadline.
//
// The two SHAPE refusals below come first, and they answer without naming an
// attempt. Both are reachable by anything that can write bytes: the header is
// not yet known to decode, and the routing fields beside it are projections
// nobody signed. Each is INVALID_ENVELOPE about the message alone: the peer
// learns its bytes were refused, and no attempt is named by an unsigned claim.
func (r *Relay) deliver(ctx context.Context, env pairing.Envelope) (relayAnswer, error) {
	var none relayAnswer

	header, err := envelope.DecodeHeader(env.HeaderCanonical)
	if err != nil {
		//nolint:nilerr // the refusal IS the answer; a frame-scoped refusal never ends the session.
		return shapeAnswer(refuseShape("the relay envelope header did not decode", env.MessageID)), nil
	}

	if !projectionsAgree(env, header) {
		return shapeAnswer(refuseShape(
			"the relay envelope's routing fields disagree with its signed header",
			ids.MessageID(header.MessageID))), nil
	}

	attempt, live := r.attemptFor(ids.AttemptID(header.AttemptID))
	if !live {
		frame, unknownErr := r.answerForUnknownAttempt(ctx, header)
		if unknownErr != nil {
			return none, unknownErr
		}

		return rowAnswer(frame), nil
	}

	// The path is the attempt's OWN answer: what it produced before it could
	// authenticate the envelope is a shape refusal, and only what it produced
	// afterwards is a live one.
	return attempt.admit(env, header, r.now()), nil
}

func (r *Relay) attemptFor(attemptID ids.AttemptID) (*liveAttempt, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	attempt, live := r.attempts[attemptID]

	return attempt, live
}

// live snapshots the registry. The caller holds r.mu.
func (r *Relay) live() []*liveAttempt {
	live := make([]*liveAttempt, 0, len(r.attempts))
	for _, attempt := range r.attempts {
		live = append(live, attempt)
	}

	return live
}

// answerForUnknownAttempt uses durable state, not absence from memory, to
// answer an envelope of an attempt this process is not running: a terminal
// row earns the verdict it records (attemptVerdict), about the attempt the
// signed header names -- but only when that row is of the account the header
// names. A row of another account under the same attempt id is not a run this
// node holds for that account, and the envelope gets the silence of an
// attempt the node has not admitted.
//
// Missing, pending, or running rows receive no acknowledgement: envelopes may
// arrive before local control admission, and redelivery must remain possible.
// Succeeded rows also stay silent so a terminal refusal cannot invalidate a
// successful result whose response is still in flight.
func (r *Relay) answerForUnknownAttempt(
	ctx context.Context, header envelope.Header,
) (*pairing.SignerFrame, error) {
	about := signedCorrelation(header)

	adopted, present, err := r.adopted.Attempt(ctx, about.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the attempt a relay envelope names")
	}

	if !present || adopted.AccountID != about.AccountID {
		r.logEarlyEnvelope(about, "no attempt row of the account the header names")

		return nil, nil //nolint:nilnil // the attempt has not started here yet; the Hub redelivers.
	}

	if adopted.State == account.AttemptStateSucceeded || !adopted.State.Terminal() {
		r.logEarlyEnvelope(about, string(adopted.State))

		return nil, nil //nolint:nilnil // the deliberate silence explained above.
	}

	subject, err := pairing.AttemptSubject(about.AccountID, about.AttemptID)
	if err != nil {
		r.logEarlyEnvelope(about, string(adopted.State))

		return nil, nil //nolint:nilerr,nilnil // a header that names no session earns no answer.
	}

	return answerFrame(subject, attemptVerdict(adopted, frameEnvelope)), nil
}

// earlyEnvelopeBudget is how many unmatched envelopes one process describes in
// full before it starts counting instead. The line is one an untrusted Hub can
// ask for as fast as the socket allows, and the first few are the ones an
// operator actually needs.
const earlyEnvelopeBudget = 8

// logEarlyEnvelope records an envelope that arrived for an attempt this
// process is not running and was answered with silence. It is a debug line
// because it is ORDINARY: on a healthy stand every ceremony produces a few.
func (r *Relay) logEarlyEnvelope(about relayAbout, state string) {
	count := r.early.Add(1)
	if count > earlyEnvelopeBudget && count%earlyEnvelopeLogInterval != 0 {
		return
	}

	log.Debug().Str("attempt_id", about.AttemptID.String()).
		Str("message_id", about.MessageID.String()).
		Str("account_id", about.AccountID.String()).
		Str("attempt_state", state).Int64("seen_so_far", count).
		Msg("holding a relay envelope for an attempt this process is not running yet")
}

// earlyEnvelopeLogInterval is how often the counted ones are reported past the
// budget.
const earlyEnvelopeLogInterval = 1024

// projectionsAgree compares the routing fields the frame carries beside the
// signed header against the header itself.
//
// The header is the only thing this signer acts on, so the comparison is not
// how it learns where an envelope belongs -- it is how it refuses a Hub that
// routed one envelope while its recipient would have verified another.
func projectionsAgree(env pairing.Envelope, header envelope.Header) bool {
	return identifiersAgree(env, header) && bindingsAgree(env, header) && orderingAgrees(env, header)
}

func identifiersAgree(env pairing.Envelope, header envelope.Header) bool {
	return env.MessageID == ids.MessageID(header.MessageID) &&
		env.AccountID == ids.AccountID(header.AccountID) &&
		env.AttemptID == ids.AttemptID(header.AttemptID) &&
		env.SenderSignerID == ids.SignerID(header.SenderSignerID) &&
		env.RecipientSignerID == ids.SignerID(header.RecipientSignerID)
}

func bindingsAgree(env pairing.Envelope, header envelope.Header) bool {
	return env.Suite == header.Suite &&
		env.ProtocolVersion == header.ProtocolVersion &&
		env.KeyEpoch == header.KeyEpoch &&
		bytes.Equal(env.AccountManifestHash, []byte(header.AccountManifestHash))
}

func orderingAgrees(env pairing.Envelope, header envelope.Header) bool {
	return env.Round == header.Round &&
		env.Sequence == header.Sequence &&
		env.IssuedAtUnixMs == header.CreatedAtUnixMs &&
		env.ExpiresAtUnixMs == header.ExpiresAtUnixMs
}

// forgetAttempt frees the registry slot of an attempt whose outcome has been
// handled. A finished attempt the Hub has not fully confirmed keeps its place in
// the retry rotation as a lingering one; any other leaves it.
func (r *Relay) forgetAttempt(attempt *liveAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()

	id := attempt.binding.AttemptID
	if r.attempts[id] != attempt {
		return
	}

	delete(r.attempts, id)

	if attempt.owesEnvelopes() {
		r.lingering[id] = attempt
	} else {
		r.removeRetryAttempt(attempt)
	}

	r.retireSpent()
}

// holder finds the attempt a receipt is about: the running one, else the
// finished one still waiting for the Hub's confirmation.
func (r *Relay) holder(attemptID ids.AttemptID) (*liveAttempt, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if attempt, live := r.attempts[attemptID]; live {
		return attempt, true
	}

	attempt, waiting := r.lingering[attemptID]

	return attempt, waiting
}

// holds reports whether the registry still has a reason to offer for attempt.
// The caller holds r.mu.
func (r *Relay) holds(attempt *liveAttempt) bool {
	id := attempt.binding.AttemptID

	return r.attempts[id] == attempt || r.lingering[id] == attempt
}

// retireIfDone ends a finished attempt's stay once the Hub has confirmed its
// last envelope.
func (r *Relay) retireIfDone(attempt *liveAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.lingering[attempt.binding.AttemptID] == attempt && !attempt.owesEnvelopes() {
		r.retire(attempt)
	}
}

// retire removes a finished attempt from the registry and from the retry
// rotation. The caller holds r.mu.
func (r *Relay) retire(attempt *liveAttempt) {
	id := attempt.binding.AttemptID
	if r.lingering[id] != attempt {
		return
	}

	delete(r.lingering, id)
	r.removeRetryAttempt(attempt)
}
