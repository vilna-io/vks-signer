package announcementresponder

import (
	"context"
	"crypto/sha256"
	"sync"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Each bounded lane has a fixed set of workers for the session's lifetime.
// The reader enqueues frames without creating a goroutine per frame.

// controlQueue is the bounded keyed control lane: capacity distinct semantic
// keys, first-in-first-out across keys, and coalescing within one.
//
// Coalescing is decided by IDENTITY, not by key alone and not by the whole
// frame. Two frames under one key are the same due control when their identity
// digests agree; the timing the Hub restamps on every reconciliation pass is
// outside that digest, so its own re-announcement coalesces and the held
// control adopts the later deadline. Anything else under the same
// key is the Hub saying two different things about one resource, which is a
// protocol failure rather than an update.
type controlQueue struct {
	mu    sync.Mutex
	order []pairing.ControlKey
	// queued holds what is waiting; working holds what a strand has taken and
	// has not finished. BOTH are consulted, and that is the point: a key
	// deleted at pop leaves an exact duplicate arriving one instant later
	// free to run on the other strand, which is two concurrent reactions to
	// one announcement -- the thing the keyed lane exists to prevent.
	queued   map[pairing.ControlKey]heldControl
	working  map[pairing.ControlKey]heldControl
	capacity int
	// admitted carries one token per QUEUED KEY, which is what lets several
	// strands drain one lane without a condition variable: a strand that
	// holds a token is entitled to exactly one item, and a coalesced repeat
	// adds no token because it added no work.
	admitted chan struct{}
}

// heldControl is one announcement the lane holds -- waiting or in a strand's
// hands -- together with the digest that decides whether the next frame under
// its key is the same due control or a contradiction.
//
// deadline is tracked beside the control because a control already taken
// cannot be rewritten in the strand that holds it: a re-announcement extending
// the window is recorded here, which is where the next admission decision and
// this lane's own accounting read it from.
type heldControl struct {
	control  pairing.Control
	digest   [sha256.Size]byte
	deadline int64
}

// adopting returns this held control with the later of the two deadlines. The
// Hub extends a deadline as an attempt makes progress, and the extension is
// the one part of a re-announcement that must not be dropped.
func (h heldControl) adopting(deadline int64) heldControl {
	if deadline > h.deadline {
		h.deadline = deadline
		h.control.DeadlineUnixMs = deadline
	}

	return h
}

// admission is what the lane answers an offer with. The three refusals are
// different events with different answers on the wire, which is why this is
// not a bool.
type admission uint8

const (
	// admissionQueued means the announcement took a slot.
	admissionQueued admission = iota
	// admissionCoalesced means an identical announcement is already queued or
	// already being worked, so this frame added nothing. It is not a refusal:
	// the work is accepted, it simply exists once.
	admissionCoalesced
	// admissionFull means a NEW key could not be admitted; the answer is the
	// retryable overload error and the Hub's next reconciliation is the retry.
	admissionFull
	// admissionConflict means different bytes arrived under one semantic key;
	// it is a protocol conflict, not a duplicate to coalesce.
	admissionConflict
)

func newControlQueue(capacity int) *controlQueue {
	return &controlQueue{
		mu:       sync.Mutex{},
		order:    make([]pairing.ControlKey, 0, capacity),
		queued:   make(map[pairing.ControlKey]heldControl, capacity),
		working:  make(map[pairing.ControlKey]heldControl, capacity),
		capacity: capacity,
		admitted: make(chan struct{}, capacity),
	}
}

// offer admits control and says what became of it.
//
// Coalescing is by IDENTITY DIGEST, never by key alone. A re-announcement of
// something already queued -- or already in a strand's hands -- adds no work
// and takes no slot; it only extends the deadline, if the Hub extended it. A
// frame whose identity differs under the same key is not a re-announcement at
// all: accepting it would silently answer the announcement nobody chose, so it
// is refused as a conflict instead.
func (q *controlQueue) offer(control pairing.Control) admission {
	key := control.Key()
	digest := control.IdentityDigest()

	q.mu.Lock()
	defer q.mu.Unlock()

	if existing, waiting := q.queued[key]; waiting {
		if existing.digest != digest {
			return admissionConflict
		}

		q.queued[key] = existing.adopting(control.DeadlineUnixMs)

		return admissionCoalesced
	}

	if inFlight, working := q.working[key]; working {
		if inFlight.digest != digest {
			return admissionConflict
		}

		q.working[key] = inFlight.adopting(control.DeadlineUnixMs)

		return admissionCoalesced
	}

	// The bound is on keys this lane HOLDS, in either state: a key a strand is
	// still working occupies the same one slot it occupied while queued.
	if len(q.order)+len(q.working) >= q.capacity {
		return admissionFull
	}

	q.order = append(q.order, key)
	q.queued[key] = heldControl{control: control, digest: digest, deadline: control.DeadlineUnixMs}

	// Never blocks: the channel holds one slot per key the lane can hold, and
	// the guard above kept the key count inside that bound.
	q.admitted <- struct{}{}

	return admissionQueued
}

// take blocks until a control is available or ctx ends. The key it returns
// stays held until the caller reports it done.
func (q *controlQueue) take(ctx context.Context) (pairing.Control, bool) {
	for {
		select {
		case <-q.admitted:
		case <-ctx.Done():
			var none pairing.Control

			return none, false
		}

		control, ok := q.pop()
		if ok {
			return control, true
		}
	}
}

// done releases a key a strand has finished with. Until it is called the key
// still occupies its slot and still coalesces its own exact duplicates.
func (q *controlQueue) done(key pairing.ControlKey) {
	q.mu.Lock()
	defer q.mu.Unlock()

	delete(q.working, key)
}

func (q *controlQueue) pop() (pairing.Control, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.order) == 0 {
		var none pairing.Control

		return none, false
	}

	key := q.order[0]
	q.order = q.order[1:]

	entry := q.queued[key]
	delete(q.queued, key)
	q.working[key] = entry

	return entry.control, true
}

// deadlineOf reports the deadline the lane currently holds for the control of
// one ATTEMPT, in either state, and whether it holds such a control at all.
//
// It exists because a deadline adopted after a strand took its control is
// otherwise invisible: the strand's own copy was taken before the extension
// arrived, and nothing writes the extension anywhere else. The lookup is by
// attempt rather than by key because the question is asked about a SIBLING
// too — the attempt a fresh identifier is about to expire may be live in the
// other strand under a deadline only this lane holds.
//
// A linear scan of two maps the lane's own capacity bounds, on a path taken
// once per announcement.
func (q *controlQueue) deadlineOf(attemptID ids.AttemptID) (int64, bool) {
	if attemptID.IsZero() {
		return 0, false
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	// The LATEST of whatever the lane holds for this attempt, never the first
	// one a map iteration happens to yield. Two entries for one attempt are
	// not reachable today — one attempt, one control key — but the lane's own
	// coalescing rule is already "later wins", and answering by map order
	// would make the day that changes a nondeterministic bug rather than a
	// wrong one.
	latest, held := int64(0), false

	for _, entries := range []map[pairing.ControlKey]heldControl{q.queued, q.working} {
		for _, entry := range entries {
			if entry.control.AttemptID == attemptID && (!held || entry.deadline > latest) {
				latest, held = entry.deadline, true
			}
		}
	}

	return latest, held
}

// depth reports how many distinct keys are waiting to be taken.
func (q *controlQueue) depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()

	return len(q.order)
}

// held reports how many keys the lane holds in either state, which is what the
// capacity actually bounds.
func (q *controlQueue) held() int {
	q.mu.Lock()
	defer q.mu.Unlock()

	return len(q.order) + len(q.working)
}

// mpcItem is one unit of the relay lane. Envelopes and the Hub's own stored
// receipts share the lane so that a receipt can never overtake the envelope it
// acknowledges: the plane's ordering is the whole reason it has one strand.
type mpcItem struct {
	envelope *pairing.Envelope
	receipt  *pairing.RelayReceipt
	// terminal is an attempt-terminal condition the Hub reported. It travels
	// this lane rather than the reader's own goroutine because applying it is
	// database work, and because it must not overtake an envelope belonging to
	// the attempt it ends.
	terminal *pairing.ProtocolError
	// Lease extensions share the FIFO relay lane because they require database
	// work and must reach attempts occupying the control strand. A queued
	// extension does not take priority: an earlier envelope can still observe
	// an expired lease before the extension is applied.
	extend *leaseExtension
	// Abort must reach an attempt occupying the control strand without blocking
	// the reader on database work.
	abort *pairing.CeremonyAbort
}

// leaseExtension is what admitControl offers the relay lane instead of
// calling MPCReactions.ExtendLease directly: the identifier and the
// announced term, nothing else about a coalesced re-announcement being new.
type leaseExtension struct {
	attemptID       ids.AttemptID
	announcedUnixMs int64
}

// mpcQueue is the bounded ordered relay ingress. A saturated lane is not
// acknowledged and the Hub redelivers while the attempt is inside its deadline,
// so offer never blocks and never drops an item
// it has already taken.
type mpcQueue struct {
	items chan mpcItem
}

func newMPCQueue(capacity int) *mpcQueue {
	return &mpcQueue{items: make(chan mpcItem, capacity)}
}

// offer admits one item, reporting false when the lane is saturated.
func (q *mpcQueue) offer(item mpcItem) bool {
	select {
	case q.items <- item:
		return true
	default:
		return false
	}
}

// take blocks until an item is available or ctx ends.
func (q *mpcQueue) take(ctx context.Context) (mpcItem, bool) {
	select {
	case item := <-q.items:
		return item, true
	case <-ctx.Done():
		var none mpcItem

		return none, false
	}
}

// backupQueue is the bounded backup lane: the backup frames a session holds
// for its one backup strand, a first-in-first-out list per turn and the turns
// served one after the other, so a hub flooding one vault's rounds cannot
// keep another vault's waiting behind them. A round frame takes its turn by
// its vault version, a try abort and a restore frame, which name none, by
// their account, and an inventory request by its vault
// (pairing.BackupFrame.Turn), so a hub flooding one account's restore frames
// or one vault's inventory requests cannot keep a round of another vault
// waiting either.
//
// It holds at most capacity frames, the one the strand is handling included:
// the memory a hub can make it hold is capacity times the largest frame the
// relay contract lets it send (4 MiB), whatever it sends and however fast. A
// frame offered to a full queue is dropped, never waited for, so the reader
// goes straight back to the stream; the hub repeats what is still due.
//
// A frame is held under its key (pairing.BackupKey: class, account, round;
// for a try abort and a restore bundle class, account, attempt; for a
// restore request class, account, attempt, seat; for an inventory request
// class, vault, account).
// A frame offered under a key already waiting replaces the waiting one in its
// place, so a repeated round takes no second place and the later frame is
// the one handled. A frame offered under the key the strand is handling is
// dropped: its round is being worked, and the hub repeats it if it is still
// due once the strand is done.
type backupQueue struct {
	mu       sync.Mutex
	capacity int
	// waiting holds the frames not yet taken, by key; vaults holds each
	// turn's keys in arrival order, and turn the turns with a frame
	// waiting, in the order they are served.
	waiting map[pairing.BackupKey]pairing.BackupFrame
	vaults  map[string][]pairing.BackupKey
	turn    []string
	// working holds the keys the strand took and has not reported done.
	working map[pairing.BackupKey]struct{}
	// ready carries one token per waiting frame: a replacement adds none,
	// and the capacity bounds the tokens, so a send on it never blocks.
	ready chan struct{}
}

func newBackupQueue(capacity int) *backupQueue {
	return &backupQueue{
		mu:       sync.Mutex{},
		capacity: capacity,
		waiting:  make(map[pairing.BackupKey]pairing.BackupFrame, capacity),
		vaults:   make(map[string][]pairing.BackupKey),
		turn:     make([]string, 0, capacity),
		working:  make(map[pairing.BackupKey]struct{}, 1),
		ready:    make(chan struct{}, capacity),
	}
}

// offer admits one frame, reporting false when it was dropped: the queue is
// full, or the frame's round is the one being handled. It never blocks.
func (q *backupQueue) offer(frame pairing.BackupFrame) bool {
	key := frame.Key()

	q.mu.Lock()
	defer q.mu.Unlock()

	if _, held := q.working[key]; held {
		return false
	}

	if _, held := q.waiting[key]; held {
		// The later frame takes the earlier one's place; the earlier one is
		// gone with it.
		q.waiting[key] = frame

		return true
	}

	if len(q.waiting)+len(q.working) >= q.capacity {
		return false
	}

	vault := frame.Turn()
	if len(q.vaults[vault]) == 0 {
		q.turn = append(q.turn, vault)
	}

	q.vaults[vault] = append(q.vaults[vault], key)
	q.waiting[key] = frame
	q.ready <- struct{}{}

	return true
}

// pop hands out the next waiting frame, or reports there is none: the oldest
// frame of the turn that is next. The strand runs it once it took a
// token from ready. The frame's key stays held until the strand reports it
// done.
func (q *backupQueue) pop() (pairing.BackupFrame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.turn) == 0 {
		var none pairing.BackupFrame

		return none, false
	}

	vault := q.turn[0]
	q.turn = q.turn[1:]

	keys := q.vaults[vault]
	key := keys[0]
	keys[0] = ""

	if rest := keys[1:]; len(rest) > 0 {
		q.vaults[vault] = rest
		q.turn = append(q.turn, vault)
	} else {
		delete(q.vaults, vault)
	}

	frame := q.waiting[key]
	delete(q.waiting, key)
	q.working[key] = struct{}{}

	return frame, true
}

// done releases the place of a frame the strand has finished with.
func (q *backupQueue) done(key pairing.BackupKey) {
	q.mu.Lock()
	defer q.mu.Unlock()

	delete(q.working, key)
}

// held reports how many frames the queue holds, waiting or being handled,
// which is what its capacity bounds.
func (q *backupQueue) held() int {
	q.mu.Lock()
	defer q.mu.Unlock()

	return len(q.waiting) + len(q.working)
}
