package announcementresponder

import (
	"sync"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// These bound repeated offers only, not initial native sends or full network
// encoding. The existing queue and attempt lease bound recovery while
// control/receipt traffic retains its own writer path.
const (
	relayRetryInterval    = 500 * time.Millisecond
	relayRetryOffers      = 8
	relayRetryWireBytes   = 16 * 1024 * 1024
	relayRetryInspections = 64
)

type retainedEnvelope struct {
	envelope     pairing.Envelope
	nextEligible time.Time
	pair         *outboundPair
	pairPrev     *retainedEnvelope
	pairNext     *retainedEnvelope
	prev         *retainedEnvelope
	next         *retainedEnvelope
}

// Attachment is one session published to the relay, as the transport's retry
// strand drives it. The worker owns what a pass does and when the next one is
// due; the transport owns the timer and the goroutine, so a panic in a pass
// travels with the session's other strands instead of escaping them.
type Attachment interface {
	// Retry offers one bounded retransmission pass of the retained envelopes. It
	// does nothing before the next pass is due, after the session was withdrawn
	// and after a later session replaced it.
	Retry()
	// Due is how long until the next pass is due; zero or negative means now.
	Due() time.Duration
	// Withdraw unpublishes the session. A pass already offering finishes first.
	Withdraw()
}

type relayAttachment struct {
	relay      *Relay
	link       Link
	emissionMu sync.Mutex
	identity   *byte
}

func newRelayAttachment(relay *Relay, link Link) *relayAttachment {
	return &relayAttachment{
		relay:      relay,
		link:       link,
		emissionMu: sync.Mutex{}, identity: new(byte),
	}
}

func (a *relayAttachment) Retry() { a.relay.retryPass(a) }

// Due is the wait the strand sleeps. An attachment that is not the published one
// has nothing to offer and waits a whole interval, so a strand outliving its
// session's withdrawal never spins.
func (a *relayAttachment) Due() time.Duration {
	a.relay.mu.Lock()
	defer a.relay.mu.Unlock()

	if a.relay.attachment != a {
		return relayRetryInterval
	}

	return a.relay.retryAfter.Sub(a.relay.retryNow())
}

func (a *relayAttachment) Withdraw() {
	a.relay.attachmentMu.Lock()
	defer a.relay.attachmentMu.Unlock()
	a.relay.withdrawAttachment(a)
}

// attachmentMu serializes publication and withdrawal. Withdrawing waits for an
// offer in flight through emissionMu; a pass that starts afterwards finds
// another attachment, or none, and does nothing.
func (r *Relay) withdrawAttachment(expected *relayAttachment) {
	r.mu.Lock()
	current := r.attachment
	if expected != nil && current != expected {
		r.mu.Unlock()

		return
	}
	r.mu.Unlock()
	if current != nil {
		current.emissionMu.Lock()
	}
	r.mu.Lock()
	r.attachment, r.link = nil, nil
	r.mu.Unlock()
	if current != nil {
		current.emissionMu.Unlock()
	}
}

// Both circular lists reuse owning objects; removal updates the cursor in O(1).
func (r *Relay) addRetryAttempt(attempt *liveAttempt) {
	if r.retryCursor == nil {
		attempt.retryPrev, attempt.retryNext = attempt, attempt
		r.retryCursor = attempt

		return
	}
	tail := r.retryCursor.retryPrev
	attempt.retryPrev, attempt.retryNext = tail, r.retryCursor
	tail.retryNext, r.retryCursor.retryPrev = attempt, attempt
}

func (r *Relay) removeRetryAttempt(attempt *liveAttempt) {
	if attempt.retryNext == attempt {
		r.retryCursor = nil
	} else {
		attempt.retryPrev.retryNext, attempt.retryNext.retryPrev = attempt.retryNext, attempt.retryPrev
		if r.retryCursor == attempt {
			r.retryCursor = attempt.retryNext
		}
	}
	if r.retryPreferred != nil && r.retryPreferred.attempt == attempt {
		r.retryPreferred = nil
	}
	attempt.retryPrev, attempt.retryNext = nil, nil
}

type retrySelection struct {
	attempt  *liveAttempt
	retained *retainedEnvelope
}

// A deferral remembers routing only, never an otherwise released ciphertext.
type retryPreference struct {
	attempt *liveAttempt
	message ids.MessageID
}

type retryPassResult struct {
	inspected int
	offered   int
	wireBytes int
}

func (r *Relay) retryPass(attached *relayAttachment) retryPassResult {
	result := retryPassResult{inspected: 0, offered: 0, wireBytes: 0}
	r.mu.Lock()
	now := r.retryNow()
	if r.stopped || r.attachment != attached || now.Before(r.retryAfter) {
		r.mu.Unlock()

		return result
	}
	r.retryAfter = now.Add(relayRetryInterval)
	r.mu.Unlock()
	for result.inspected < relayRetryInspections && result.offered < relayRetryOffers {
		selected, present := r.selectRetry(attached)
		if !present {
			break
		}
		result.inspected++
		offer := r.offerRetry(attached, selected, relayRetryWireBytes-result.wireBytes)
		if offer.deferred {
			break
		}
		if offer.offered {
			result.offered++
			result.wireBytes += offer.wireBytes
		}
	}

	return result
}

func (r *Relay) selectRetry(attached *relayAttachment) (retrySelection, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retireSpent()
	if r.stopped || r.attachment != attached || r.retryCursor == nil {
		return retrySelection{attempt: nil, retained: nil}, false
	}
	if preferred := r.retryPreferred; preferred != nil {
		r.retryPreferred = nil
		preferred.attempt.mu.Lock()
		retained := preferred.attempt.unstored[preferred.message]
		preferred.attempt.mu.Unlock()

		return retrySelection{attempt: preferred.attempt, retained: retained}, true
	}
	attempt := r.retryCursor
	r.retryCursor = attempt.retryNext
	attempt.mu.Lock()
	defer attempt.mu.Unlock()
	retained := attempt.unstoredCursor
	if retained != nil {
		attempt.unstoredCursor = retained.next
	}

	return retrySelection{attempt: attempt, retained: retained}, true
}

// retireSpent drops the finished attempts whose lease term ended or that have
// nothing left to confirm, so the rotation never spends a pass on them. The
// caller holds r.mu.
func (r *Relay) retireSpent() {
	for _, waiting := range r.lingering {
		if !waiting.owesEnvelopes() {
			r.retire(waiting)
		}
	}
}

type retryOfferResult struct {
	wireBytes int
	offered   bool
	deferred  bool
}

// The admission check is immediately before the nonblocking sink. Withdrawal
// or a receipt can race one already admitted exact duplicate, never new bytes.
func (r *Relay) offerRetry(attached *relayAttachment, selected retrySelection, budget int) retryOfferResult {
	attached.emissionMu.Lock()
	defer attached.emissionMu.Unlock()

	return r.admitOutbound(attached, selected, budget, outboundRetry)
}

// Subtraction before addition makes budget accounting safe for every length.
func retryWireSize(env pairing.Envelope, budget int) (int, bool) {
	size := 0
	for _, field := range [][]byte{env.HeaderCanonical, env.Encapsulation, env.Ciphertext, env.SenderSignature} {
		if len(field) > budget-size {
			return 0, false
		}
		size += len(field)
	}

	return size, true
}
