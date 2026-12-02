package announcement_responder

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

type relayAttachment struct {
	link       pairing.Link
	stop       chan struct{}
	done       chan struct{}
	stopOnce   sync.Once
	emissionMu sync.Mutex
	identity   *byte
}

func newRelayAttachment(link pairing.Link) *relayAttachment {
	return &relayAttachment{
		link:       link,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
		stopOnce:   sync.Once{},
		emissionMu: sync.Mutex{}, identity: new(byte),
	}
}

// attachmentMu serializes publication/withdrawal; joining never holds mu.
func (r *Relay) withdrawAttachment(expected *relayAttachment) {
	r.mu.Lock()
	current := r.attachment
	if expected != nil && current != expected {
		r.mu.Unlock()
		expected.stopOnce.Do(func() { close(expected.stop) })
		<-expected.done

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
	if current != nil {
		current.stopOnce.Do(func() { close(current.stop) })
		<-current.done
	}
}

func (r *Relay) retryLoop(attached *relayAttachment) {
	defer close(attached.done)
	for {
		r.mu.Lock()
		delay := r.retryAfter.Sub(r.retryNow())
		r.mu.Unlock()
		timer := time.NewTimer(max(delay, time.Nanosecond))
		select {
		case <-attached.stop:
			timer.Stop()

			return
		case <-timer.C:
			r.retryPass(attached)
		}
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
