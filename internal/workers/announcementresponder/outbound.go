package announcementresponder

import (
	"sync"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

type outboundMode uint8

const (
	outboundInitial outboundMode = iota
	outboundRetry
)

// sendMu guards one recipient's sealing and failure. Delivery fields use the
// attempt mutex; no registry mutex spans crypto or a sink.
type outboundPair struct {
	sendMu       sync.Mutex
	failure      error
	head         *retainedEnvelope
	tail         *retainedEnvelope
	pending      *retainedEnvelope
	attachment   *byte
	recovering   bool
	nextEligible time.Time
}

func newOutboundPair() *outboundPair {
	return &outboundPair{sendMu: sync.Mutex{}, failure: nil, head: nil, tail: nil,
		pending: nil, attachment: nil, recovering: false, nextEligible: time.Time{}}
}

func (p *outboundPair) append(retained *retainedEnvelope) {
	retained.pairPrev = p.tail
	if p.tail == nil {
		p.head = retained
	} else {
		p.tail.pairNext = retained
	}
	p.tail = retained
	if p.pending == nil {
		p.pending = retained
	}
}

func (p *outboundPair) remove(retained *retainedEnvelope) {
	if retained.pairPrev == nil {
		p.head = retained.pairNext
	} else {
		retained.pairPrev.pairNext = retained.pairNext
	}
	if retained.pairNext == nil {
		p.tail = retained.pairPrev
	} else {
		retained.pairNext.pairPrev = retained.pairPrev
	}
	if p.pending == retained {
		p.pending = retained.pairNext
	}
	if p.pending == nil {
		p.recovering = false
	}
	retained.pairPrev, retained.pairNext = nil, nil
}

// New sends never bypass an attachment's bounded recovery pass. On the same
// attachment an earlier rejected first offer gets the freed slot first.
func (r *Relay) offerNew(attempt *liveAttempt, env pairing.Envelope) {
	r.mu.Lock()
	attached := r.attachment
	r.mu.Unlock()
	if attached == nil {
		return
	}
	attached.emissionMu.Lock()
	defer attached.emissionMu.Unlock()
	attempt.mu.Lock()
	retained := attempt.unstored[env.MessageID]
	attempt.mu.Unlock()
	selected := retrySelection{attempt: attempt, retained: retained}
	budget := relayRetryWireBytes
	for range relayRetryOffers {
		result := r.admitOutbound(attached, selected, budget, outboundInitial)
		if !result.offered {
			return
		}
		budget -= result.wireBytes
	}
}

// Only the retained, nonblocking local enqueue is fenced by emissionMu.
// Stored may be delivered synchronously by an in-process test link, so neither
// the registry nor attempt mutex remains held while calling the sink.
func (r *Relay) admitOutbound(
	attached *relayAttachment, selected retrySelection, budget int, mode outboundMode,
) retryOfferResult {
	retained, size, deferred := r.prepareOutbound(attached, selected, budget, mode)
	if deferred {
		r.mu.Lock()
		r.retryPreferred = &retryPreference{attempt: selected.attempt, message: retained.envelope.MessageID}
		r.mu.Unlock()

		return retryOfferResult{wireBytes: 0, offered: false, deferred: true}
	}
	if retained == nil {
		return retryOfferResult{wireBytes: 0, offered: false, deferred: false}
	}
	env := retained.envelope
	//nolint:exhaustruct_v5 // only the exact retained envelope arm is present.
	accepted := attached.link.Send(pairing.SignerFrame{Kind: pairing.SignerFrameEnvelope, Envelope: &env})
	if !accepted {
		return retryOfferResult{wireBytes: 0, offered: false, deferred: false}
	}
	selected.attempt.mu.Lock()
	retained.pair.admitted(retained, r.retryNow())
	selected.attempt.mu.Unlock()

	return retryOfferResult{wireBytes: size, offered: true, deferred: false}
}

// A non-nil result owns the attempt mutex; the caller releases it before any sink.
func (r *Relay) lockOutbound(attached *relayAttachment, selected retrySelection) *liveAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.attachment != attached || selected.attempt == nil || !r.holds(selected.attempt) {
		return nil
	}
	selected.attempt.mu.Lock()

	return selected.attempt
}

func (r *Relay) prepareOutbound(
	attached *relayAttachment, selected retrySelection, budget int, mode outboundMode,
) (*retainedEnvelope, int, bool) {
	attempt := r.lockOutbound(attached, selected)
	if attempt == nil {
		return nil, 0, false
	}
	defer attempt.mu.Unlock()
	original := selected.retained
	if original == nil || attempt.unstored[original.envelope.MessageID] != original {
		return nil, 0, false
	}
	now := r.retryNow()
	retained := original.pair.selectPending(attached, original, mode, now)
	if !attempt.outboundEligible(retained, mode, now) {
		return nil, 0, false
	}
	size, fits := retryWireSize(retained.envelope, budget)

	return retained, size, !fits
}

func (p *outboundPair) selectPending(
	attached *relayAttachment, original *retainedEnvelope, mode outboundMode, now time.Time,
) *retainedEnvelope {
	if p.attachment != attached.identity {
		p.attachment, p.pending = attached.identity, p.head
		p.recovering = mode == outboundRetry || p.head != original
	}
	if mode == outboundInitial && p.recovering {
		return nil
	}
	if p.pending == nil && mode == outboundRetry && !now.Before(p.nextEligible) {
		p.pending, p.recovering = p.head, true
	}

	return p.pending
}

// outboundEligible says whether an envelope may be offered now. A finished
// attempt (closed by Quiesce, its run context cancelled with it) still offers
// what the Hub has not confirmed, until its lease term ends; an aborted one, or
// one whose lease ran out while its run was live, offers nothing.
func (a *liveAttempt) outboundEligible(retained *retainedEnvelope, mode outboundMode, now time.Time) bool {
	if retained == nil || a.aborted || (!a.closed && a.ctx.Err() != nil) {
		return false
	}
	if mode == outboundRetry && now.Before(retained.nextEligible) {
		return false
	}
	windowNow := a.now().UnixMilli()

	return windowNow < a.deadlineUnixMs && windowNow < retained.envelope.ExpiresAtUnixMs
}

func (p *outboundPair) admitted(retained *retainedEnvelope, now time.Time) {
	retained.nextEligible = now.Add(relayRetryInterval)
	if p.pending == retained {
		p.pending = retained.pairNext
	}
	if p.pending == nil {
		p.recovering = false
		p.nextEligible = now.Add(relayRetryInterval)
	}
}
