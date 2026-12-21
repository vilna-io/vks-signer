package announcementresponder

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// policyFetchBudget bounds one policy fetch from the call to the Hub to the
// record that follows it. It is a constant, not a setting: the fetch is one
// small unary call and one row write, off the session path, and a fetch that
// runs out of it is logged and asked again after the next handshake. Nothing
// an operator would tune depends on it.
const policyFetchBudget = 10 * time.Second

// errPolicyUnverified is the leaf of every policy this signer does not store.
var errPolicyUnverified = errors.New("the Hub's support policy did not verify")

// policyFetches is the state of the support policy fetch: whether one is
// running, when the last one started, and how to stop it.
//
// A fetch runs in its own goroutine so that it never delays the handshake that
// triggered it and never ends or blocks a session: the session neither waits
// for it nor learns how it went. At most one runs at a time, and one that would
// start sooner than the minimum interval after the last start is skipped. stop
// cancels a running fetch and waits for it, which is how the supervisor leaves
// no goroutine behind.
type policyFetches struct {
	mu        sync.Mutex
	running   bool
	stopped   bool
	lastStart time.Time
	cancel    context.CancelFunc
	done      sync.WaitGroup
}

func newPolicyFetches() *policyFetches {
	return &policyFetches{
		mu:        sync.Mutex{},
		running:   false,
		stopped:   false,
		lastStart: time.Time{},
		cancel:    nil,
		done:      sync.WaitGroup{},
	}
}

// begin claims the next fetch at now and returns its context, or reports false
// when a fetch is running, the last one started less than interval ago, or the
// supervisor stopped. The context is detached from ctx's cancellation, because
// the attempt that triggered the fetch may end at once (a refusal does), and
// carries the fetch budget instead.
func (p *policyFetches) begin(
	ctx context.Context,
	now time.Time,
	interval time.Duration,
) (context.Context, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.stopped || p.running {
		return nil, false
	}

	if !p.lastStart.IsZero() && now.Sub(p.lastStart) < interval {
		return nil, false
	}

	fetchContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyFetchBudget)

	p.running = true
	p.lastStart = now
	p.cancel = cancel
	p.done.Add(1)

	return fetchContext, true
}

// end releases the fetch begin claimed.
func (p *policyFetches) end() {
	p.mu.Lock()
	cancel := p.cancel
	p.running = false
	p.cancel = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	p.done.Done()
}

// stop refuses every later fetch, cancels a running one and waits for it.
func (p *policyFetches) stop() {
	p.mu.Lock()
	p.stopped = true
	cancel := p.cancel
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	p.done.Wait()
}

// fetchPolicy starts a fetch of the paired Hub's support policy after a
// handshake outcome, unless one is running or started inside the minimum
// interval. It returns at once. The caller records the Hub's answer first, so
// the record the policy is stored beside normally exists.
func (s *Supervisor) fetchPolicy(ctx context.Context, pinned *pairing.HubPairing) {
	if s.deps.Policy == nil {
		return
	}

	fetchContext, started := s.policy.begin(ctx, s.clock(), s.deps.Config.HubPolicyMinInterval)
	if !started {
		return
	}

	go func() {
		defer s.policy.end()

		s.refreshPolicy(fetchContext, pinned)
	}()
}

// refreshPolicy fetches, verifies and records the policy. Every failure is
// logged and changes nothing else: the stored policy stays, the session and the
// retry schedule do not hear of it, and a later handshake fetches again. The
// log never carries the policy itself, only its issue time and line count.
func (s *Supervisor) refreshPolicy(ctx context.Context, pinned *pairing.HubPairing) {
	signed, err := s.deps.Policy.FetchPolicy(ctx, pinned.Endpoint)
	if err != nil {
		log.Info().Err(err).
			Msg("fetching the Hub's support policy failed; the stored policy stays and a later handshake fetches again")

		return
	}

	policy, err := verifyPolicy(signed, pinned)
	if err != nil {
		log.Warn().Err(err).Msg("the Hub's support policy did not verify; nothing was stored")

		return
	}

	// The bytes stored are the ones the signature stands over, re-encoded from
	// the decoded policy, so a reader that decodes and verifies them again gets
	// the same answer this signer did.
	record, err := s.deps.Support.RecordPolicy(ctx, pinned.HubID, pairing.SupportPolicy{
		Signed: pairing.SignedArtifact{
			Canonical:         policy.Canonical(),
			IdentitySignature: signed.IdentitySignature,
		},
		IssuedAtUnixMs: policy.IssuedAtUnixMs,
	})
	if err != nil {
		log.Warn().Err(err).
			Msg("recording the Hub's support policy failed; the stored policy stays and a later handshake fetches again")

		return
	}

	// A policy no newer than the stored one is the usual answer, and one with
	// no recorded answer to go beside is dropped until the next fetch: neither
	// is news for the operator.
	if record != pairing.PolicyRecordStored {
		log.Debug().Str("policy_record", record.String()).
			Int64("issued_at_unix_ms", policy.IssuedAtUnixMs).
			Int("lines", len(policy.Lines)).
			Msg("recorded the Hub's support policy")

		return
	}

	log.Info().Str("policy_record", record.String()).
		Int64("issued_at_unix_ms", policy.IssuedAtUnixMs).
		Int("lines", len(policy.Lines)).
		Msg("recorded the Hub's support policy")
}

// verifyPolicy decides whether a fetched policy is the paired Hub's, in this
// order:
//
//  1. DecodePolicy reads the bytes and runs Validate, so malformed bytes are
//     named as malformed rather than as a signature failure;
//  2. the signature from the response is attached, because the canonical bytes
//     do not carry it, and Verify checks it under the pinned Hub key;
//  3. the Hub id the policy names must be the paired Hub's: a policy that
//     another Hub signed with the same key is not this Hub's policy.
//
// Whether the policy is newer than the stored one is the record's to decide.
func verifyPolicy(signed pairing.SignedArtifact, pinned *pairing.HubPairing) (*support.Policy, error) {
	policy, err := support.DecodePolicy(signed.Canonical)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errPolicyUnverified, err), "decoding the Hub's support policy")
	}

	policy.IdentitySignature = signed.IdentitySignature

	err = policy.Verify(identity.PublicKey(pinned.IdentityPublicKey))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errPolicyUnverified, err), "verifying the Hub's support policy")
	}

	if policy.HubID != pinned.HubID.UUID() {
		return nil, werr.Wrapf(errPolicyUnverified, "the policy names another Hub than the paired one")
	}

	return policy, nil
}
