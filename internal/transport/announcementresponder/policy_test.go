package announcementresponder_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// policyDetail is the text every test policy carries on its line. No log line
// may repeat it: the log names a policy by its issue time and line count only.
const policyDetail = "POLICY-DETAIL-THAT-STAYS-OUT-OF-THE-LOG"

// fakePolicySource is the Hub's support policy call: answers in order (the
// last repeats), an optional gate that holds every call until released, and
// what it was asked.
type fakePolicySource struct {
	mu        sync.Mutex
	answers   []policyAnswer
	calls     int
	endpoints []string
	held      int
	cancelled int
	gate      chan struct{}
}

type policyAnswer struct {
	signed pairing.SignedArtifact
	err    error
}

func newFakePolicySource() *fakePolicySource {
	return &fakePolicySource{
		mu: sync.Mutex{}, answers: nil, calls: 0, endpoints: nil, held: 0, cancelled: 0, gate: nil,
	}
}

func (f *fakePolicySource) FetchPolicy(ctx context.Context, endpoint string) (pairing.SignedArtifact, error) {
	f.mu.Lock()
	answer := f.answers[min(f.calls, len(f.answers)-1)]
	f.calls++
	f.endpoints = append(f.endpoints, endpoint)
	gate := f.gate
	f.mu.Unlock()

	if gate != nil {
		f.hold(1)
		defer f.hold(-1)

		select {
		case <-gate:
		case <-ctx.Done():
			f.mu.Lock()
			f.cancelled++
			f.mu.Unlock()

			return pairing.SignedArtifact{}, ctx.Err()
		}
	}

	return answer.signed, answer.err
}

func (f *fakePolicySource) hold(delta int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.held += delta
}

// holdCalls makes every later call wait for the returned release.
func (f *fakePolicySource) holdCalls() func() {
	gate := make(chan struct{})

	f.mu.Lock()
	f.gate = gate
	f.mu.Unlock()

	var once sync.Once

	return func() { once.Do(func() { close(gate) }) }
}

func (f *fakePolicySource) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

func (f *fakePolicySource) heldCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.held
}

func (f *fakePolicySource) cancelledCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.cancelled
}

func (f *fakePolicySource) askedEndpoints() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.endpoints...)
}

// policyFrom is a policy as a Hub serves it: canonical bytes and the signature
// over them, signed by signing and naming hubID.
func policyFrom(
	t *testing.T, signing identity.PrivateKey, hubID ids.HubID, issuedAtUnixMs int64,
) pairing.SignedArtifact {
	t.Helper()

	policy, err := support.NewPolicy(signing, hubID.UUID(), issuedAtUnixMs, []support.PolicyLine{{
		Line:                   support.Line{Major: 0, Minor: 10},
		LatestPatch:            2,
		ReleasedAtUnixMs:       1_700_000_000_000,
		SupportedUntilUnixMs:   0,
		MinimumPatch:           0,
		MinimumPatchFromUnixMs: 0,
		Detail:                 policyDetail,
	}})
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: policy.Canonical(), IdentitySignature: policy.IdentitySignature}
}

// The paired Hub's policy for the paired Hub, signed with the pinned key.
func (h hubKeys) policy(t *testing.T, issuedAtUnixMs int64) policyAnswer {
	t.Helper()

	return policyAnswer{signed: policyFrom(t, h.private, h.id, issuedAtUnixMs), err: nil}
}

// policyHarness is a harness whose supervisor fetches from source.
func policyHarness(
	t *testing.T, source *fakePolicySource, tune func(*announcementresponder.Config),
) (*harness, *fakeDialer) {
	t.Helper()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, tune)
	self.pairings.appear()
	self.expectMaybeSessions(t)
	self.usePolicySource(source)

	return self, dialer
}

// reconnectAndShake ends session index from the Hub's side and completes the
// handshake of the one that replaces it.
func (h *harness) reconnectAndShake(t *testing.T, dialer *fakeDialer, index int) {
	t.Helper()

	dialer.stream(t, index).failReads(io.EOF)
	h.handshake(t, h.redialed(t, index+1))
	synctest.Wait()
}

// After an accepted hello the policy is fetched from the paired endpoint,
// verified and stored as the bytes the signature stands over, with its issue
// time; the session serves meanwhile.
func TestAnAcceptedHelloFetchesAndStoresTheHubsPolicy(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, nil)
		served := self.hub.policy(t, 1_800_000_000_000)
		source.answers = []policyAnswer{served}

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()

		require.Equal(t, []string{"hub.invalid:9443"}, source.askedEndpoints())
		require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordStored}, self.support.policyOutcomes())
		require.Equal(t, &pairing.SupportPolicy{Signed: served.signed, IssuedAtUnixMs: 1_800_000_000_000},
			self.support.storedPolicy())
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// A policy is stored only if the pinned key signed exactly these bytes and it
// names the paired Hub. Anything else is dropped, and the session it followed
// serves on as if nothing was fetched.
func TestAPolicyThatDoesNotVerifyIsNotStored(t *testing.T) {
	t.Parallel()

	_, otherKey, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name   string
		answer func(t *testing.T, hub hubKeys) policyAnswer
	}{
		{name: "signed by another key", answer: func(t *testing.T, hub hubKeys) policyAnswer {
			t.Helper()

			return policyAnswer{signed: policyFrom(t, otherKey, hub.id, 1_800_000_000_000), err: nil}
		}},
		{name: "for another hub", answer: func(t *testing.T, hub hubKeys) policyAnswer {
			t.Helper()

			return policyAnswer{signed: policyFrom(t, hub.private, oneByteOff(hub.id), 1_800_000_000_000), err: nil}
		}},
		{name: "with the signature of another policy", answer: func(t *testing.T, hub hubKeys) policyAnswer {
			t.Helper()

			signed := policyFrom(t, hub.private, hub.id, 1_800_000_000_000)
			signed.IdentitySignature = policyFrom(t, hub.private, hub.id, 1_900_000_000_000).IdentitySignature

			return policyAnswer{signed: signed, err: nil}
		}},
		{name: "unsigned", answer: func(t *testing.T, hub hubKeys) policyAnswer {
			t.Helper()

			signed := policyFrom(t, hub.private, hub.id, 1_800_000_000_000)
			signed.IdentitySignature = nil

			return policyAnswer{signed: signed, err: nil}
		}},
		{name: "of malformed bytes", answer: func(t *testing.T, hub hubKeys) policyAnswer {
			t.Helper()

			signed := policyFrom(t, hub.private, hub.id, 1_800_000_000_000)
			signed.Canonical = signed.Canonical[:len(signed.Canonical)-1]

			return policyAnswer{signed: signed, err: nil}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				source := newFakePolicySource()
				self, dialer := policyHarness(t, source, nil)
				source.answers = []policyAnswer{tc.answer(t, self.hub)}

				self.start(t)
				self.handshake(t, dialer.stream(t, 0))
				synctest.Wait()

				require.Equal(t, 1, source.callCount())
				require.Empty(t, self.support.policyOutcomes(), "a policy that did not verify reached the record")
				require.Nil(t, self.support.storedPolicy())
				require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
				require.Equal(t, 1, dialer.callCount(), "a policy that did not verify ended the session")
			})
		})
	}
}

// The record keeps the newest policy: one issued earlier than the stored one,
// or at the same time, is reported not newer and replaces nothing; a later one
// does.
func TestAPolicyNoNewerThanTheStoredOneDoesNotReplaceIt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, func(c *announcementresponder.Config) {
			c.HubPolicyMinInterval = time.Nanosecond
		})
		source.answers = []policyAnswer{
			self.hub.policy(t, 1_800_000_000_000),
			self.hub.policy(t, 1_700_000_000_000),
			self.hub.policy(t, 1_800_000_000_000),
			self.hub.policy(t, 1_900_000_000_000),
		}

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()

		for index := range 3 {
			self.reconnectAndShake(t, dialer, index)
		}

		require.Equal(t, 4, source.callCount())
		require.Equal(t, []pairing.PolicyRecord{
			pairing.PolicyRecordStored, pairing.PolicyRecordNotNewer,
			pairing.PolicyRecordNotNewer, pairing.PolicyRecordStored,
		}, self.support.policyOutcomes())
		require.Equal(t, int64(1_900_000_000_000), self.support.storedPolicy().IssuedAtUnixMs)
	})
}

// A fetch that fails changes nothing: the stored policy stays and the session
// serves on.
func TestAFailedFetchKeepsTheStoredPolicyAndTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, func(c *announcementresponder.Config) {
			c.HubPolicyMinInterval = time.Nanosecond
		})
		stored := self.hub.policy(t, 1_800_000_000_000)
		source.answers = []policyAnswer{stored, {signed: pairing.SignedArtifact{}, err: errors.New("unavailable")}}

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()
		self.reconnectAndShake(t, dialer, 0)

		require.Equal(t, 2, source.callCount())
		require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordStored}, self.support.policyOutcomes())
		require.Equal(t, stored.signed, self.support.storedPolicy().Signed)

		before := heartbeatsOn(dialer.stream(t, 1))
		time.Sleep(5 * tick)
		synctest.Wait()

		require.Greater(
			t,
			heartbeatsOn(dialer.stream(t, 1)),
			before,
			"the session stopped serving after a failed fetch",
		)
		require.Equal(t, 2, dialer.callCount(), "a failed fetch ended the session")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// A signer reconnecting often does not fetch as often: a handshake inside the
// minimum interval after the last fetch started fetches nothing, and the first
// one after it fetches again.
func TestNoSecondFetchStartsInsideTheMinimumInterval(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, func(c *announcementresponder.Config) {
			c.HubPolicyMinInterval = 10 * time.Minute
			c.HeartbeatInterval = time.Minute
		})
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()
		require.Equal(t, 1, source.callCount())

		self.reconnectAndShake(t, dialer, 0)
		require.Equal(t, 1, source.callCount(), "a handshake inside the minimum interval fetched again")

		time.Sleep(10 * time.Minute)
		self.reconnectAndShake(t, dialer, 1)
		require.Equal(t, 2, source.callCount(), "the first handshake after the minimum interval did not fetch")
	})
}

// A verified refusal is a handshake outcome too: the policy is what tells the
// operator which releases the Hub accepts, so it is fetched and stored after
// a refusal as after an admission.
func TestAVerifiedRefusalIsFollowedByAPolicyFetch(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, nil)
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)
		stream.push(t, self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce).frame(t))
		synctest.Wait()

		require.Equal(t, 1, source.callCount())
		require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordStored}, self.support.policyOutcomes())
		require.Equal(t, announcementresponder.StatusBackoff, self.supervisor.Status())
	})
}

// A refusal that does not verify is an ordinary failed attempt and fetches
// nothing: there was no handshake outcome.
func TestAnUnverifiedRefusalFetchesNoPolicy(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, nil)
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)
		shape := self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce)
		shape.tamper = func(r *pairing.UpdateRequired) { r.IdentitySignature = nil }
		stream.push(t, shape.frame(t))
		synctest.Wait()

		require.Zero(t, source.callCount())
	})
}

// The fetch is off the session path. A Hub that holds the policy answer does
// not hold the handshake, the session or the refused interval.
func TestASlowFetchDelaysNeitherTheSessionNorTheRefusedRetry(t *testing.T) {
	t.Parallel()

	t.Run("an accepted session serves while the fetch is held", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			source := newFakePolicySource()
			self, dialer := policyHarness(t, source, nil)
			source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}
			release := source.holdCalls()

			self.start(t)

			stream := dialer.stream(t, 0)
			self.handshake(t, stream)
			synctest.Wait()

			require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
			require.Equal(t, 1, source.heldCount(), "the fetch is not the one held")

			time.Sleep(5 * tick)
			synctest.Wait()
			require.GreaterOrEqual(t, heartbeatsOn(stream), 3, "the session did not serve while the fetch was held")
			require.Equal(t, 1, source.heldCount())

			release()
			synctest.Wait()
			require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordStored}, self.support.policyOutcomes())
		})
	})

	t.Run("a refused signer asks again at the refused interval", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			source := newFakePolicySource()
			self, dialer := policyHarness(t, source, nil)
			source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}
			release := source.holdCalls()
			t.Cleanup(release)

			self.start(t)

			stream := dialer.stream(t, 0)
			hello := self.awaitHello(t, stream)
			stream.push(t, self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce).frame(t))
			synctest.Wait()

			require.True(t, stream.isClosed(), "the refused attempt waited for the fetch")
			require.Equal(t, announcementresponder.StatusBackoff, self.supervisor.Status())
			require.Equal(t, 1, source.heldCount())

			time.Sleep(self.config.HubRefusedRetry - time.Millisecond)
			synctest.Wait()
			require.Equal(t, 1, dialer.callCount(), "a held fetch shortened the refused interval")

			time.Sleep(time.Millisecond)
			synctest.Wait()
			require.Equal(t, 2, dialer.callCount(), "a held fetch lengthened the refused interval")
		})
	})
}

// At most one fetch runs: a handshake while one is still running starts none,
// even past the minimum interval. Once it is done, the next handshake fetches.
func TestAtMostOneFetchRunsAtATime(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, func(c *announcementresponder.Config) {
			c.HubPolicyMinInterval = time.Nanosecond
		})
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}
		release := source.holdCalls()

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()
		require.Equal(t, 1, source.heldCount())

		self.reconnectAndShake(t, dialer, 0)
		require.Equal(t, 1, source.callCount(), "a second fetch started while the first was running")

		release()
		synctest.Wait()
		self.reconnectAndShake(t, dialer, 1)
		require.Equal(t, 2, source.callCount(), "no fetch followed the one that finished")
	})
}

// Stopping the signer ends a running fetch rather than waiting it out.
func TestStoppingTheSignerCancelsARunningFetch(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, nil)
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}
		release := source.holdCalls()
		t.Cleanup(release)

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))

		synctest.Wait()
		require.Equal(t, 1, source.heldCount(), "no fetch was held")
		require.NoError(t, self.stop(t))
		require.Equal(t, 1, source.cancelledCount(), "the running fetch was not cancelled at stop")
		require.Zero(t, source.heldCount(), "the supervisor returned before its fetch did")
	})
}

// The answer is recorded before the fetch starts, so the policy normally finds
// the record it belongs beside. When recording the answer failed, the policy
// has nothing to go beside and is dropped; the next fetch stores it.
func TestAPolicyWithNoRecordedAnswerIsDropped(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, nil)
		source.answers = []policyAnswer{self.hub.policy(t, 1_800_000_000_000)}
		self.support.fail(errors.New("the database is away"))

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()

		require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordUnanswered}, self.support.policyOutcomes())
		require.Nil(t, self.support.storedPolicy())
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// A policy that did not verify is one Warn line naming why; a stored one is
// one Info line with its issue time and line count. Neither repeats what the
// policy says.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestThePolicyLogNamesTheIssueTimeAndLineCountOnly(t *testing.T) {
	var logs syncBuffer

	previous := log.Logger
	log.Logger = zerolog.New(&logs).Level(zerolog.InfoLevel)

	t.Cleanup(func() { log.Logger = previous })

	synctest.Test(t, func(t *testing.T) {
		source := newFakePolicySource()
		self, dialer := policyHarness(t, source, func(c *announcementresponder.Config) {
			c.HubPolicyMinInterval = time.Nanosecond
		})
		source.answers = []policyAnswer{
			{signed: policyFrom(t, self.hub.private, oneByteOff(self.hub.id), 1_800_000_000_000), err: nil},
			self.hub.policy(t, 1_800_000_000_000),
		}

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		synctest.Wait()
		self.reconnectAndShake(t, dialer, 0)

		require.Equal(t, []pairing.PolicyRecord{pairing.PolicyRecordStored}, self.support.policyOutcomes())
	})

	written := logs.String()
	require.NotContains(t, written, policyDetail)

	var refused, stored []map[string]any

	for _, record := range logRecords(t, written) {
		switch record["message"] {
		case "the Hub's support policy did not verify; nothing was stored":
			refused = append(refused, record)
		case "recorded the Hub's support policy":
			stored = append(stored, record)
		default:
		}
	}

	require.Len(t, refused, 1)
	require.Equal(t, "warn", refused[0]["level"])
	require.Contains(t, refused[0]["error"], "another Hub")

	require.Len(t, stored, 1)
	require.Equal(t, "info", stored[0]["level"])
	require.Equal(t, "stored", stored[0]["policy_record"])
	require.InDelta(t, 1_800_000_000_000, stored[0]["issued_at_unix_ms"], 0)
	require.InDelta(t, 1, stored[0]["lines"], 0)
}

// logRecords decodes every JSON line of a captured log.
func logRecords(t *testing.T, logs string) []map[string]any {
	t.Helper()

	var records []map[string]any

	for line := range strings.SplitSeq(logs, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}

		var record map[string]any

		require.NoError(t, json.Unmarshal([]byte(line), &record))

		records = append(records, record)
	}

	return records
}
