package hubsupport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/vilna-io/vks-signer/internal/infrastructure/hubsupport"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
)

// The adapter hands back what the Hub served, byte for byte, over the relay
// endpoint's own TLS: verifying it is the caller's work.
func TestFetchPolicyReturnsThePolicyAndSignatureAsServed(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	policy := []byte("canonical policy bytes")
	signature := bytes.Repeat([]byte{0x5a}, 64)
	relay.ServePolicy(policy, signature)

	got, err := hubsupport.NewWithTransport(relay.Credentials()).FetchPolicy(t.Context(), relay.Address())
	require.NoError(t, err)
	require.Equal(t, policy, got.Canonical)
	require.Equal(t, signature, got.IdentitySignature)
	require.Equal(t, 1, relay.PolicyRequests(), "one fetch is one call")
}

// Every failure is the one unavailable class, named by its status code and
// never by the peer's text: an endpoint that answers without credentials is
// not a source this process repeats into its log.
func TestFetchPolicyFailuresAreUnavailableAndCarryNoPeerText(t *testing.T) {
	t.Parallel()

	const hostile = "PEER-TEXT-THAT-MUST-NOT-REACH-THE-LOG"

	cases := []struct {
		name  string
		serve func(*relaytest.Relay)
		code  string
	}{
		{name: "a Hub that does not offer the call", serve: func(*relaytest.Relay) {}, code: "Unimplemented"},
		{name: "a Hub that fails the call", serve: func(r *relaytest.Relay) {
			r.ServePolicyError(status.Error(codes.Unavailable, hostile))
		}, code: "Unavailable"},
		{name: "an answer with a short signature", serve: func(r *relaytest.Relay) {
			r.ServePolicy([]byte("policy"), bytes.Repeat([]byte{1}, 63))
		}},
		{name: "an answer without a policy", serve: func(r *relaytest.Relay) {
			r.ServePolicy(nil, bytes.Repeat([]byte{1}, 64))
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			relay := relaytest.Start(t)
			tc.serve(relay)

			_, err := hubsupport.NewWithTransport(relay.Credentials()).FetchPolicy(t.Context(), relay.Address())
			require.ErrorIs(t, err, hubsupport.ErrPolicyUnavailable)
			require.NotContains(t, err.Error(), hostile)

			if tc.code != "" {
				require.Contains(t, err.Error(), tc.code)
			}
		})
	}
}

// The call is bounded by its context alone: a Hub that holds the answer does
// not hold the caller past its deadline.
func TestFetchPolicyEndsAtTheCallersDeadline(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	relay.ServePolicy([]byte("policy"), bytes.Repeat([]byte{1}, 64))
	release := relay.HoldPolicy()
	t.Cleanup(release)

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, err := hubsupport.NewWithTransport(relay.Credentials()).FetchPolicy(ctx, relay.Address())
	require.ErrorIs(t, err, hubsupport.ErrPolicyUnavailable)
	require.Contains(t, err.Error(), "DeadlineExceeded")
	require.Less(t, time.Since(started), 5*time.Second)
}

// The endpoint's certificate is verified: a transport that does not trust the
// relay's certificate fetches nothing from it.
func TestFetchPolicyRefusesAnUntrustedEndpoint(t *testing.T) {
	t.Parallel()

	relay := relaytest.Start(t)
	relay.ServePolicy([]byte("policy"), bytes.Repeat([]byte{1}, 64))

	var systemRoots tls.Config
	systemRoots.MinVersion = tls.VersionTLS13

	_, err := hubsupport.NewWithTransport(credentials.NewTLS(&systemRoots)).FetchPolicy(t.Context(), relay.Address())
	require.ErrorIs(t, err, hubsupport.ErrPolicyUnavailable)
	require.Zero(t, relay.PolicyRequests(), "the policy was served over an unverified connection")
}
