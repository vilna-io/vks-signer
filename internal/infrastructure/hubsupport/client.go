// Package hubsupport fetches the paired Hub's signed support policy: one unary
// SignerSupportService.GetSupportPolicy call on the relay endpoint, outside the
// session stream. It maps the answer to product types and verifies nothing:
// the caller holds the pinned Hub key and decides whether the policy is the
// paired Hub's.
package hubsupport

import (
	"context"
	"errors"

	"buf.build/go/protovalidate"
	"github.com/gokern/werr/v2"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// ErrPolicyUnavailable is the leaf of every fetch that brought back no usable
// policy: the Hub could not be reached, refused or does not offer the call,
// or answered something the contract does not allow.
var ErrPolicyUnavailable = errors.New("the Hub's support policy is unavailable")

// Client makes one GetSupportPolicy call per fetch over its own channel.
type Client struct {
	transport credentials.TransportCredentials
}

// NewWithTransport uses the process's Hub transport, the one the session and
// enrollment use: TLS 1.3 with certificate and name verification, against the
// trust roots the process was configured with.
func NewWithTransport(transport credentials.TransportCredentials) *Client {
	return &Client{transport: transport}
}

// FetchPolicy asks endpoint for the Hub's support policy and returns its bytes
// and signature as sent. The call takes no credentials and is bounded by ctx;
// it is not retried here, because the caller fetches again after a later
// handshake.
//
// A failed call is named by its status code only. The status message is the
// peer's own text, and an unauthenticated endpoint's text is not something
// this process repeats into its log.
func (c *Client) FetchPolicy(ctx context.Context, endpoint string) (pairing.SignedArtifact, error) {
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(c.transport.Clone()), grpc.WithDisableRetry())
	if err != nil {
		return pairing.SignedArtifact{}, werr.Wrapf(ErrPolicyUnavailable, "addressing the Hub relay endpoint")
	}

	defer func() { _ = conn.Close() }()

	response, err := relayv1.NewSignerSupportServiceClient(conn).
		GetSupportPolicy(ctx, relayv1.GetSupportPolicyRequest_builder{}.Build())
	if err != nil {
		return pairing.SignedArtifact{}, werr.Wrapf(ErrPolicyUnavailable,
			"the Hub answered the support policy request with %s", status.Code(err))
	}

	if response == nil || protovalidate.Validate(response) != nil {
		return pairing.SignedArtifact{}, werr.Wrapf(ErrPolicyUnavailable,
			"the Hub's support policy answer is outside the contract")
	}

	return pairing.SignedArtifact{
		Canonical:         response.GetPolicy(),
		IdentitySignature: response.GetIdentitySignature(),
	}, nil
}
