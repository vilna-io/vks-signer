// Package hubenrollment implements short enrollment RPCs on the signer-facing endpoint.
package hubenrollment

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"buf.build/go/protovalidate"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

const exchangeBudget = 5 * time.Second

// Client maps one RPC attempt. The confirmation use case owns Complete retries.
type Client struct {
	transport credentials.TransportCredentials
	budget    time.Duration
}

// New verifies the endpoint's certificate and name using the system trust roots.
func New() *Client { return clientWithBudget(exchangeBudget) }

// NewWithTransport accepts explicit process transport configuration, never token input.
func NewWithTransport(transport credentials.TransportCredentials) *Client {
	return &Client{transport: transport, budget: exchangeBudget}
}

func clientWithBudget(budget time.Duration) *Client {
	var cfg tls.Config
	cfg.MinVersion = tls.VersionTLS13

	return &Client{transport: credentials.NewTLS(&cfg), budget: budget}
}

func (c *Client) Begin(ctx context.Context, endpoint, token string) (pairing.EnrollmentBegin, error) {
	bounded, cancel := context.WithTimeout(ctx, c.budget)
	defer cancel()
	guard := guardedTransport(c.transport)
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(guard), grpc.WithDisableRetry())
	if err != nil {
		return pairing.EnrollmentBegin{}, unusable("addressing the Hub")
	}
	defer func() { _ = conn.Close() }()
	request := relayv1.BeginEnrollmentRequest_builder{Token: new(token)}.Build()
	response, err := relayv1.NewSignerEnrollmentServiceClient(conn).BeginEnrollment(bounded, request)
	if err != nil {
		if guard.failed.Load() {
			return pairing.EnrollmentBegin{}, unusable("verifying Hub TLS")
		}

		return pairing.EnrollmentBegin{}, classify(err)
	}
	if response == nil || protovalidate.Validate(response) != nil {
		return pairing.EnrollmentBegin{}, unusable("reading the Hub answer")
	}
	id, err := uuid.FromBytes(response.GetHubId())
	if err != nil || id == uuid.Nil {
		return pairing.EnrollmentBegin{}, unusable("reading the Hub identity")
	}

	return pairing.EnrollmentBegin{
		IsCompleted:       response.GetIsCompleted(),
		HubID:             ids.HubID(id),
		IdentityPublicKey: response.GetHubIdentityPublicKey(),
		Challenge:         response.GetChallenge(),
		RelayAddress:      response.GetEndpoint(),
		ExpiresAt:         time.UnixMilli(response.GetExpiresAtUnixMs()).UTC(),
	}, nil
}

func (c *Client) Complete(
	ctx context.Context,
	endpoint string,
	submission pairing.EnrollmentSubmission,
) (pairing.EnrollmentCompletion, error) {
	bounded, cancel := context.WithTimeout(ctx, c.budget)
	defer cancel()
	guard := guardedTransport(c.transport)
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(guard), grpc.WithDisableRetry())
	if err != nil {
		return pairing.EnrollmentCompletion{}, unusable("addressing the Hub")
	}
	defer func() { _ = conn.Close() }()
	signerID := submission.SignerID.UUID()
	request := relayv1.CompleteEnrollmentRequest_builder{
		Token: new(
			submission.Token,
		),
		SignerId:            signerID[:],
		IdentityPublicKey:   submission.IdentityPublicKey,
		EncryptionPublicKey: submission.EncryptionPublicKey,
		SignedAtUnixMs:      new(submission.SignedAtUnixMs),
		ChallengeSignature:  submission.ChallengeSignature,
	}.Build()
	response, err := relayv1.NewSignerEnrollmentServiceClient(conn).CompleteEnrollment(bounded, request)
	if err != nil {
		if guard.failed.Load() {
			return pairing.EnrollmentCompletion{}, unusable("verifying Hub TLS")
		}

		return pairing.EnrollmentCompletion{}, classify(err)
	}
	if response == nil || protovalidate.Validate(response) != nil {
		return pairing.EnrollmentCompletion{}, unusable("reading the Hub answer")
	}
	id, err := uuid.FromBytes(response.GetHubId())
	if err != nil || id == uuid.Nil {
		return pairing.EnrollmentCompletion{}, unusable("reading the Hub identity")
	}

	return pairing.EnrollmentCompletion{
		HubID:             ids.HubID(id),
		IdentityPublicKey: response.GetHubIdentityPublicKey(),
		RelayAddress:      response.GetEndpoint(),
	}, nil
}

// classify preserves only fixed local classes; an untrusted peer's text never escapes.
//
// Kept on purpose (leak path): the request carries the enrollment token, a bearer
// credential for the Hub that is usable from any host until it expires, and the
// peer the token names is not ours to trust. A status message is that peer's own
// text and may repeat the token it received; the process log and the error tracker
// read by operators are the sinks it would reach. requireNoToken in client_test.go
// pins the absence against a hostile peer.
func classify(err error) error {
	switch status.Code(err) {
	case codes.FailedPrecondition, codes.InvalidArgument, codes.Unauthenticated, codes.PermissionDenied:
		// FailedPrecondition is the Hub's enrollment.token_invalid: the token is unknown,
		// expired or already used, answered identically for all three.
		return refused()
	case codes.Aborted:
		// The Hub's enrollment table answers a conflict as Aborted; on these RPCs it
		// is a signer identity already enrolled under a different enrollment.
		return werr.Wrapf(pairing.ErrIdentityRejected, "the Hub rejected this signer identity")
	case codes.Unavailable, codes.DeadlineExceeded:
		return werr.Wrapf(
			errors.Join(pairing.ErrHubUnavailable, pairing.ErrEnrollmentTransient),
			"the enrollment transport did not acknowledge the operation",
		)
	case codes.OK,
		codes.Canceled,
		codes.Unknown,
		codes.NotFound,
		codes.ResourceExhausted,
		codes.AlreadyExists,
		codes.OutOfRange,
		codes.Unimplemented,
		codes.Internal,
		codes.DataLoss:
		return unusable("exchanging enrollment with the Hub")
	}

	return unusable("exchanging enrollment with the Hub")
}
func refused() error {
	return werr.Wrapf(pairing.ErrTokenRefused, "the Hub refused this enrollment token")
}
func unusable(step string) error {
	return werr.Wrapf(
		pairing.ErrHubUnavailable,
		"the Hub could not be reached or answered something unusable while %s",
		step,
	)
}
