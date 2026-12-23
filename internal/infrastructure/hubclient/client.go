package hubclient

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/gokern/werr/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Client opens signer sessions against the paired Hub's relay listener.
//
// It holds no session state: one Client serves every reconnect, and every
// connection it hands back owns its own channel, which is what lets the
// supervisor throw a failed session away without touching the next one.
type Client struct {
	dialTimeout time.Duration
	// backends is what this build reports as its MPC backends on every hello
	// it sends. They are injected rather than derived here: the crypto adapter
	// is the one thing in this process entitled to name them, and a second
	// derivation is a second value to keep in step. Relay 0.3.0 carries the
	// whole list because one build can support more than one address format.
	backends  []pairing.BackendDescriptor
	transport credentials.TransportCredentials
}

// New builds the dialer. dialTimeout bounds establishing the channel and the
// stream, never the session that follows.
func New(dialTimeout time.Duration, backends []pairing.BackendDescriptor) *Client {
	return NewWithTransport(dialTimeout, backends, credentials.NewTLS(hubTLS()))
}

// NewWithTransport uses the same explicit process transport as enrollment.
func NewWithTransport(
	dialTimeout time.Duration,
	backends []pairing.BackendDescriptor,
	transport credentials.TransportCredentials,
) *Client {
	return &Client{dialTimeout: dialTimeout, backends: backends, transport: transport}
}

// Connect dials endpoint and opens the bidirectional relay stream.
//
// The process transport verifies the TLS certificate and endpoint name by
// default. Explicit local plaintext is selected at startup, never by a token
// or as a fallback. Signed HubHello independently proves the pinned Hub identity.
//
// The returned stream owns the channel: closing it closes both. Its lifetime
// is ctx's, so a caller that cancels the session ends the stream with it.
func (c *Client) Connect(ctx context.Context, endpoint string) (*Stream, error) {
	connection, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(c.transport.Clone()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxFrameBytes)))
	if err != nil {
		return nil, werr.Wrapf(err, "opening a channel to the Hub relay")
	}

	streamContext, cancel := context.WithCancel(ctx)

	stream, err := c.openStream(streamContext, connection)
	if err != nil {
		cancel()
		_ = connection.Close()

		return nil, err
	}

	return newStream(connection, stream, cancel, c.backends), nil
}

// maxFrameBytes is the largest frame the stream receives: the relay
// contract's message size limit, 4 MiB, which every frame must fit. A larger
// frame fails the receive at the transport and ends the stream, as the
// contract says. The value is gRPC's own default, named here so it cannot
// move with the library.
const maxFrameBytes = 4 << 20

// hubTLS requires TLS 1.3 with normal certificate and name verification.
func hubTLS() *tls.Config {
	var config tls.Config

	config.MinVersion = tls.VersionTLS13

	return &config
}

// openStream waits for the channel to answer and opens the relay stream, both
// under the dial bound.
func (c *Client) openStream(
	ctx context.Context,
	connection *grpc.ClientConn,
) (grpc.BidiStreamingClient[relayFrameIn, relayFrameOut], error) {
	dialContext, cancelDial := context.WithTimeout(ctx, c.dialTimeout)
	defer cancelDial()

	// gRPC connects lazily, so opening a stream on a channel whose far end is
	// not there succeeds immediately and fails on the first Recv instead. The
	// dial bound is spent here, on the one wait that proves the Hub answered:
	// a supervisor that treated an unreachable Hub as a live session would
	// report CONNECTED and only discover otherwise at the handshake timeout.
	err := awaitReady(dialContext, connection)
	if err != nil {
		return nil, err
	}

	// The stream's own context is the session's, not the dial's: the bound
	// above covers getting connected, while the stream lives as long as the
	// session does.
	stream, err := newRelayClient(connection).Connect(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "opening the Hub relay stream")
	}

	return stream, nil
}

// awaitReady blocks until the channel reports a usable connection or ctx ends.
func awaitReady(ctx context.Context, connection *grpc.ClientConn) error {
	connection.Connect()

	for {
		state := connection.GetState()
		if state == connectivity.Ready {
			return nil
		}

		if state == connectivity.Shutdown {
			return werr.Wrapf(errorz.BackendFailure, "the Hub relay channel was shut down while connecting")
		}

		if !connection.WaitForStateChange(ctx, state) {
			return werr.Wrapf(ctx.Err(), "connecting to the Hub relay")
		}
	}
}
