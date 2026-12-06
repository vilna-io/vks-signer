package hubclient

import (
	"sync"

	"buf.build/go/protovalidate"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/grpc"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The two generated message types this package streams, named once so the
// stream's own type does not spell the generated vocabulary at every mention.
type (
	relayFrameIn  = relayv1.SignerFrame
	relayFrameOut = relayv1.HubFrame
)

// Stream is one open relay session: the gRPC stream, the channel underneath
// it, and the mapping in both directions.
type Stream struct {
	lookupMu   sync.Mutex
	pending    map[uuid.UUID]*lookupCall
	requests   chan pairing.SignerFrame
	done       chan struct{}
	connection *grpc.ClientConn
	stream     grpc.BidiStreamingClient[relayFrameIn, relayFrameOut]
	cancel     func()
	closeOnce  sync.Once
	closeErr   error
	// backends is this build's own MPC descriptor list, reported on the hello
	// and nowhere else. It is carried by the stream rather than read at the
	// mapping so the value has exactly one source in this process.
	backends []pairing.BackendDescriptor
}

func newStream(
	connection *grpc.ClientConn,
	stream grpc.BidiStreamingClient[relayFrameIn, relayFrameOut],
	cancel func(),
	backends []pairing.BackendDescriptor,
) *Stream {
	return &Stream{
		connection: connection,
		stream:     stream,
		cancel:     cancel,
		closeOnce:  sync.Once{},
		closeErr:   nil,
		backends:   backends,
		lookupMu:   sync.Mutex{},
		pending:    make(map[uuid.UUID]*lookupCall),
		requests:   make(chan pairing.SignerFrame, directoryCapacity),
		done:       make(chan struct{}),
	}
}

var _ pairing.Stream = (*Stream)(nil)

// Send maps and writes one outbound frame. One goroutine at a time: the
// session runs a single serialized writer, which is what the underlying
// stream allows.
func (s *Stream) Send(frame pairing.SignerFrame) error {
	if frame.Kind == pairing.SignerFrameDirectoryRequest && frame.DirectoryRequest != nil {
		s.lookupMu.Lock()
		_, pending := s.pending[frame.DirectoryRequest.RequestID]
		s.lookupMu.Unlock()
		if !pending {
			return nil
		}
	}

	wire, err := encodeSignerFrame(frame, s.backends)
	if err != nil {
		return err
	}

	err = s.stream.Send(wire)
	if err != nil {
		return werr.Wrapf(err, "sending a %s frame to the Hub", frame.Kind)
	}

	return nil
}

// Recv reads and maps one inbound frame.
//
// The read failure is wrapped rather than replaced, and that is what the
// session's own classification rests on: an ordinary end still matches
// errors.Is against io.EOF, and a frame outside the contract still carries the
// domain's unmappable sentinel. A layer that translated either into a message
// of its own would take that decision away from the only code that can make it.
func (s *Stream) Recv() (pairing.HubFrame, error) {
	wire, err := s.stream.Recv()
	if err != nil {
		return pairing.HubFrame{}, werr.Wrapf(err, "receiving from the Hub")
	}
	if wire.WhichPayload() == relayv1.HubFrame_SignerBundleResult_case {
		lookupErr := s.acceptLookup(wire.GetSignerBundleResult())
		if lookupErr != nil {
			return pairing.HubFrame{}, lookupErr
		}

		return pairing.HubFrame{
			Kind:          pairing.HubFrameDirectoryActivity,
			Hello:         nil,
			Heartbeat:     nil,
			Control:       nil,
			Envelope:      nil,
			RelayStored:   nil,
			Error:         nil,
			CeremonyAbort: nil,
		}, nil
	}
	validationErr := protovalidate.Validate(wire)
	if validationErr != nil {
		decoded, decodeErr := decodeHubFrame(wire)
		if decodeErr != nil {
			return decoded, decodeErr
		}
		if decoded.Kind == pairing.HubFrameControl || decoded.Kind == pairing.HubFrameEnvelope {
			return decoded, werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub frame violates the protobuf contract")
		}

		return pairing.HubFrame{}, unmappable("the Hub session frame violates the protobuf contract")
	}

	return decodeHubFrame(wire)
}

// Close ends the stream and the channel under it. It is safe to call from any
// goroutine, more than once, and while a Recv is blocked -- unblocking that
// Recv is what it is for.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.lookupMu.Lock()
		close(s.done)
		clear(s.pending)
		s.lookupMu.Unlock()

		err := s.connection.Close()
		if err != nil {
			s.closeErr = werr.Wrapf(err, "closing the Hub relay channel")
		}
	})

	return s.closeErr
}
