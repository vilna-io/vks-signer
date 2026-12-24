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

// Send maps and writes one outbound frame. One goroutine at a time: the
// session runs a single serialized writer, which is what the underlying
// stream allows.
func (s *Stream) Send(frame pairing.SignerFrame) error {
	if frame.Kind == pairing.SignerFrameDirectoryRequest && frame.DirectoryRequest != nil {
		s.lookupMu.Lock()
		_, pending := s.pending[frame.DirectoryRequest.RequestID.UUID()]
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
// errors.Is against io.EOF, and a frame the contract refuses still carries the
// domain's undecodable sentinel with the kind it was sent as.
//
// Nothing the Hub sends is mapped to the unmappable sentinel here: every frame
// that arrives is either a frame of a known class (decoded, or refused with
// its kind and the undecodable sentinel), or a payload this build does not
// handle (the unknown kind, answered as unsupported). The unmappable sentinel
// belongs to frames this process builds itself.
func (s *Stream) Recv() (pairing.HubFrame, error) {
	wire, err := s.stream.Recv()
	if err != nil {
		return pairing.HubFrame{}, werr.Wrapf(err, "receiving from the Hub")
	}
	if wire.WhichPayload() == relayv1.HubFrame_SignerBundleResult_case {
		// An answer this stream cannot match to a lookup it is waiting for --
		// one for a lookup that already gave up, a repeat, or one with no
		// usable correlation -- is refused with its kind, and the session
		// drops it. The lookup it might have answered is not touched.
		//nolint:exhaustruct_v5 // a tagged union: directory activity carries no arm.
		return pairing.HubFrame{Kind: pairing.HubFrameDirectoryActivity}, s.acceptLookup(wire.GetSignerBundleResult())
	}
	if protovalidate.Validate(wire) != nil {
		return refuseInvalid(wire)
	}

	return decodeHubFrame(wire)
}

// refuseInvalid classifies a frame that violates the protobuf contract.
//
// A payload this build does not handle reads as the unknown kind whatever its
// content, and the session answers it as unsupported exactly as it answers a
// well-formed one: whether the frame keeps the contract's rules is a question
// only a receiver that handles it can ask.
//
// Every other frame keeps its kind and reports the undecodable sentinel, so the
// session refuses that one frame and carries on. A control or an envelope also
// keeps the correlation the decoder could read, so the session can answer it
// scoped to that class; a protocol error keeps its fields, which the session
// only drops. A vault revision frame, a backup round frame and a session frame
// (a heartbeat, a relay receipt, a ceremony abort) carry nothing inland but
// their kind: the session acts on none of their content once the contract
// refuses it.
//
// A hello or a refusal outside the contract is still a handshake frame this
// signer cannot trust: one failed connection attempt (inside a session, the
// end of that session), never a reason to end the process. Its kind survives
// so the session can tell it from a frame it does not know.
func refuseInvalid(wire *relayv1.HubFrame) (pairing.HubFrame, error) {
	if wire.WhichPayload() == relayv1.HubFrame_UpdateRequired_case {
		//nolint:exhaustruct_v5 // a tagged union: the kind is all that survives a refusal outside the contract.
		return pairing.HubFrame{Kind: pairing.HubFrameUpdateRequired},
			werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub's refusal violates the protobuf contract")
	}

	decoded, decodeErr := decodeHubFrame(wire)

	refused := werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub frame violates the protobuf contract")
	if decodeErr != nil {
		refused = decodeErr
	}

	switch {
	case decoded.Kind == pairing.HubFrameUnknown:
		//nolint:exhaustruct_v5 // a tagged union: an unknown frame carries no arm at all.
		return pairing.HubFrame{Kind: pairing.HubFrameUnknown}, nil
	case decoded.Kind == pairing.HubFrameControl && carriesVaultArm(decoded.Control.Class):
		// A vault revision frame the contract refuses carries nothing inland
		// but its class, exactly as one the decoder refuses: whatever part of
		// it the decoder could read is still part of a frame outside the
		// contract.
		return refusedControl(decoded.Control.Class), refused
	case keepsFieldsWhenRefused(decoded.Kind):
		return decoded, refused
	default:
		//nolint:exhaustruct_v5 // a tagged union: the kind is all that survives a refusal outside the contract.
		return pairing.HubFrame{Kind: decoded.Kind}, refused
	}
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

// keepsFieldsWhenRefused reports the kinds whose decodable fields still travel
// with a refusal: the correlation a control or an envelope is answered by,
// the fields of a protocol error the session drops, and a hello's, which the
// session only reads as out of place.
func keepsFieldsWhenRefused(kind pairing.HubFrameKind) bool {
	return kind == pairing.HubFrameControl || kind == pairing.HubFrameEnvelope ||
		kind == pairing.HubFrameError || kind == pairing.HubFrameHello
}

// carriesVaultArm reports the control classes whose content travels in an
// arm of its own rather than as correlation axes.
func carriesVaultArm(class pairing.ControlClass) bool {
	return class == pairing.ControlVaultRevisionNotice || class == pairing.ControlVaultLineage ||
		class == pairing.ControlOwnDecisions
}
