package pairing

import (
	"context"
	"errors"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Stream is one open Hub session as everything above the gRPC adapter sees
// it: frames in, frames out, directory lookup on the same stream, and a
// close that is safe to call more than once.
//
// Send and Recv may each be called from one goroutine at a time -- the session
// runs exactly one reader and one serialized writer, which is what the
// underlying bidirectional stream allows -- and Close may be called from any
// goroutine at any time, including while a Recv is blocked, because closing is
// how a blocked Recv is unblocked.
//
// Directory uses correlated requests on this authenticated stream. Its pending
// lookups are canceled when the caller or this session ends.
type Stream interface {
	Directory

	Send(frame SignerFrame) error
	Recv() (HubFrame, error)
	Close() error
}

// Directory is the untrusted discovery half of the Hub channel.
//
// It answers with public keys and nothing else, and it is a lookup rather than
// a trust source: every bundle it returns is checked against the accepted
// vault manifest's own fingerprints by VerifyRoster before a single byte is
// sealed to it.
type Directory interface {
	ResolveSigners(ctx context.Context, signerIDs []ids.SignerID) ([]SignerBundle, error)
}

// FrameSink reports admission to the session's bounded local writer queue.
// True is not network storage or delivery. Retained envelopes never wait for
// capacity; unretained answers keep their enqueue-or-cancellation semantics.
type FrameSink func(frame SignerFrame) bool

// Link is the live session as the relay plane uses it: the one path an
// outbound frame takes, and the directory on the same channel. It exists for
// exactly one session and is withdrawn when that session ends.
type Link struct {
	Send      FrameSink
	Directory Directory
}

// Dialer opens a stream to the pinned relay endpoint.
//
// The port is declared here rather than beside either user because both the
// session that calls it and the gRPC adapter that implements it must name the
// same type, and the dependency direction forbids either from importing the
// other. The endpoint is the raw relay address persisted at pairing time; no
// scheme, no path.
type Dialer interface {
	Connect(ctx context.Context, endpoint string) (Stream, error)
}

// Unknown frame classes and malformed session-plane fields are process-terminal:
// the signer cannot safely continue an unsupported session contract.
//
// Malformed payloads in known attempt-frame classes are different: they refuse
// a frame or attempt without ending the process. Separate sentinels preserve
// this distinction across the adapter and session layers, preventing malformed
// peer input from forcing a signer restart.
var (
	ErrUnmappableFrame  = errors.New("frame is not in the V1 contract")
	ErrUndecodableFrame = errors.New("frame payload does not decode")
)

// DirectoryRequestSource exposes requests to the session's existing single writer.
// Replies are consumed by the adapter's same reader before business dispatch.
type DirectoryRequestSource interface {
	DirectoryRequests() <-chan SignerFrame
}
