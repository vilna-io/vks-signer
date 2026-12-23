package announcementresponder

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Directory is the untrusted discovery half of the Hub channel.
//
// It answers with public keys and nothing else, and it is a lookup rather than
// a trust source: every bundle it returns is checked against the accepted
// vault manifest's own fingerprints by pairing.VerifyRoster before a single
// byte is sealed to it.
type Directory interface {
	ResolveSigners(ctx context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error)
}

// FrameSink reports admission to the session's bounded local writer queue.
// True is not network storage or delivery. Retained envelopes never wait for
// capacity; unretained answers keep their enqueue-or-cancellation semantics.
type FrameSink func(frame pairing.SignerFrame) bool

// FrameAwait hands one frame to the session's writer, waiting for room until
// the writer takes it, the session ends or ctx ends. True means the writer
// took the frame, not that it reached the Hub: a frame taken while the
// session's admission is being withdrawn can still be dropped by the writer,
// and then the next session's attach pass sends it again.
type FrameAwait func(ctx context.Context, frame pairing.SignerFrame) bool

// Link is the live session as the relay plane uses it: the one path an
// outbound frame takes, and the directory on the same channel. It exists for
// exactly one session and is withdrawn when that session ends.
//
// Await is the waiting path for a sender that runs on a goroutine of its own
// and may park there; nil where the session offers none, and the relay plane
// never uses it.
type Link struct {
	Send      FrameSink
	Await     FrameAwait
	Directory Directory
}

// Transport carries protocol messages between parties, as the registry hands
// them to the native call.
//
// Implementations buffer by sender and end a blocked call at the attempt's
// lease, not at a deadline of their own: the deadline is one, shared with the
// Hub, which extends it as the attempt makes progress, and a native MPC call
// invokes these methods from work that cannot be interrupted and passes them
// no context of its own, so the lease is the only bound a Receive waits on.
// Payload bytes must never be logged.
type Transport interface {
	Send(to ids.SignerID, payload []byte) error
	Receive(from ids.SignerID) ([]byte, error)
}

// OpenedAttempt is what Open hands the adapter that computes an attempt. It binds native transport to the attempt's lifetime and registry slot.
// Context follows the lease and process drain, not the requesting session.
//
// Quiesce must run when the native call returns, even on failure. It stops the
// transport, lease and context so completed computations cannot accept envelopes.
// Release only frees the registry slot and waits until outcome handling finishes,
// preventing a competing run while the caller is still recording the result.
type OpenedAttempt struct {
	Transport Transport
	// Context is the run's own, not a request-scoped value passed through by
	// convention — this is exactly the field a native attempt execution
	// needs a context.Context struct field for.
	Context context.Context //nolint:containedctx // the run's own lifetime; see the type doc above.
	// Quiesce ends this run's own live shape -- unblocks anything still
	// waiting on it, stops its lease timer, cancels Context -- the instant
	// the native call that used them returns. The caller runs it under its
	// own defer, at that exact point, win or lose; it is never held open
	// past it.
	Quiesce func()
	// Release frees the registry slot after the caller finishes outcome handling.
	Release func()
}
