package cbmpc

import (
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// This adapter speaks the product's own MPC vocabulary rather than one of its
// own, and the aliases below are how: internal/domain/mpc owns the shapes, so
// the worker that adopts an attempt and this adapter name the SAME types
// without either importing the other.
//
// They are aliases and not definitions on purpose. A defined type here would
// be a second vocabulary to convert at every call, and a conversion is exactly
// where a roster order or a digest index goes missing.
type (
	// Descriptor names one exact protocol this build speaks.
	Descriptor = mpc.Descriptor
	// Material is decrypted key material with an explicit lifetime.
	Material = mpc.Material
	// CreateShareRequest is one signer's side of a DKG ceremony.
	CreateShareRequest = mpc.CreateShareRequest
	// CreateShareResult is what a completed DKG leaves this signer holding.
	CreateShareResult = mpc.CreateShareResult
	// SignDigestsRequest is one signer's side of a signing ceremony.
	SignDigestsRequest = mpc.SignDigestsRequest
	// ChangeAccessRequest is one signer's side of a change of access.
	ChangeAccessRequest = mpc.ChangeAccessRequest
	// ChangeAccessResult is what a completed change of access leaves this
	// signer holding.
	ChangeAccessResult = mpc.ChangeAccessResult
)

// Transport carries protocol messages between parties.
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
