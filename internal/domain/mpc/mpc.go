// Package mpc defines the shared contracts for native attempt execution.
//
// Workers own attempt identity, persistence, and outcomes; adapters own native
// computation and relay traffic. These domain types connect them without coupling
// either implementation to the other.
//
// ValidateSignable centralizes quorum validation for adapters and vault ingress.
// Requests identify their protocol suite explicitly rather than relying on a
// backend default.
package mpc

import (
	"context"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

// Descriptor names one exact protocol a build speaks.
//
// A build declares a LIST of these (the backend's Descriptors method), not a
// single one: an account manifest names the suite its key is produced under,
// and a signer that could only report one suite could never tell a manifest
// it cannot serve apart from one it can.
//
// Suite and Version are what an account manifest's protocol block carries.
// Version identifies compatibility with persisted accounts, independently of
// build provenance; compatible implementation updates preserve it. Execution
// requires exact descriptor equality. Scheme matches the signature scheme this
// suite runs, while Backend names its implementation.
type Descriptor struct {
	Suite   protocol.Suite
	Scheme  protocol.Scheme
	Curve   protocol.Curve
	Backend string
	Version string
}

// Material is decrypted key material with an explicit lifetime.
//
// Material a backend RETURNS belongs to the caller, which seals it and calls
// Zero. Material PASSED to a backend is borrowed for the call: the backend
// neither retains nor zeroes it.
type Material = *secretbuf.Buf

// CreateShareRequest is one signer's side of a key generation: the party set,
// the access rule the key is generated under, and the suite that decides which
// protocol actually runs.
//
// Suite is mandatory. It is not derived from the backend's own build, because
// a build that links more than one suite has no single answer to derive, and a
// share generated under a suite the account manifest did not name is a share
// no verifier can check.
type CreateShareRequest struct {
	Self   ids.SignerID
	Roster []ids.SignerID
	Access accessrule.Rule
	Suite  protocol.Suite
}

// CreateShareResult is what a completed key generation leaves this signer
// holding: the sealed-to-be share and the account's public key.
//
// PublicKey carries the encoding the suite's own key profile defines —
// uncompressed SEC1 for the secp256k1 suites, 32 raw bytes for the ed25519
// one — so the field cannot name one encoding for every suite.
type CreateShareResult struct {
	Material  Material
	PublicKey []byte
}

// SignDigestsRequest is one signer's side of a signing ceremony.
//
// Requests carry MESSAGES rather than fixed-size digests: the ECDSA suites
// sign a 32-byte digest, while an ed25519 suite hashes internally and signs
// the serialised message in full. Which lengths a suite admits is the
// backend's rule, checked per scheme before a single frame is sent.
type SignDigestsRequest struct {
	Self   ids.SignerID
	Quorum []ids.SignerID
	Access accessrule.Rule
	// Suite is what the signed ACCOUNT MANIFEST declares this account's key
	// was generated under.
	Suite protocol.Suite
	// MaterialSuite is what the material row this ceremony opened its share
	// from says the share was sealed under, and it must come from that row and
	// from nowhere else. It is authenticated: the row's suite is bound into
	// the AAD the share is sealed under, so a rewritten one stops the material
	// opening at all.
	//
	// The share framing carries no suite. Compare the manifest's declared
	// suite with the material row's authenticated suite and refuse a mismatch.
	MaterialSuite protocol.Suite
	Requests      []chain.SigningRequest
}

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

// OpenedAttempt binds native transport to the attempt's lifetime and registry slot.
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

// AttemptBinding is everything an inbound envelope must agree with to belong
// to one live attempt, and everything an outbound one is stamped with. Every
// field comes from what this signer committed — the adopted attempt row and
// the account manifest it names — and none of it from a Hub announcement.
type AttemptBinding struct {
	AttemptID           ids.AttemptID
	AccountID           ids.AccountID
	AccountManifestHash string
	KeyEpoch            uint64
	Suite               protocol.Suite
	Kind                account.AttemptKind
	ExpiresAtUnixMs     int64
}

// DKGRequest is one adopted key-generation attempt and the account manifest
// the Hub announced it under.
//
// The manifest travels with the attempt AND is checked against the one this
// signer stored: a key generation runs from the announced frame, so without
// the comparison a drifted announcement would resolve peers against one
// manifest and stamp every envelope with another hash.
type DKGRequest struct {
	Attempt  *account.Attempt
	Manifest *artifacts.AccountManifest
}

// DKGResult is what a finished key generation produced: this signer's own
// attestation over the result, and the sealed share to persist beside it.
// Both are stored in one transaction with the attempt's terminal state, and
// the attestation bytes are what every later announcement resends.
type DKGResult struct {
	Attestation artifact.Signed
	Material    *account.Material
}

// ActivationRequest is one adopted activation attempt: the challenge the Hub
// issued and the minimal quorum it named.
type ActivationRequest struct {
	Attempt   *account.Attempt
	Challenge *artifacts.ActivationChallenge
	Quorum    []ids.SignerID
}

// ActivationResult is what a finished self-test produced. QuorumSignature is
// set only by the designated result party of the quorum; its absence elsewhere
// is expected and is not a failure.
type ActivationResult struct {
	Attestation     artifact.Signed
	QuorumSignature []byte
}

// SigningRequest is one adopted signing attempt: the approved intent and the
// quorum asked to sign it.
type SigningRequest struct {
	Attempt *account.Attempt
	Intent  *artifacts.TransactionIntent
	Quorum  []ids.SignerID
}

// SigningResult is what a finished signature produced.
//
// Completed is false for a participant that took part but is not the
// designated result party: only that party returns the immutable raw
// transaction result payload, and a participant
// that answered with an empty result would be claiming a signature it did not
// assemble.
type SigningResult struct {
	Completed bool
	// Result is the exact canonical TransactionResult and carries no identity
	// signature: the result payload is not a signed decision artifact,
	// and the V1 wire message carries the
	// canonical bytes alone.
	Result          []byte
	RawTransaction  []byte
	TransactionHash string
	// Form is what RawTransaction IS, as the chain family that assembled it
	// reported (chain.Assembled.Form): a broadcast-ready transaction, or an
	// ingredient a sponsor's envelope will later consume. It travels with the
	// result rather than being re-derived downstream, because the family is
	// the only party that knows — the same intent produces either form
	// depending on who pays the gas.
	//
	// Empty for a participant whose Completed is false: that signer assembled
	// nothing and has no form to report.
	Form chain.Form
}
