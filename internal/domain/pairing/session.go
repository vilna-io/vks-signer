package pairing

import (
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// SignerHello is the signer's half of the handshake that replaces mTLS: a
// signed statement binding this stream to this identity, ISSUING the freshness
// challenge the Hub must echo, and declaring the durable session generation
// that fences out every older stream of the same identity.
//
// The direction is worth stating plainly, because the wire field is named
// hub_nonce, a name older than this direction: the SIGNER draws
// those bytes and the HUB echoes them back in its own hello, where its
// signature covers them. That echo is what makes the Hub's signature fresh.
// The signer's own freshness comes from the session generation instead, which
// strictly increases and which the Hub fences on.
//
// IdentitySignature is produced over the canonical body by the identity
// custodian; this struct carries the already-signed fields, never a key.
type SignerHello struct {
	SignerID          ids.SignerID
	HubID             ids.HubID
	HubNonce          []byte
	SessionGeneration uint64
	SentAtUnixMs      int64
	ProtocolVersion   protocol.SignerProtocolVersion
	// Release and Capabilities tell the Hub which build is speaking: its
	// release (0.0.0 for a build that is not a release) and what it can do,
	// strictly ascending by byte order. Both are signed and both are
	// compatibility signals only, never a claim to any permission.
	Release           support.Release
	Capabilities      []support.Capability
	IdentitySignature []byte

	// Name is the display name this signer's manager gave it, and it sits
	// OUTSIDE the signed body on purpose -- beside BackendDescriptor, not
	// beside the fields above it. It is listed last for that reason: every
	// field before it is covered by IdentitySignature, and this one is not.
	//
	// Signing it would buy nothing and cost something. It buys nothing
	// because the session is already authenticated -- the Hub knows which
	// identity is speaking before it reads a name at all -- and it costs the
	// canonical artifact a field, which would make a rename a change to a
	// signed structure rather than a label the manager may edit at will.
	// Empty means this signer has not been named; the Hub keeps whatever it
	// already holds.
	Name string
}

// HubHello is the Hub's half. Nonce must be the signer's challenge echoed
// back byte-for-byte; HubIdentityPublicKey travels with it as a diagnostic aid
// and never as a trust source, since the signer compares the pinned key from
// its own pairing row and verifies the signature under that.
type HubHello struct {
	HubID                ids.HubID
	SignerID             ids.SignerID
	HubIdentityPublicKey []byte
	Nonce                []byte
	SentAtUnixMs         int64
	ProtocolVersion      protocol.SignerProtocolVersion
	// HubRelease is the Hub's own release and Support is what the Hub says
	// about the release this signer announced. Both are inside the signed
	// body, and both are information for this signer's operator: nothing
	// here decides on them.
	HubRelease        support.Release
	Support           support.Status
	IdentitySignature []byte

	// SignerName and SignerNameStatus are the Hub's answer to the name the
	// hello above announced, and they are outside the signed body for the
	// same reason that name is: the signature over this body authenticates
	// the Hub, and what the Hub says about a label is display data either
	// way. A signer reads them only after the body has verified, which is
	// what keeps an unauthenticated peer from writing anything at all.
	//
	// SignerName is the name the Hub's catalogue HOLDS after processing the
	// hello, not necessarily the name that was announced: on a conflict it is
	// the name this signer did not get.
	SignerName       string
	SignerNameStatus SignerNameStatus
}

// UpdateRequired is the Hub's signed refusal of one signer hello, as the wire
// carried it: the Hub does not serve the release that hello announced. It
// names the refused hello by that hello's nonce, so it answers one connection
// attempt and no other. Nothing here is trusted until the signature verifies
// under the pinned Hub key over a body rebuilt from the pinned Hub id, this
// signer's id and the nonce this signer sent.
type UpdateRequired struct {
	HubID      ids.HubID
	SignerID   ids.SignerID
	HelloNonce []byte
	// MinimumRelease is the oldest release the Hub would serve this signer.
	MinimumRelease support.Release
	// Reason is machine-readable and may be one this build has no name for;
	// Detail is the Hub's explanation for an operator.
	Reason            support.Reason
	Detail            string
	SentAtUnixMs      int64
	IdentitySignature []byte
}

// SignerNameStatus is what the Hub said about the name a hello announced. It
// is display metadata: no decision on either side rests on it, and no value of
// it ends a session.
//
//lint:wire-enum protobuf mirror: SignerNameUnspecified is never a valid state
type SignerNameStatus uint32

// The V1 values, in the contract's own order.
const (
	// SignerNameUnspecified is what a Hub that said nothing about the name
	// answers with -- including one speaking a contract older than the field.
	SignerNameUnspecified SignerNameStatus = iota
	// SignerNameAccepted means the Hub's catalogue now holds the announced
	// name for this signer.
	SignerNameAccepted
	// SignerNameConflict means another enrolled signer already holds the
	// name case-insensitively. The session is established exactly as before;
	// only the name did not move.
	SignerNameConflict
)

// String names the status for logs and error messages.
func (s SignerNameStatus) String() string {
	names := [...]string{"UNSPECIFIED", "ACCEPTED", "CONFLICT"}

	if int(s) >= len(names) {
		return names[SignerNameUnspecified]
	}

	return names[s]
}

// SignerNameStatuses lists every declared status, for the completeness test
// that holds the wire mapping to this set rather than to whichever value it
// first meets on a connection.
func SignerNameStatuses() []SignerNameStatus {
	return []SignerNameStatus{SignerNameUnspecified, SignerNameAccepted, SignerNameConflict}
}

// Heartbeat proves liveness for an already authenticated session and mutates
// nothing. A timeout is an ordinary reconnect.
type Heartbeat struct {
	SignerID          ids.SignerID
	SessionGeneration uint64
	SentAtUnixMs      int64
}

// ErrorCode is the stream-error vocabulary: a failure of the stream itself,
// never of the work it carries, which is answered with an Answer instead.
// The wire set only grows, so a received code this build does not declare is
// carried as its number and reads as UNKNOWN: it is logged and acted on in no
// other way, and it is never answered.
//
//lint:wire-enum protobuf mirror: ErrorUnspecified is never a valid state
type ErrorCode uint32

// The codes, in the contract's own order.
const (
	ErrorUnspecified ErrorCode = iota
	// ErrorControlOverload asks the sender to slow down: the receiver cannot
	// take more frames of this kind now.
	ErrorControlOverload
	// ErrorEnvelopeReplay names a relay envelope whose message id the
	// receiver already accepted carrying other bytes.
	ErrorEnvelopeReplay
	// ErrorInvalidEnvelope names a relay envelope that does not decode,
	// verify or match its projections.
	ErrorInvalidEnvelope
	// ErrorSessionPreempted refuses a hello whose session generation is not
	// above the one the hub holds.
	ErrorSessionPreempted
	// ErrorUnsupportedProtocol refuses a hello of a protocol number the
	// receiver does not speak.
	ErrorUnsupportedProtocol
	// ErrorIdentityMismatch refuses a hello whose identities do not match
	// the receiver's pairing.
	ErrorIdentityMismatch
	// ErrorUnsupportedMessage answers a frame whose kind the receiver does not
	// recognise, after the handshake; the session goes on.
	ErrorUnsupportedMessage
)

// String names the code for logs and error messages.
func (c ErrorCode) String() string {
	names := [...]string{
		"UNSPECIFIED",
		"CONTROL_OVERLOAD",
		"ENVELOPE_REPLAY",
		"INVALID_ENVELOPE",
		"SESSION_PREEMPTED",
		"UNSUPPORTED_PROTOCOL",
		"IDENTITY_MISMATCH",
		"UNSUPPORTED_MESSAGE",
	}

	if int(c) >= len(names) {
		return "UNKNOWN"
	}

	return names[c]
}

// ErrorCodes lists every declared code. A code added to the constants but not
// here is caught by the package's own completeness test rather than by
// whichever mapping first meets it on the wire.
func ErrorCodes() []ErrorCode {
	return []ErrorCode{
		ErrorUnspecified,
		ErrorControlOverload,
		ErrorEnvelopeReplay,
		ErrorInvalidEnvelope,
		ErrorSessionPreempted,
		ErrorUnsupportedProtocol,
		ErrorIdentityMismatch,
		ErrorUnsupportedMessage,
	}
}

// ProtocolError reports a failure of the stream. A zero identifier means that
// axis is not known. SessionGeneration is a pointer because generation zero
// is a real generation: nil says the error names none.
//
// The message is the sender's own words for logs. A received one is never
// read: the decoder drops it before it enters the process.
type ProtocolError struct {
	Code              ErrorCode
	Message           string
	AttemptID         ids.AttemptID
	MessageID         ids.MessageID
	SessionGeneration *uint64
}

// NewStreamError builds one stream error. A relay envelope's error names the
// envelope by its message id, and the attempt only when the envelope's signed
// header authenticated: an attempt named from bytes nobody's key stands
// behind would be a claim this node cannot back. The session stamps the
// session generation on before the frame is sent.
func NewStreamError(code ErrorCode, message string, attemptID ids.AttemptID, messageID ids.MessageID) *ProtocolError {
	return &ProtocolError{
		Code:              code,
		Message:           message,
		AttemptID:         attemptID,
		MessageID:         messageID,
		SessionGeneration: nil,
	}
}

// NewSessionError builds a stream error about the session itself rather than
// about one envelope, such as the answer to a frame this node does not
// recognise or to a control lane that is full.
func NewSessionError(code ErrorCode, message string) *ProtocolError {
	return NewStreamError(code, message, ids.AttemptID{}, ids.MessageID{})
}

// SignedArtifact is a canonical artifact together with the identity signature
// standing over it. Both halves are exact bytes: nothing in this repository
// re-encodes or re-signs a stored artifact.
type SignedArtifact struct {
	Canonical         []byte
	IdentitySignature []byte
}

// CertificateFrame is an account certificate as a frame carries it: its
// canonical bytes and its participants' signed acceptances beside them.
type CertificateFrame struct {
	Canonical   []byte
	Acceptances []SignedArtifact
}

// RelayReceipt is a message-scoped acknowledgement: RelayStored from the Hub
// to the sender, RelayAccepted from the recipient to the Hub.
type RelayReceipt struct {
	MessageID ids.MessageID
	AttemptID ids.AttemptID
}

// BackendDescriptor is this signer's self-reported MPC backend, as the V1
// hello carries it: unsigned diagnostic data beside the signed body, never
// part of it.
//
// The V1 hello carries a LIST of them, because one build can support more
// than one address format's backend at once. The Hub replaces whatever it
// held for this signer with the whole array on every hello, and refuses to
// create an account whose address format no participant announced a backend
// for. It names no curve: the hub derives the curve, as everything else, from
// the suite. It is a product-owned type here rather than the adapter's own so
// the value travels from the crypto backend to the wire without any layer between
// them naming the other.
type BackendDescriptor struct {
	Suite   protocol.Suite
	Backend string
	Version string
}

// Complete reports whether every field a Hub needs is present. An incomplete
// descriptor is not sent at all: an absent field is not a report of "no
// backend", and the Hub treats an omitted descriptor as "nothing new to say"
// rather than as a retraction.
func (d BackendDescriptor) Complete() bool {
	return d.Suite != "" && d.Backend != "" && d.Version != ""
}
