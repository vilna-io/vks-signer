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

// ErrorCode is the peer-error vocabulary. Each declared value's action is
// fixed by the contract rather than chosen by the receiver. The wire set only
// grows, so a received code this build does not declare is carried as its
// number and reads as UNKNOWN: it is logged and acted on in no other way,
// and it is never answered.
//
//lint:wire-enum protobuf mirror: ErrorUnspecified is never a valid state
type ErrorCode uint32

// The V1 codes, in the contract's own order. Appended at the end so the wire
// values of every code this product has already sent stay where they were.
const (
	ErrorUnspecified ErrorCode = iota
	ErrorControlOverload
	ErrorStaleAttempt
	ErrorAttemptExpired
	ErrorEnvelopeReplay
	ErrorInvalidEnvelope
	ErrorNativeStateLost
	ErrorPublicKeyMismatch
	ErrorSessionPreempted
	ErrorUnsupportedProtocol
	ErrorIdentityMismatch
	ErrorAccountStateInvalid
	ErrorIntentInvalid
	// ErrorUnsupportedMessage answers a frame whose kind the receiver does not
	// recognise, after the handshake; the session goes on.
	ErrorUnsupportedMessage
)

// String names the code for logs and error messages.
//
// A table rather than a switch, because the codes are consecutive by
// construction: the switch form carried one branch per code, and a branch per
// value is complexity that says nothing about the code.
func (c ErrorCode) String() string {
	names := [...]string{
		"UNSPECIFIED",
		"CONTROL_OVERLOAD",
		"STALE_ATTEMPT",
		"ATTEMPT_EXPIRED",
		"ENVELOPE_REPLAY",
		"INVALID_ENVELOPE",
		"NATIVE_STATE_LOST",
		"PUBLIC_KEY_MISMATCH",
		"SESSION_PREEMPTED",
		"UNSUPPORTED_PROTOCOL",
		"IDENTITY_MISMATCH",
		"ACCOUNT_STATE_INVALID",
		"INTENT_INVALID",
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
		ErrorStaleAttempt,
		ErrorAttemptExpired,
		ErrorEnvelopeReplay,
		ErrorInvalidEnvelope,
		ErrorNativeStateLost,
		ErrorPublicKeyMismatch,
		ErrorSessionPreempted,
		ErrorUnsupportedProtocol,
		ErrorIdentityMismatch,
		ErrorAccountStateInvalid,
		ErrorIntentInvalid,
		ErrorUnsupportedMessage,
	}
}

// ProtocolError carries every correlation value known at the failure site. A
// zero identifier means that axis is not known, which is why the identifiers
// are typed rather than raw bytes: the zero value of a typed id is the only
// "absent" this vocabulary has.
//
// KeyEpoch is the one axis that cannot borrow that convention, and so is a
// pointer: epoch ZERO is the real epoch of every initial key generation,
// so a value of nil is the only way to say "this
// failure told us nothing about an epoch" without asserting the first one.
// The wire declares the field optional for the same reason.
type ProtocolError struct {
	Code              ErrorCode
	Message           string
	ControlResourceID []byte
	AccountID         ids.AccountID
	// AccountManifestHash is the manifest axis of the same correlation, as
	// bytes, and it is nil wherever this signer has no basis for it. A control
	// announcement carries its manifest WHOLE rather than by hash, and hashing
	// a peer's bytes to label a refusal would assert something this signer did
	// not verify, so only an envelope refusal fills it.
	AccountManifestHash []byte
	KeyEpoch            *uint64
	AttemptID           ids.AttemptID
	MessageID           ids.MessageID
	SignerID            ids.SignerID
	SessionGeneration   uint64
}

// EnvelopeCorrelation is what a refusal says about the relay envelope it
// refused. It is the same axes ProtocolError carries about a frame, and it
// exists so the KeyEpoch rule above is answered where the answer is known
// rather than at each place a refusal is built.
type EnvelopeCorrelation struct {
	AccountID           ids.AccountID
	AccountManifestHash []byte
	// KeyEpoch is nil when the frame told this signer nothing about an epoch.
	KeyEpoch  *uint64
	AttemptID ids.AttemptID
	MessageID ids.MessageID
}

// ClaimedCorrelation reads the routing LABELS of an envelope whose signed
// header did not decode: they let the peer find the frame it sent, and they
// are explicitly not assertions about anybody's work.
//
// The key epoch stays absent, and the wire carries that absence: a frame this
// signer could not read told it nothing about an epoch, and a present zero
// would be a claim with no basis.
func ClaimedCorrelation(env Envelope) EnvelopeCorrelation {
	return EnvelopeCorrelation{
		AccountID:           env.AccountID,
		AccountManifestHash: env.AccountManifestHash,
		KeyEpoch:            nil,
		AttemptID:           env.AttemptID,
		MessageID:           env.MessageID,
	}
}

// ControlCorrelation is what a refusal says about the control announcement it
// refused: the same axes ProtocolError carries, assembled where they are
// known.
//
// It is a type rather than "read them off the frame", because a control frame
// declares only SOME of them. The relay contract gives an account id and a key
// epoch to the account-manifest announcement alone; an activation or signing
// request names an attempt and nothing else, and an invitation, a decision
// request and a certificate name no correlation axis at all. What those
// refusals may say comes from the canonical artifact the receiver decoded, and
// relay 0.3.0 asks for every value known at the failure site — so the receiver
// assembles this and the builders below take it.
//
// KeyEpoch is a pointer for the reason ProtocolError's is: epoch zero is the
// real epoch of every initial key generation, so a present zero is a claim
// rather than an absence.
type ControlCorrelation struct {
	// ResourceID is the LOCAL identifier of the thing a control without an
	// attempt is about — the vault an invitation names, the transaction a
	// decision request names. It is the one correlation value the wire cannot
	// supply.
	ResourceID          []byte
	AccountID           ids.AccountID
	AccountManifestHash []byte
	KeyEpoch            *uint64
	AttemptID           ids.AttemptID
}

// Correlation reads what the FRAME ITSELF declared, and nothing more. It is
// all a refusal taken before the artifact decodes may honestly say.
//
// Only the account-manifest class carries an account and a key epoch on the
// wire, so it is the only one whose correlation reports an epoch; every other
// class leaves it absent rather than claiming the first one.
func (c Control) Correlation() ControlCorrelation {
	about := ControlCorrelation{
		ResourceID:          nil,
		AccountID:           c.AccountID,
		AccountManifestHash: nil,
		KeyEpoch:            nil,
		AttemptID:           c.AttemptID,
	}

	if c.Class == ControlAccountManifest {
		about.KeyEpoch = new(c.KeyEpoch)
	}

	return about
}

// NewControlRefusal builds the protocol error a control announcement earns,
// carrying every correlation value the receiver knows about it.
//
// It names no message: a control is not a relay message and has no message id
// to answer with.
//
// The message is the refusing signer's own words and names no bytes: the
// identifiers beside it are the whole answer, and a peer's text is never
// echoed back. SignerID and SessionGeneration are left zero because they are
// facts about the connection rather than about the announcement; the session
// stamps them on before the frame is sent.
func NewControlRefusal(code ErrorCode, message string, about ControlCorrelation) *ProtocolError {
	return &ProtocolError{
		Code:                code,
		Message:             message,
		ControlResourceID:   about.ResourceID,
		AccountID:           about.AccountID,
		AccountManifestHash: about.AccountManifestHash,
		KeyEpoch:            about.KeyEpoch,
		AttemptID:           about.AttemptID,
		MessageID:           ids.MessageID{},
		SignerID:            ids.SignerID{},
		SessionGeneration:   0,
	}
}

// NewEnvelopeRefusal builds the protocol error one relay envelope earns. The
// correlation decides what it may say about an epoch; the identity and the
// session generation are stamped on by the session, as above.
func NewEnvelopeRefusal(code ErrorCode, message string, about EnvelopeCorrelation) *ProtocolError {
	return &ProtocolError{
		Code:                code,
		Message:             message,
		ControlResourceID:   nil,
		AccountID:           about.AccountID,
		AccountManifestHash: about.AccountManifestHash,
		KeyEpoch:            about.KeyEpoch,
		AttemptID:           about.AttemptID,
		MessageID:           about.MessageID,
		SignerID:            ids.SignerID{},
		SessionGeneration:   0,
	}
}

// NewSessionRefusal builds a protocol error about the session itself rather
// than about one control or envelope, such as the answer to a frame this signer
// does not recognise: it names no resource, attempt or message. The identity
// and the session generation are stamped on by the session.
func NewSessionRefusal(code ErrorCode, message string) *ProtocolError {
	return &ProtocolError{
		Code:                code,
		Message:             message,
		ControlResourceID:   nil,
		AccountID:           ids.AccountID{},
		AccountManifestHash: nil,
		KeyEpoch:            nil,
		AttemptID:           ids.AttemptID{},
		MessageID:           ids.MessageID{},
		SignerID:            ids.SignerID{},
		SessionGeneration:   0,
	}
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
// for. It is a product-owned type here rather than the adapter's own so the
// value travels from the crypto backend to the wire without any layer between
// them naming the other.
type BackendDescriptor struct {
	Suite   protocol.Suite
	Curve   protocol.Curve
	Backend string
	Version string
}

// Complete reports whether every field a Hub needs is present. An incomplete
// descriptor is not sent at all: an absent field is not a report of "no
// backend", and the Hub treats an omitted descriptor as "nothing new to say"
// rather than as a retraction.
func (d BackendDescriptor) Complete() bool {
	return d.Suite != "" && d.Curve != "" && d.Backend != "" && d.Version != ""
}
