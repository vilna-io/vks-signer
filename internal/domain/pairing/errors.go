package pairing

import "errors"

// TokenPrefix is the whole of the enrollment token's version negotiation, and
// the only part of a token that is not secret: it is identical in every token
// ever minted.
//
// It lives here because two layers that may not import each other both need
// it and must never disagree about it — the application parser refuses a token
// that does not start with it, and the HTTP boundary uses it to find where the
// SECRET half of a token begins so it can refuse to echo it. A second copy of
// this string is a copy that can drift into letting a credential through.
const TokenPrefix = "vksenroll:v1:"

// The pairing vocabulary. Every refusal the enrollment exchange or the
// manager-facing pairing surface can produce is one of these, and both the
// outbound Hub adapter and the HTTP boundary classify against them: the
// adapter decides which one a Hub answer is, and the transport decides which
// contract response each one becomes. They live in the domain because those
// two layers may not import each other.
//
// None of them ever carries the enrollment token, and none of them wraps the
// underlying cause: the causes here describe a request whose body is the
// token, so a cause chain rendered with %v is exactly how a token would
// escape.
var (
	// ErrEnrollmentTransient permits a bounded retry inside the current confirmation only.
	ErrEnrollmentTransient = errors.New("the enrollment transport is temporarily unavailable")

	// ErrTokenMalformed reports a token that is not a vksenroll:v1 credential
	// at all. It is decided locally, before any Hub is contacted.
	ErrTokenMalformed = errors.New("the enrollment token is malformed")

	// ErrTokenRefused reports a Hub that did not accept the token: unknown,
	// expired, already consumed, or minted for a different Hub address.
	ErrTokenRefused = errors.New("the Hub refused the enrollment token")

	// ErrIdentityRejected reports a Hub that has already completed this
	// enrollment for a different signer identity.
	ErrIdentityRejected = errors.New("the Hub rejected this signer identity for the enrollment")

	// ErrHubUnavailable reports a Hub that could not be reached, failed, or
	// answered something this signer cannot use. Retrying may succeed.
	ErrHubUnavailable = errors.New("the Hub enrollment endpoint is unavailable")

	// ErrHubSubstitution reports a completed enrollment whose Hub identity,
	// Hub id or relay address is not byte-for-byte the one the manager
	// confirmed. Nothing is persisted when it happens.
	ErrHubSubstitution = errors.New("the Hub completed the enrollment with values the manager did not confirm")

	// ErrAlreadyPaired reports the singleton: this signer already has a Hub.
	ErrAlreadyPaired = errors.New("this signer is already paired with a Hub")

	// ErrEnrollmentPending reports a second, different token offered while an
	// attempt is still live. The manager cancels the pending one first.
	ErrEnrollmentPending = errors.New("a different Hub pairing is already pending confirmation")

	// ErrNoPendingEnrollment reports a confirmation with nothing to confirm —
	// including after a restart, which loses the attempt by construction.
	ErrNoPendingEnrollment = errors.New("no Hub pairing is pending confirmation")

	// ErrEnrollmentExpired reports an attempt whose window has passed.
	ErrEnrollmentExpired = errors.New("the pending Hub pairing has expired")

	// ErrRosterUntrusted reports a resolve answer this signer will not act
	// on: a missing, duplicate or unexpected bundle, or a key that does not
	// reproduce the fingerprint the accepted vault manifest pinned. It is
	// attempt-terminal and no MPC frame is ever sent under those keys.
	//
	ErrRosterUntrusted = errors.New(
		"the Hub's signer bundles do not match the vault manifest this attempt runs under")

	// ErrDirectoryUnreachable reports a resolve call that never reached the
	// Hub to ask: the connection was down, or the call was cancelled or
	// timed out before an answer arrived. It is the sibling of
	// workers/announcementresponder's ErrNoHubSession -- same seam, same
	// reconnect window, same "nothing native has started yet" reasoning --
	// for the one condition only the outbound Hub adapter can tell apart
	// from a genuine Hub answer: gRPC's own status code, which is why it is
	// decided in hubclient rather than here and only the verdict travels.
	// A Hub that DID answer -- refused a signer, sent a malformed bundle --
	// is never this: that is ErrRosterUntrusted, or the plain resolve
	// failure this signer has always treated as attempt-terminal.
	ErrDirectoryUnreachable = errors.New("the Hub could not be reached to resolve this attempt's participants")
)

// Malformed session-plane fields inside an established session are
// process-terminal: the signer cannot safely continue a session whose own
// frames it cannot read. A Hub hello or refusal that fails to decode is the
// exception: before the handshake it ends the attempt, inside a session it ends
// the session. A frame class this
// build does not know is neither of these: it decodes as HubFrameUnknown.
//
// Malformed payloads in known attempt-frame classes are different: they refuse
// a frame or attempt without ending the process. Separate sentinels preserve
// this distinction across the adapter and session layers, preventing malformed
// peer input from forcing a signer restart.
var (
	ErrUnmappableFrame  = errors.New("frame is not in the relay contract")
	ErrUndecodableFrame = errors.New("frame payload does not decode")
)
