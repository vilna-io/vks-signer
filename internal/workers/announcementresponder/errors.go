package announcementresponder

import (
	"errors"
	"fmt"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Every answer this package puts on the wire is built here, and there are only
// two shapes of them: a committed response carrying exact stored bytes, and a
// protocol error carrying the closed V1 code whose action the Hub must take.
//
// The session fills in this signer's own identity and the session generation
// on an error frame — those are facts about the connection rather than about
// the announcement — so nothing below sets them.

// answer builds a committed control response from the exact bytes a row holds.
//
// The bytes are DECODED rather than reconstructed: a stored artifact is the
// pair {canonical, identity signature}, the wire frame is exactly that pair,
// and the mapping between them is the only thing that happens here. Nothing in
// this package signs anything to answer a re-announcement.
func answer(class pairing.ResponseClass, stored []byte) (*pairing.SignerFrame, error) {
	signed, err := artifact.Decode(stored)
	if err != nil {
		return nil, werr.Wrapf(err, "the stored %s is not a signed artifact container", class)
	}

	return signedAnswer(class, pairing.SignedArtifact(signed), nil), nil
}

// answerAttempt builds a committed control response from the exact bytes one
// ATTEMPT row holds.
//
// It is the wider container's reader: an attempt stores the complete response
// it produced, quorum signature included, so a reannouncement reproduces the
// first answer byte for byte and in the same shape. Nothing here re-signs and
// nothing here reconstructs.
//
// The stored artifact decides whether the class can carry it (carries): a
// key generation answered with a DKG attestation is refused as a stale
// attempt rather than put into a key attestation frame, so the Hub replaces
// the attempt instead of reading one artifact as another. A stored answer
// that is neither attestation is this signer's own storage fault: it is
// returned as one, so it is reported and the control stays due, and the Hub
// is told nothing.
func answerAttempt(
	class pairing.ResponseClass, stored []byte, control announcement,
) (*pairing.SignerFrame, error) {
	response, err := artifact.DecodeResponse(stored)
	if err != nil {
		return nil, werr.Wrapf(err, "the stored %s is not an attempt response container", class)
	}

	carried, err := carries(class, response)
	if err != nil {
		return nil, err
	}

	if !carried {
		return refuse(pairing.ErrorStaleAttempt,
			"this attempt's stored answer is not a key attestation", control), nil
	}

	return signedAnswer(class, pairing.SignedArtifact{
		Canonical: response.Canonical, IdentitySignature: response.IdentitySignature,
	}, response.QuorumSignature), nil
}

// carries reports whether a stored response is an artifact of class. Only
// the key attestation class is checked, because a key generation attempt is
// the one kind whose row may hold either of two artifacts: the key
// attestation this node signs, or a DKG attestation stored by a node that
// reported one. The second is not carried; bytes that are neither are a
// StorageFailure. The other classes have one shape each.
func carries(class pairing.ResponseClass, response artifact.Response) (bool, error) {
	if class != pairing.ResponseKeyAttestation {
		return true, nil
	}

	_, keyErr := artifacts.DecodeKeyAttestation(response.Canonical)
	if keyErr == nil {
		return true, nil
	}

	_, dkgErr := artifacts.DecodeDKGAttestation(response.Canonical)
	if dkgErr == nil {
		return false, nil
	}

	return false, werr.Wrapf(errors.Join(errorz.StorageFailure, keyErr, dkgErr),
		"this attempt's stored answer is neither a key attestation nor a DKG attestation")
}

// signedAnswer builds a response from an already-decoded pair. quorumSignature
// is set only by the designated result party of an activation self-test; its
// absence everywhere else is expected.
func signedAnswer(
	class pairing.ResponseClass,
	artifactBytes pairing.SignedArtifact,
	quorumSignature []byte,
) *pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class:           class,
			Artifact:        artifactBytes,
			QuorumSignature: quorumSignature,
		},
	}
}

// payload wraps a committed canonical response without an identity signature.
// Transaction results are not manager-signed decision artifacts; their wire
// message contains canonical result bytes only.
func payload(class pairing.ResponseClass, canonicalBytes []byte) *pairing.SignerFrame {
	return signedAnswer(class, pairing.SignedArtifact{
		Canonical: canonicalBytes, IdentitySignature: nil,
	}, nil)
}

// refuse builds an attempt- or resource-scoped protocol error carrying every
// correlation value this signer knows about the announcement.
//
// It takes the ANNOUNCEMENT rather than the frame, and that is the whole point
// of announcement existing: the frame declares an account and an epoch for one
// class out of six, while the canonical artifact it carries names them for all
// of them, and relay 0.3.0 asks for every value known at the failure site. A
// refusal built from the frame alone would answer "this intent cannot be
// described" with no account, no epoch and no transaction id — a terminal
// answer naming nothing to act on.
//
// The message is this signer's own words and names no bytes: the identifiers
// beside it are the whole answer, and a peer's text is never echoed back.
func refuse(code pairing.ErrorCode, message string, about announcement) *pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: pairing.NewControlRefusal(code, message, about.about),
	}
}

// unnamedTransferRefusal is the text of a refusal whose reason has no words
// of its own in transferRefusals.
const unnamedTransferRefusal = "this transfer cannot be admitted"

// transferRefusals are the signer's own words for each reason it refuses a
// transfer for, or leaves a transfer frame or an inventory request
// unanswered for; a reason that is never answered keeps its words here too,
// so every reason has them. They name no value the frame carried.
func transferRefusals() map[transfer.Reason]string {
	return map[transfer.Reason]string{
		transfer.ReasonBaseNotYet:          "this signer holds no base of this transfer yet",
		transfer.ReasonVersionNotYet:       "this signer does not hold the version this transfer names as final yet",
		transfer.ReasonNotMatched:          "this signer holds no try this frame belongs to",
		transfer.ReasonNotMember:           "this signer holds no seat in the vault",
		transfer.ReasonInventoryTooSoon:    "this signer was asked for more inventories than it answers",
		transfer.ReasonInventoryTooLarge:   "this signer holds more copies than one inventory lists",
		transfer.ReasonExpired:             "this transfer's window has elapsed",
		transfer.ReasonAccountMismatch:     "this transfer names another account than its try",
		transfer.ReasonManifestInvalid:     "this transfer's account manifest cannot be admitted",
		transfer.ReasonBaseInvalid:         "this transfer's base certificate does not verify",
		transfer.ReasonRestoredVault:       "this signer holds the vault as restored from a backup",
		transfer.ReasonVersionNotCurrent:   "this transfer names a vault version that is not this signer's current one",
		transfer.ReasonNoSeat:              "this signer holds no seat in the version this transfer names",
		transfer.ReasonVersionNotLater:     "this transfer names a vault version that is not later than its base",
		transfer.ReasonEpochRefused:        "this transfer names a key epoch this signer does not admit",
		transfer.ReasonBaseEpochMismatch:   "this transfer starts from another base than the one this signer holds",
		transfer.ReasonOverLimit:           "this signer holds as many accounts as it may",
		transfer.ReasonNoSettings:          "this signer has no settings to count accounts against",
		transfer.ReasonAttemptReused:       "this attempt names another transfer on this signer",
		transfer.ReasonVersionMoved:        "the vault version moved while this transfer was admitted",
		transfer.ReasonCopyChanged:         "this request names another copy than the one this signer answered with",
		transfer.ReasonOwnSeatRequested:    "this request asks this signer for its own seat",
		transfer.ReasonTryGone:             "this signer no longer holds this transfer's try",
		transfer.ReasonAccountChanged:      "this transfer changes the account it starts from",
		transfer.ReasonRequestTooSoon:      "this signer was sent more restore requests than it answers",
		transfer.ReasonBundleTooSoon:       "this signer was sent more restore bundles than it answers",
		transfer.ReasonTryNotYet:           "this signer holds no try this self-test belongs to yet",
		transfer.ReasonShareNotYet:         "this signer has not restored the share this self-test needs yet",
		transfer.ReasonSelfTestBusy:        "this signer is running a self-test of this try or as many as it may",
		transfer.ReasonSelfTestTooSoon:     "this signer was sent more self-test requests than it admits",
		transfer.ReasonAttemptMismatch:     "this self-test's challenge names another attempt than its request",
		transfer.ReasonDeadlineMissing:     "this self-test request carries no deadline",
		transfer.ReasonHolderMismatch:      "this signer is not the holder this transfer's base version names for its seat",
		transfer.ReasonNoRestoredShare:     "this signer holds no restored share of this try",
		transfer.ReasonBaseMoved:           "this signer's account is no longer the base of this try",
		transfer.ReasonChallengeInvalid:    "this self-test's challenge cannot be admitted",
		transfer.ReasonQuorumInvalid:       "this self-test's quorum is not one this signer may run",
		transfer.ReasonQuorumUsed:          "this try already holds a self-test for this quorum",
		transfer.ReasonSelfTestLimit:       "this signer ran as many self-tests of this account as it may",
		transfer.ReasonProofInvalid:        "this transfer carries a proof of a spent key epoch this signer cannot admit",
		transfer.ReasonPredecessorNotYet:   "this signer holds no certificate this draft starts from yet",
		transfer.ReasonCertificateConflict: "this signer accepts no other certificate of this account at this key epoch",
		transfer.ReasonCertificateInvalid:  "this certificate draft cannot be admitted",
		transfer.ReasonShareMismatch:       "the new holder's share is not the one this draft names for its seat",
		transfer.ReasonShareAttested:       "this signer attested another share of this account",
		transfer.ReasonNoKeyAttestation:    "this signer has no key attestation of this try",
		transfer.ReasonAcceptanceLimit:     "this signer accepted as many certificates of this account as it may for now",
	}
}

// transferRefusal is the error frame of a refused transfer manifest, scoped
// to everything the announcement names (transferRefusalAbout).
func transferRefusal(r transfer.Refusal, control announcement) *pairing.SignerFrame {
	return transferRefusalAbout(r, control.about)
}

// transferRefusalAbout is the error frame of a refused transfer frame, the
// one both doors of a transfer answer with: an expired attempt for an
// elapsed window or deadline, a stale one otherwise, in the signer's own
// words for the reason, naming what about says and nothing else.
func transferRefusalAbout(r transfer.Refusal, about pairing.ControlCorrelation) *pairing.SignerFrame {
	code := pairing.ErrorStaleAttempt
	if r.Expired {
		code = pairing.ErrorAttemptExpired
	}

	message, named := transferRefusals()[r.Reason]
	if !named {
		message = unnamedTransferRefusal
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameError, Error: pairing.NewControlRefusal(code, message, about)}
}

// protocolCode maps a proven failure classification to a relay code.
// Pass the sentinel matched by the branch, not an arbitrary cause chain: an
// outer storage/rollback error must not turn a permanent conflict into retryable
// CONTROL_OVERLOAD.
//
// InvalidIntent is a class of causes rather than one sentinel, so it is checked
// before Kind and may receive the guarded cause chain. Domain-only refusals keep
// explicit protocol codes; this resolver cannot infer an absent classification.
//
// Unclassified failures or unknown Kinds panic as programming errors rather
// than producing a guessed wire verdict.
func protocolCode(classification error) pairing.ErrorCode {
	if transactiondomain.InvalidIntent(classification) {
		return pairing.ErrorIntentInvalid
	}

	resolved := errorz.Resolve(classification)
	if resolved == nil {
		panic("protocolCode: the failure carries no errorz classification and no invalid-intent sentinel")
	}

	switch resolved.Kind {
	case errorz.InvalidArgument:
		// Invalid input describes an unusable announced artifact, not a failed signer;
		// answer INTENT_INVALID.
		return pairing.ErrorIntentInvalid
	case errorz.NotFound, errorz.Precondition, errorz.Conflict:
		// The announcement disagrees with what this signer holds: a name
		// nothing backs, a window that has closed, a stored row that
		// contradicts the bytes. The one code whose action is "close this
		// attempt" is STALE_ATTEMPT.
		return pairing.ErrorStaleAttempt
	case errorz.Unavailable, errorz.Internal, errorz.Unauthenticated, errorz.Forbidden:
		// Local management authentication errors cannot arise in worker composition;
		// if one is misrouted here, it is a local failure rather than evidence
		// against the signed announcement. The retryable
		// code keeps the control due instead of ending the attempt, the same
		// reading the hub's own error mapping gives its storage and backend
		// failures.
		return pairing.ErrorControlOverload
	default:
		// Every errorz.Kind is a real declared value; reaching here means one
		// was added to the closed set without a row in this table.
		panic(fmt.Sprintf("unsupported errorz.Kind: %v", resolved.Kind))
	}
}
