package announcementresponder

import (
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// A committed response is built here: the exact stored bytes of an artifact
// this node signed. A verdict answer is built in answers.go, and a stream
// error carries only the stream's own codes.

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
// The stored artifact must be one the class carries (carries): a key
// generation's stored answer that is not a key attestation is this signer's
// own storage fault. It is returned as one, so it is reported and the
// control stays due, and the Hub is told nothing.
func answerAttempt(class pairing.ResponseClass, stored []byte) (*pairing.SignerFrame, error) {
	response, err := artifact.DecodeResponse(stored)
	if err != nil {
		return nil, werr.Wrapf(err, "the stored %s is not an attempt response container", class)
	}

	err = carries(class, response)
	if err != nil {
		return nil, err
	}

	return signedAnswer(class, pairing.SignedArtifact{
		Canonical: response.Canonical, IdentitySignature: response.IdentitySignature,
	}, response.QuorumSignature), nil
}

// carries refuses, as a StorageFailure, a stored key generation answer that
// is not a key attestation, so the key attestation frame carries nothing
// else. The other classes are answered as they are stored.
func carries(class pairing.ResponseClass, response artifact.Response) error {
	if class != pairing.ResponseKeyAttestation {
		return nil
	}

	_, err := artifacts.DecodeKeyAttestation(response.Canonical)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"this attempt's stored answer is not a key attestation")
	}

	return nil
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

// overloaded is the stream error a control earns that this node cannot take
// now and will take later: CONTROL_OVERLOAD, naming the control's attempt. It
// asks the hub to slow down and to deliver the control again, and it is no
// answer about the work.
func overloaded(message string, about announcement) *pairing.SignerFrame {
	return streamError(pairing.ErrorControlOverload, message, about.AttemptID, ids.MessageID{})
}
