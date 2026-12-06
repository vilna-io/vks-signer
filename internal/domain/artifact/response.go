package artifact

import (
	"bytes"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Response stores a ceremony attempt's complete answer for byte-identical
// redelivery. DKG stores an attestation pair, activation also stores the result
// party's quorum signature, and signing stores an unsigned result payload.
//
// The shared container lets attempt rows decode independently of attempt kind.
// It differs from the transaction's result_payload_bytes column, which stores
// only the raw canonical wire payload.
type Response struct {
	Canonical         []byte
	IdentitySignature []byte
	QuorumSignature   []byte
}

// SignedResponse builds a response from an artifact pair, for the two kinds
// that produce no quorum signature.
func SignedResponse(signed Signed) Response {
	return Response{
		Canonical:         signed.Canonical,
		IdentitySignature: signed.IdentitySignature,
		QuorumSignature:   nil,
	}
}

// Encode returns the exact bytes to persist. The result shares no memory with
// the receiver's fields.
func (r Response) Encode() []byte {
	return canonical.New().
		Bytes(r.Canonical).
		Bytes(r.IdentitySignature).
		Bytes(r.QuorumSignature).
		Finish()
}

// DecodeResponse reverses Encode.
//
// Only the canonical half is required. An absent signature is a real shape
// here (the transaction result has none) and an absent quorum signature is the
// ordinary case (every participant that is not the designated result party of
// an activation self-test), so refusing either would refuse rows this signer
// itself wrote. What is refused is a container that is not this container at
// all, and one carrying nothing to answer with.
func DecodeResponse(stored []byte) (Response, error) {
	var empty Response

	decoder, err := canonical.NewDecoder(stored)
	if err != nil {
		return empty, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a stored attempt response")
	}

	canonicalBytes, err := decoder.Bytes()
	if err != nil {
		return empty, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"reading the canonical half of a stored attempt response",
		)
	}

	signature, err := decoder.Bytes()
	if err != nil {
		return empty, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"reading the signature half of a stored attempt response",
		)
	}

	quorumSignature, err := decoder.Bytes()
	if err != nil {
		return empty, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"reading the quorum signature of a stored attempt response",
		)
	}

	err = decoder.Finish()
	if err != nil {
		return empty, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "finishing a stored attempt response decode")
	}

	if len(canonicalBytes) == 0 {
		return empty, werr.Wrapf(
			errorz.StorageFailure,
			"a stored attempt response carries the canonical bytes it answers with",
		)
	}

	return Response{
		Canonical:         bytes.Clone(canonicalBytes),
		IdentitySignature: bytes.Clone(signature),
		QuorumSignature:   bytes.Clone(quorumSignature),
	}, nil
}
