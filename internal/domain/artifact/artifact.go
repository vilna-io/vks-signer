package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// hashPrefix is the one form a stored artifact hash may have; the schema's
// own CHECK constraint spells the same rule.
const hashPrefix = "sha256:"

// Signed is one signed artifact split into the two halves that travel
// together: the canonical bytes a signature stands over, and that signature.
type Signed struct {
	Canonical         []byte
	IdentitySignature []byte
}

// Encode returns the exact bytes to persist. The result shares no memory with
// the receiver's fields.
func (s Signed) Encode() []byte {
	return canonical.New().
		Bytes(s.Canonical).
		Bytes(s.IdentitySignature).
		Finish()
}

// Decode reverses Encode.
//
// Every refusal below is a shape that would otherwise become a relay frame
// the Hub reads as a decision this signer never made: a half-empty pair is a
// signature over nothing or bytes nobody signed, and a foreign encoding is
// not this container at all. Nothing here panics — the input is a database
// row, and a row that is not this shape is a coded refusal, not a crash.
func Decode(stored []byte) (Signed, error) {
	decoder, err := canonical.NewDecoder(stored)
	if err != nil {
		return Signed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a stored signed artifact")
	}

	canonicalBytes, err := decoder.Bytes()
	if err != nil {
		return Signed{}, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"reading the canonical half of a stored signed artifact",
		)
	}

	signature, err := decoder.Bytes()
	if err != nil {
		return Signed{}, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"reading the signature half of a stored signed artifact",
		)
	}

	err = decoder.Finish()
	if err != nil {
		return Signed{}, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"finishing a stored signed artifact decode",
		)
	}

	if len(canonicalBytes) == 0 || len(signature) == 0 {
		return Signed{}, werr.Wrapf(
			errorz.StorageFailure,
			"a stored signed artifact carries both canonical bytes and a signature over them",
		)
	}

	return Signed{Canonical: bytes.Clone(canonicalBytes), IdentitySignature: bytes.Clone(signature)}, nil
}

// Hash is the stored artifact's identity: lowercase sha256 over the stored
// bytes themselves, not over either half.
//
// Over the container on purpose. The hash is published in the manager's
// projection and checked by the schema, and both of them see one column — a
// hash of one half could not be recomputed from the row without knowing where
// the split falls.
func Hash(stored []byte) string {
	digest := sha256.Sum256(stored)

	return hashPrefix + hex.EncodeToString(digest[:])
}
