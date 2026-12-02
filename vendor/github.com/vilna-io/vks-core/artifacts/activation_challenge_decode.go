package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeActivationChallenge reverses ActivationChallenge.Canonical and copies
// retained bytes. It parses untrusted input without authenticating the challenge;
// callers must validate it against the expected session and account state.
//
// Unsupported versions return ErrUnsupported; malformed encodings return ErrInvalid.
func DecodeActivationChallenge(canonicalBytes []byte) (*ActivationChallenge, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding an activation challenge: %w", ErrInvalid, err)
	}

	var challenge ActivationChallenge

	err = decodeActivationChallengeHeader(dec, &challenge)
	if err != nil {
		return nil, err
	}

	err = decodeActivationChallengeBody(dec, &challenge)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing an activation challenge decode: %w", ErrInvalid, err)
	}

	return &challenge, nil
}

// decodeActivationChallengeHeader reads the version and the account id, split
// out purely to keep DecodeActivationChallenge's own cognitive complexity
// under the repository's threshold -- the same reason
// decodeDKGAttestationHeader is split out of decodeOneDKGAttestation.
func decodeActivationChallengeHeader(dec *canonical.Decoder, challenge *ActivationChallenge) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the activation challenge version: %w", ErrInvalid, err)
	}

	if version != ActivationChallengeVersion {
		return fmt.Errorf(
			"%w: activation challenge version %d, want %d", ErrUnsupported, version, ActivationChallengeVersion)
	}

	challenge.Version = ActivationChallengeVersion

	challenge.AccountID, err = decodeUUIDField(dec, "account_id")
	if err != nil {
		return err
	}

	return nil
}

// decodeActivationChallengeBody reads everything after the account id:
// DecodeActivationChallenge's own second half.
func decodeActivationChallengeBody(dec *canonical.Decoder, challenge *ActivationChallenge) error {
	var err error

	challenge.AccountManifestHash, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading the activation challenge account_manifest_hash: %w", ErrInvalid, err)
	}

	challenge.KeyEpoch, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading the activation challenge key_epoch: %w", ErrInvalid, err)
	}

	challenge.AttemptID, err = decodeUUIDField(dec, "attempt_id")
	if err != nil {
		return err
	}

	publicKey, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the activation challenge public_key: %w", ErrInvalid, err)
	}

	challenge.PublicKey = cloneBytes(publicKey)

	nonce, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading the activation challenge nonce: %w", ErrInvalid, err)
	}

	challenge.Nonce = cloneBytes(nonce)

	return nil
}
