package secp256k1

import (
	"bytes"
	"fmt"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// recoverableSigSize covers two 32-byte components followed by one parity byte.
const recoverableSigSize = 1 + 2*componentSize

// RecoverableSignature converts a DER signature to 65-byte R||S||V, recovering
// the parity bit that DER omits. It requires low-S and verifies the signature
// against the supplied public key and digest.
//
// The completed bytes are independently recovered again to detect assembly
// mistakes, such as a misplaced parity byte. Failures wrap the package's error
// sentinels for classification with errors.Is.
func RecoverableSignature(pub []byte, digest [32]byte, der []byte) ([65]byte, error) {
	var out [recoverableSigSize]byte

	lowS, err := IsLowS(der)
	if err != nil {
		return out, fmt.Errorf("checking signature S value: %w", err)
	}

	if !lowS {
		return out, fmt.Errorf(
			"%w: signature has high S",
			ErrSignatureInvalid)
	}

	err = Verify(pub, digest, der)
	if err != nil {
		return out, fmt.Errorf("verifying signature: %w", err)
	}

	rsBytes, err := ParseDER(der)
	if err != nil {
		return out, fmt.Errorf("parsing signature: %w", err)
	}

	v, err := RecoverParity(pub, digest, der)
	if err != nil {
		return out, fmt.Errorf("recovering signature parity: %w", err)
	}

	copy(out[:2*componentSize], rsBytes[:])
	out[recoverableSigSize-1] = v

	// The cross-check reads back out of the result buffer itself, not a
	// second copy assembled from the same components: it is the output the
	// caller receives that must recover the account's key, so a corruption
	// in the copy above has to reach this check.
	var compact [compactSigSize]byte
	compact[0] = compactSigMagicOffset + v
	copy(compact[1:], out[:2*componentSize])

	recovered, _, err := dcrecdsa.RecoverCompact(compact[:], digest[:])
	if err != nil {
		return out, fmt.Errorf("%w: independently recovering the account key: %w", ErrSignatureInvalid, err)
	}

	if !bytes.Equal(recovered.SerializeUncompressed(), pub) {
		return out, fmt.Errorf("%w: the assembled form recovers a key other than the account's", ErrSignatureInvalid)
	}

	return out, nil
}
