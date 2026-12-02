package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
)

// DecodeVaultAcceptance reverses VaultAcceptance.Canonical. IdentitySignature is
// nil because it is not part of the signed canonical bytes; callers must attach
// the signature and call Verify before trusting the result.
//
// Unsupported versions return ErrUnsupported; malformed encodings return
// ErrInvalid. Decoding alone does not establish validity or authenticity.
func DecodeVaultAcceptance(canonicalBytes []byte) (*VaultAcceptance, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a vault acceptance: %w", ErrInvalid, err)
	}

	var a VaultAcceptance

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the vault acceptance version: %w", ErrInvalid, err)
	}

	if version != VaultAcceptanceVersion {
		return nil, fmt.Errorf(
			"%w: vault acceptance version %d, want %d", ErrUnsupported, version, VaultAcceptanceVersion)
	}

	// The constant, not the variable just proved equal to it: what this
	// field ends up holding is this package's own value, and naming it says
	// so (the convention every decoder in this package follows).
	a.Version = VaultAcceptanceVersion

	a.VaultHash, err = dec.String()
	if err != nil {
		return nil, fmt.Errorf("%w: reading vault_hash: %w", ErrInvalid, err)
	}

	a.SignerID, err = decodeUUIDField(dec, "signer_id")
	if err != nil {
		return nil, err
	}

	err = decodeVaultAcceptanceTail(dec, &a)
	if err != nil {
		return nil, err
	}

	return &a, nil
}

// decodeVaultAcceptanceTail reads the decision and the timestamp that close
// a vault acceptance, and finishes the decode.
func decodeVaultAcceptanceTail(dec *canonical.Decoder, a *VaultAcceptance) error {
	decision, err := dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading decision: %w", ErrInvalid, err)
	}

	a.Decision = Decision(decision)

	a.DecidedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading decided_at_unix_ms: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return fmt.Errorf("%w: finishing the vault acceptance decode: %w", ErrInvalid, err)
	}

	return nil
}
