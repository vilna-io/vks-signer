package keyprotector

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// RestoreCustodian is the signer custodian's transfer capability: it signs
// the key attestations of a transfer, and seals and opens the shares it
// holds. The identity private key it works with never leaves it. It holds
// the signer custodian's own keys and material custody, so closing the
// signer custodian closes it too.
//
// It judges nothing a hub sent: what a statement asserts is its caller's to
// decide first.
type RestoreCustodian struct {
	signerID ids.SignerID
	keys     *identityKeys
	material *MaterialCustodian
}

func newRestoreCustodian(
	signerID ids.SignerID,
	keys *identityKeys,
	material *MaterialCustodian,
) *RestoreCustodian {
	return &RestoreCustodian{signerID: signerID, keys: keys, material: material}
}

// Restore returns the separately scoped transfer capability. It does not
// expose the underlying keys or root protector.
func (c *SignerCustodian) Restore() *RestoreCustodian {
	if c == nil {
		return nil
	}

	return c.restore
}

// SealMaterial seals a share as account material under its full
// binding, as the material custody seals every share. plaintext stays the
// caller's to zero; a nil plaintext is refused.
func (c *RestoreCustodian) SealMaterial(
	ctx context.Context,
	binding domainsigner.MaterialBinding,
	plaintext *secret.Buf,
) (secret.Sealed, error) {
	if c == nil {
		return secret.Sealed{}, closedError()
	}

	return c.material.Seal(ctx, binding, plaintext)
}

// OpenMaterial opens a share this signer sealed as account material, under
// the binding it was sealed with, as the material custody opens every share.
// The returned buffer belongs to the caller, who zeroes it as soon as the
// call it serves is done.
func (c *RestoreCustodian) OpenMaterial(
	ctx context.Context,
	binding domainsigner.MaterialBinding,
	sealed secret.Sealed,
) (*secret.Buf, error) {
	if c == nil {
		return nil, closedError()
	}

	return c.material.Open(ctx, binding, sealed)
}

// SignKeyAttestation signs this signer's key attestation of a share it holds
// for a transfer, as the signer custodian signs one of a key generation:
// the signer is always this signer, whatever value names, and what the
// statement asserts is the caller's to have read from its own share and
// records.
func (c *RestoreCustodian) SignKeyAttestation(
	ctx context.Context,
	value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	return signKeyAttestation(ctx, c.keys, c.signerID, value)
}
