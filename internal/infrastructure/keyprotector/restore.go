package keyprotector

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ErrPartUnopened is the one answer of OpenRestoreParts when a part does not
// open for this signer: not sealed to it, not sealed by the issuer named, or
// not a restore part at all. It is the domain's transfer.ErrPartUnopened, so
// the restorer tells it apart without naming this package, and it carries
// no detail, so nothing another party put into a part reaches an error.
var ErrPartUnopened = transfer.ErrPartUnopened

// RestoreCustodian is the signer custodian's restore capability: it opens
// this signer's recovery keys and the restore parts sealed to it, seals its
// decryption parts to a seat's new holder, signs the restore artifacts and
// the key attestations of a transfer, and seals and opens the shares it
// holds.
// The identity and encryption private keys it works with never leave it.
// It holds the signer custodian's own keys, material and recovery custody,
// so closing the signer custodian closes it too.
//
// It judges nothing a hub sent: whether to answer, which version, copy,
// recipient key and deadline apply, are its caller's to decide first.
type RestoreCustodian struct {
	signerID ids.SignerID
	keys     *identityKeys
	material *MaterialCustodian
	recovery *RecoveryCustodian
}

func newRestoreCustodian(
	signerID ids.SignerID,
	keys *identityKeys,
	material *MaterialCustodian,
	recovery *RecoveryCustodian,
) *RestoreCustodian {
	return &RestoreCustodian{signerID: signerID, keys: keys, material: material, recovery: recovery}
}

// Restore returns the separately scoped restore capability. It does not
// expose the underlying keys or root protector.
func (c *SignerCustodian) Restore() *RestoreCustodian {
	if c == nil {
		return nil
	}

	return c.restore
}

// OpenRecoveryKey opens this signer's recovery private key of one vault and
// issue, sealed under that binding. The returned buffer belongs to the
// caller, who zeroes it as soon as the decryption it serves is done; the
// library calls it is passed to only borrow it.
func (c *RestoreCustodian) OpenRecoveryKey(
	ctx context.Context,
	binding domainsigner.RecoveryKeyBinding,
	sealed secret.Sealed,
) (*secret.Buf, error) {
	if c == nil {
		return nil, closedError()
	}

	return c.recovery.Open(ctx, binding, sealed)
}

// SealRestorePart seals partial, this signer's decryption part of a seat's
// share backup, to the holder of part.Seat in seal.Version under
// seal.Recipient, and signs the part as this signer. The issuer is always
// this signer, whatever part names, and the envelope carries a fresh
// message id; part.CreatedAtUnixMs is kept as the caller set it.
//
// It refuses, before anything is sealed, a nil partial, a deadline not after
// the part's creation, and every value the artifact refuses, among them a
// recipient key whose fingerprint is not the one seal.Version records for
// the seat's holder. The caller judged every value first, so a refusal is a
// backend failure. partial stays the caller's to zero; nothing is retained.
func (c *RestoreCustodian) SealRestorePart(
	ctx context.Context,
	part artifacts.ShareRestorePart,
	seal transfer.RestoreSeal,
	partial *secret.Buf,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	if partial == nil {
		return artifact.Signed{}, werr.Wrapf(errorz.BackendFailure, "a restore part needs a decryption part to seal")
	}

	if seal.ExpiresAtUnixMs <= part.CreatedAtUnixMs {
		return artifact.Signed{}, werr.Wrapf(errorz.BackendFailure, "a restore part must expire after its creation")
	}

	messageID, err := uuid.NewRandom()
	if err != nil {
		return artifact.Signed{}, werr.Wrapf(
			errors.Join(errorz.BackendFailure, err),
			"minting a restore part message id",
		)
	}

	part.IssuerSignerID = c.signerID.UUID()

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, buildErr := artifacts.NewShareRestorePart(rand.Reader, private, part, artifacts.RestorePartSeal{
			Version:         seal.Version,
			Recipient:       seal.Recipient,
			Suite:           seal.Suite,
			MessageID:       messageID,
			ExpiresAtUnixMs: seal.ExpiresAtUnixMs,
			Partial:         partial.Bytes(),
		})
		if buildErr != nil {
			return artifact.Signed{}, werr.Wrapf(
				errors.Join(errorz.BackendFailure, buildErr),
				"sealing own restore part",
			)
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// SignRestoreRefusal signs this signer's refusal to send its part of a
// restore. The issuer is always this signer, whatever part names; a value
// the artifact refuses is a backend failure.
func (c *RestoreCustodian) SignRestoreRefusal(
	ctx context.Context,
	part artifacts.ShareRestorePart,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	part.IssuerSignerID = c.signerID.UUID()

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewShareRestoreRefusal(private, part)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "signing own restore refusal")
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// OpenRestoreParts opens, in order, each part sealed to this signer, under
// the issuer key issuers holds for the part's issuer, and returns the
// decryption parts in the same order. The caller authenticated the issuer
// keys and checked the parts against its restore first.
//
// On any failure every part already opened is zeroed and the error wraps
// ErrPartUnopened with no detail; an empty list opens nothing and fails the
// same way. On success the returned buffers belong to the caller, who
// zeroes each of them once the restore they serve is done; the library calls
// they are passed to only borrow them.
func (c *RestoreCustodian) OpenRestoreParts(
	ctx context.Context,
	parts []artifacts.RestoreLeafPart,
	issuers map[uuid.UUID]identity.PublicKey,
) ([]*secret.Buf, error) {
	if c == nil || c.keys == nil {
		return nil, closedError()
	}

	opened := make([]*secret.Buf, len(parts))

	err := c.keys.withEncryption(ctx, func(private envelope.EncryptionPrivateKey) error {
		return openLeaves(parts, issuers, private, opened)
	})
	if err != nil {
		return nil, err
	}

	return opened, nil
}

// openLeaves opens parts into opened, which has one slot per part. Unless
// every part opens it zeroes every part opened, on every exit, a panic
// included, and reports ErrPartUnopened.
func openLeaves(
	parts []artifacts.RestoreLeafPart,
	issuers map[uuid.UUID]identity.PublicKey,
	recipient envelope.EncryptionPrivateKey,
	opened []*secret.Buf,
) error {
	if len(parts) == 0 || len(opened) != len(parts) {
		return werr.Wrapf(ErrPartUnopened, "opening restore parts")
	}

	done := false
	defer func() {
		if !done {
			zeroAll(opened)
		}
	}()

	for i, leaf := range parts {
		if leaf.Part == nil {
			return werr.Wrapf(ErrPartUnopened, "opening restore parts")
		}

		partial, err := leaf.Part.Open(issuers[leaf.Part.IssuerSignerID], recipient)
		if err != nil {
			return werr.Wrapf(ErrPartUnopened, "opening restore parts")
		}

		opened[i] = secret.WrapBuf(partial)
	}

	done = true

	return nil
}

func zeroAll(buffers []*secret.Buf) {
	for _, buffer := range buffers {
		buffer.Zero()
	}
}

// SignShareRestoreAttestation signs this signer's statement about one
// restore of its seat's share. The signer is always this signer, whatever
// value names; what the statement asserts is the caller's to have checked,
// as ShareRestoreAttestation describes.
func (c *RestoreCustodian) SignShareRestoreAttestation(
	ctx context.Context,
	value artifacts.ShareRestoreAttestation,
) (artifact.Signed, error) {
	if c == nil || c.keys == nil {
		return artifact.Signed{}, closedError()
	}

	value.SignerID = c.signerID.UUID()

	return signArtifact(ctx, c.keys, func(private identity.PrivateKey) (artifact.Signed, error) {
		signed, err := artifacts.NewShareRestoreAttestation(private, value)
		if err != nil {
			return artifact.Signed{}, werr.Wrapf(
				errors.Join(errorz.BackendFailure, err), "signing own restore attestation",
			)
		}

		return artifact.Signed{Canonical: signed.Canonical(), IdentitySignature: signed.IdentitySignature}, nil
	})
}

// SealMaterial seals a restored share as account material under its full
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
