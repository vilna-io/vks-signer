package backupservice

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// selfID reads this node's signer id from its identity custodian: the id
// every rule here judges a vault's seats against. Nothing a hub sends names
// it.
func selfID(ctx context.Context, signer Signer) (ids.SignerID, error) {
	self, err := selfIdentity(ctx, signer)
	if err != nil {
		return ids.SignerID{}, err
	}

	return self.SignerID, nil
}

// selfIdentity reads this node's public identity from its identity
// custodian.
func selfIdentity(ctx context.Context, signer Signer) (domainsigner.Identity, error) {
	self, err := signer.Metadata(ctx)
	if err != nil {
		return domainsigner.Identity{}, werr.Wrapf(err, "reading this node's identity")
	}

	if self.SignerID.IsZero() {
		return domainsigner.Identity{}, werr.Wrapf(errorz.BackendFailure, "the identity custodian names no signer")
	}

	return self, nil
}

// holderKeys returns the identity key of every holder of current: from
// current.Entry's verified acceptances for a later version, from the
// certificate's attestations of the key for a first version (the
// certificate's version must be current), and the node's own key.
// Fingerprints are checked by the core functions that take these keys.
//
// Every source is one the node verified itself: the entry it stored the
// version final with (its acceptances verified again here), or a
// certificate it verified, so nothing a hub sends beside them names a key.
func holderKeys(
	current vault.Version, certificate *artifacts.AccountCertificate, self domainsigner.Identity,
) (map[uuid.UUID]identity.PublicKey, error) {
	var (
		keys map[uuid.UUID]identity.PublicKey
		err  error
	)

	if current.Sequence == 0 {
		keys, err = firstVersionKeys(current, certificate)
	} else {
		keys, err = laterVersionKeys(current)
	}

	if err != nil {
		return nil, err
	}

	keys[self.SignerID.UUID()] = self.IdentityPublicKey

	return keys, nil
}

// firstVersionKeys are the holders' identity keys of a first version, from
// the attestations of a certificate made under it: its key attestations in
// the second layout, its key generation attestations in the first. Each
// layout carries one kind only, and the certificate's verification bound
// every attestation's key to its signer's fingerprint in the version.
func firstVersionKeys(
	current vault.Version, certificate *artifacts.AccountCertificate,
) (map[uuid.UUID]identity.PublicKey, error) {
	if certificate == nil || certificate.VaultHash != current.VaultHash {
		return nil, werr.Wrapf(errorz.BackendFailure,
			"the account certificate is not made under the vault's first version")
	}

	if certificate.Version == artifacts.AccountCertificateVersion2 {
		return keyAttestationKeys(certificate.KeyAttestations), nil
	}

	return dkgAttestationKeys(certificate.DKGAttestations), nil
}

// keyAttestationKeys are the identity keys the key attestations of a
// second-layout certificate carry, by signer.
func keyAttestationKeys(attestations []*artifacts.KeyAttestation) map[uuid.UUID]identity.PublicKey {
	keys := make(map[uuid.UUID]identity.PublicKey, len(attestations)+1)

	for _, attestation := range attestations {
		if attestation != nil {
			keys[attestation.SignerID] = attestation.IdentityPublicKey
		}
	}

	return keys
}

// dkgAttestationKeys are the identity keys the key generation attestations
// of a first-layout certificate carry, by signer.
func dkgAttestationKeys(attestations []*artifacts.DKGAttestation) map[uuid.UUID]identity.PublicKey {
	keys := make(map[uuid.UUID]identity.PublicKey, len(attestations)+1)

	for _, attestation := range attestations {
		if attestation != nil {
			keys[attestation.SignerID] = attestation.IdentityPublicKey
		}
	}

	return keys
}

// laterVersionKeys are the holders' identity keys of a later version, from
// the acceptances of the entry the node stored it final with, verified
// again.
func laterVersionKeys(current vault.Version) (map[uuid.UUID]identity.PublicKey, error) {
	if current.Entry == nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the current final version is stored without its entry")
	}

	err := current.Entry.VerifyAcceptances()
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the current final version's acceptances do not verify")
	}

	keys := make(map[uuid.UUID]identity.PublicKey, len(current.Entry.Acceptances)+1)

	for _, decision := range current.Entry.Acceptances {
		if decision.Acceptance != nil {
			keys[decision.Acceptance.SignerID] = decision.IdentityPublicKey
		}
	}

	return keys, nil
}
