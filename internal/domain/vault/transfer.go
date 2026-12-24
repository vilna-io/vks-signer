package vault

import (
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ChainIndex is the depth of the version with this hash on the node's chain
// of final versions. It answers false for a hash off the chain, and for every
// hash when the memory has no current final version: a chain the memory does
// not understand places no version.
func (m Memory) ChainIndex(vaultHash string) (int, bool) {
	if _, ok := m.CurrentFinal(); !ok {
		return 0, false
	}

	for index, link := range m.Chain {
		if link.VaultHash == vaultHash {
			return index, true
		}
	}

	return 0, false
}

// EligibleNewHolder reports whether the holder of seat in target may take
// the seat's share of an account made under an earlier version. It may only
// when it holds that seat and no other: target is the version on the node's
// chain at its own depth, it has the seat, no version removed its holder,
// the holder holds no other seat at any depth of the chain, and the depths at
// which it holds the seat are one run without a gap that ends at target's
// depth. A holder that left a seat and came back, or moved from another
// seat, would carry two shares of one account or one it already gave up. A
// version off the chain, one deeper than it, and every version of a chain
// the memory does not understand are refused.
func (m Memory) EligibleNewHolder(target Version, seat string) bool {
	depth, onChain := m.ChainIndex(target.VaultHash)
	if !onChain || uint64(depth) != target.Sequence {
		return false
	}

	holder, ok := target.Manifest.HolderOf(seat)
	if !ok || m.IsRemoved(ids.SignerID(holder.SignerID)) {
		return false
	}

	held, onlySeat := m.depthsHolding(holder.SignerID, seat)

	return onlySeat && oneRunEndingAt(held, depth)
}

// depthsHolding marks the depths of the chain at which the signer holds the
// seat. It answers false when the signer holds another seat at any depth.
func (m Memory) depthsHolding(signerID accessrule.SignerID, seat string) ([]bool, bool) {
	held := make([]bool, len(m.Chain))

	for depth, link := range m.Chain {
		own, holds := link.Manifest.SeatOf(signerID)
		if !holds {
			continue
		}

		if own != seat {
			return nil, false
		}

		held[depth] = true
	}

	return held, true
}

// oneRunEndingAt reports whether the marked depths are one run without a
// gap whose last depth is last.
func oneRunEndingAt(held []bool, last int) bool {
	if last < 0 || last >= len(held) {
		return false
	}

	if !held[last] || slices.Contains(held[last+1:], true) {
		return false
	}

	start := last
	for start > 0 && held[start-1] {
		start--
	}

	return !slices.Contains(held[:start], true)
}

// HolderKeys returns the identity key of every holder of current: from
// current.Entry's verified acceptances for a later version, from the
// certificate's attestations of the key for a first version (the
// certificate's version must be current), and the node's own key.
// Fingerprints are checked by the core functions that take these keys.
//
// Every source is one the node verified itself: the entry it stored the
// version final with (its acceptances verified again here), or a
// certificate it verified, so nothing a hub sends beside them names a key.
func HolderKeys(
	current Version, certificate *artifacts.AccountCertificate, selfID ids.SignerID, selfKey identity.PublicKey,
) (map[accessrule.SignerID]identity.PublicKey, error) {
	var (
		keys map[accessrule.SignerID]identity.PublicKey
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

	keys[selfID.UUID()] = selfKey

	return keys, nil
}

// firstVersionKeys are the holders' identity keys of a first version, from
// the attestations of a certificate made under it: its key attestations in
// the second layout, its key generation attestations in the first. Each
// layout carries one kind only, and the certificate's verification bound
// every attestation's key to its signer's fingerprint in the version.
func firstVersionKeys(
	current Version, certificate *artifacts.AccountCertificate,
) (map[accessrule.SignerID]identity.PublicKey, error) {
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
func keyAttestationKeys(attestations []*artifacts.KeyAttestation) map[accessrule.SignerID]identity.PublicKey {
	keys := make(map[accessrule.SignerID]identity.PublicKey, len(attestations)+1)

	for _, attestation := range attestations {
		if attestation != nil {
			keys[attestation.SignerID] = attestation.IdentityPublicKey
		}
	}

	return keys
}

// dkgAttestationKeys are the identity keys the key generation attestations
// of a first-layout certificate carry, by signer.
func dkgAttestationKeys(attestations []*artifacts.DKGAttestation) map[accessrule.SignerID]identity.PublicKey {
	keys := make(map[accessrule.SignerID]identity.PublicKey, len(attestations)+1)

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
func laterVersionKeys(current Version) (map[accessrule.SignerID]identity.PublicKey, error) {
	if current.Entry == nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the current final version is stored without its entry")
	}

	err := current.Entry.VerifyAcceptances()
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the current final version's acceptances do not verify")
	}

	keys := make(map[accessrule.SignerID]identity.PublicKey, len(current.Entry.Acceptances)+1)

	for _, decision := range current.Entry.Acceptances {
		if decision.Acceptance != nil {
			keys[decision.Acceptance.SignerID] = decision.IdentityPublicKey
		}
	}

	return keys, nil
}
