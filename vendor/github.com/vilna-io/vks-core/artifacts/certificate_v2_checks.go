package artifacts

import (
	"bytes"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/keyprofile"
)

// This file holds the checks of a layout-2 certificate that differ from
// layout 1: checks 1, 5, 8, 9, 10 and 15 in their layout-2 form, and the
// lineage and seat checks 16 through 20. Each keeps its layout-1 name.

// checkVaultManifestValidV2 is check 1 of layout 2: the certificate is
// layout 2, carries no DKG attestations, which layout 2 does not encode, and
// embeds a vault manifest of a supported layout that passes Validate.
func (c *AccountCertificate) checkVaultManifestValidV2() Check {
	const name = "vault manifest is valid"
	if c.Version != AccountCertificateVersion2 {
		return Check{name, false, fmt.Sprintf(
			"certificate version %d, want %d", c.Version, AccountCertificateVersion2)}
	}

	if len(c.DKGAttestations) != 0 {
		return Check{name, false, "a layout-2 certificate carries key attestations, not DKG attestations"}
	}

	err := c.VaultManifest.Validate()
	if err != nil {
		return Check{name, false, err.Error()}
	}

	return Check{name, true, ""}
}

// checkKeyStageBindings is check 5 of layout 2: every key attestation binds
// this certificate's account, account manifest, key epoch and attempt.
func (c *AccountCertificate) checkKeyStageBindings() Check {
	const name = "DKG stage bindings match certificate"
	if c.DKGAttemptID == uuid.Nil {
		return Check{name, false, "certificate dkg_attempt_id is nil"}
	}

	for i, a := range c.KeyAttestations {
		if a == nil {
			return Check{name, false, fmt.Sprintf("key attestation %d is nil", i)}
		}

		if !c.keyBindingsMatch(a) {
			return Check{name, false, fmt.Sprintf(
				"key attestation %d does not match account/manifest/epoch/attempt", i)}
		}
	}

	return Check{name, true, ""}
}

// keyBindingsMatch reports whether a names this certificate's account,
// account manifest, key epoch and attempt.
func (c *AccountCertificate) keyBindingsMatch(a *KeyAttestation) bool {
	return a.AccountID == c.AccountID &&
		a.AccountManifestHash == c.AccountManifestHash &&
		a.KeyEpoch == c.KeyEpoch &&
		a.AttemptID == c.DKGAttemptID
}

// checkEveryParticipantKeyAttested is check 8 of layout 2: exactly one key
// attestation per participant of the certificate's vault version, for the
// reason checkEveryParticipantAttested gives.
func (c *AccountCertificate) checkEveryParticipantKeyAttested() Check {
	const name = "every participant attested the DKG result"

	attested := make(map[uuid.UUID]bool, len(c.KeyAttestations))
	for i, a := range c.KeyAttestations {
		if a == nil {
			return Check{name, false, fmt.Sprintf("key attestation %d is nil", i)}
		}

		if attested[a.SignerID] {
			return Check{name, false, fmt.Sprintf("signer %s attested more than once", a.SignerID)}
		}

		attested[a.SignerID] = true
	}

	for _, id := range c.VaultManifest.ParticipantIDs() {
		if !attested[id] {
			return Check{name, false, fmt.Sprintf("participant %s has no key attestation", id)}
		}
	}

	if len(c.KeyAttestations) != len(c.VaultManifest.Participants) {
		return Check{name, false, "the key attestations name a signer outside the vault's participants"}
	}

	return Check{name, true, ""}
}

// checkKeyAttestationSignaturesVerify is check 9 of layout 2: every key
// attestation is by a participant of the vault version, presents the
// identity key whose fingerprint the version records for that participant,
// and passes KeyAttestation.Verify under that key and the profile of the
// account's suite. The fingerprint is compared before the signature counts:
// the attestation carries its own key, and a signature under a key of the
// signer's choosing proves nothing.
func (c *AccountCertificate) checkKeyAttestationSignaturesVerify() Check {
	const name = "attestation signatures verify"

	profile, detail := c.profile()
	if detail != "" {
		return Check{name, false, detail}
	}

	for i, a := range c.KeyAttestations {
		if a == nil {
			return Check{name, false, fmt.Sprintf("key attestation %d is nil", i)}
		}

		if reason := c.keyAttestationSignatureDetail(a, profile); reason != "" {
			return Check{name, false, reason}
		}
	}

	return Check{name, true, ""}
}

// keyAttestationSignatureDetail is check 9's per-attestation logic: "" when
// a verifies under the key its participant's fingerprint names, a detail
// otherwise. a is non-nil.
func (c *AccountCertificate) keyAttestationSignatureDetail(a *KeyAttestation, profile keyprofile.Profile) string {
	participant, ok := participantByID(c.VaultManifest, a.SignerID)
	if !ok {
		return fmt.Sprintf("key attestation signer %s is not a vault participant", a.SignerID)
	}

	gotFP := a.IdentityPublicKey.Fingerprint()
	if gotFP != participant.IdentityKeyFingerprint {
		return fmt.Sprintf(
			"key attestation for %s presents a key fingerprinting to %s, the vault records %s",
			a.SignerID, gotFP, participant.IdentityKeyFingerprint)
	}

	err := a.Verify(a.IdentityPublicKey, profile)
	if err != nil {
		return fmt.Sprintf("key attestation for %s: %v", a.SignerID, err)
	}

	return ""
}

// checkKeyAttestationsAgree is check 10 of layout 2: the key attestations
// describe one key (AgreeOnKeyAttestations), and the first of them names the
// certificate's own public key, address and bindings, which ties those
// claims of the certificate to something every holder signed.
func (c *AccountCertificate) checkKeyAttestationsAgree() Check {
	const name = "attestations agree"

	field, ok := AgreeOnKeyAttestations(c.KeyAttestations)
	if !ok {
		return Check{name, false, "key attestations disagree on " + field}
	}

	if len(c.KeyAttestations) == 0 {
		return Check{name, true, ""}
	}

	a := c.KeyAttestations[0]

	switch {
	case !bytes.Equal(a.PublicKey, c.PublicKey):
		return Check{name, false, "a key attestation's public key does not match the certificate's public key"}
	case a.Address != c.Address:
		return Check{name, false, "a key attestation's address does not match the certificate's address"}
	case !c.keyBindingsMatch(a):
		return Check{name, false, "a key attestation's stage bindings do not match the certificate"}
	}

	return Check{name, true, ""}
}

// checkAcceptanceSignaturesVerifyV2 is check 15 of layout 2: every
// acceptance names this certificate's hash and verifies under the identity
// key its signer's key attestation presents.
func (c *AccountCertificate) checkAcceptanceSignaturesVerifyV2() Check {
	for i, a := range c.KeyAttestations {
		if a == nil {
			return Check{acceptanceSignaturesCheckName, false, fmt.Sprintf("key attestation %d is nil", i)}
		}
	}

	return c.checkAcceptancesUnder(c.keyAttestationIdentityKeys())
}

// lineageNotContinuous is what checks 17 to 19 report when the lineage does
// not hold together: they judge versions only once check 16's continuity
// part has found every one of them valid and linked to the one before.
const lineageNotContinuous = "not evaluated: the lineage is not continuous (check 16)"

// checkLineageContinuous is check 16: the lineage is continuous from its
// first version (VerifyLineage's continuity part, whose result is
// continuity), and its last version is exactly the certificate's vault
// manifest.
func (c *AccountCertificate) checkLineageContinuous(continuity error) Check {
	const name = "lineage is continuous from depth zero to this vault"

	if continuity != nil {
		return Check{name, false, continuity.Error()}
	}

	last := c.Lineage[len(c.Lineage)-1].Manifest
	if !bytes.Equal(last.Canonical(), c.VaultManifest.Canonical()) {
		return Check{name, false, fmt.Sprintf(
			"the lineage ends at vault version %s, the certificate embeds %s", last.Hash(), c.VaultManifest.Hash())}
	}

	return Check{name, true, ""}
}

// checkLineageAccepted is check 17: every layout-2 version of the lineage
// carries a verified acceptance by each of its participants
// (VerifyLineage's acceptances part).
func (c *AccountCertificate) checkLineageAccepted(continuity error) Check {
	return c.lineagePartCheck("every lineage version was accepted by all its participants",
		continuity, verifyLineageAcceptances)
}

// checkLineageInvariants is check 18: every version of the lineage is a
// valid successor of the one before it (VerifyLineage's invariants part):
// same seats, seat rule and participant count, and the other conditions of
// CheckSuccessor.
func (c *AccountCertificate) checkLineageInvariants(continuity error) Check {
	return c.lineagePartCheck("lineage versions keep seats, seat rule and participant count",
		continuity, verifyLineageInvariants)
}

// checkLineageFresh is check 19: no version of the lineage puts on a seat a
// holder that, or a key of which, an earlier version named, other than the
// unchanged holder of that seat (VerifyLineage's freshness part).
func (c *AccountCertificate) checkLineageFresh(continuity error) Check {
	return c.lineagePartCheck("new holders are fresh across the lineage", continuity, verifyLineageFreshness)
}

// lineagePartCheck runs one lineage part when continuity, the result of the
// continuity part, is nil.
func (c *AccountCertificate) lineagePartCheck(name string, continuity error, part func([]LineageEntry) error) Check {
	if continuity != nil {
		return Check{name, false, lineageNotContinuous}
	}

	err := part(c.Lineage)
	if err != nil {
		return Check{name, false, err.Error()}
	}

	return Check{name, true, ""}
}

// checkKeyAttestationSeatsAndOrigins is check 20: each key attestation
// names the seat its signer holds in the certificate's vault version, every
// seat of the version is named exactly once, and the origins agree with the
// certificate.
//
// The account's first certificate (no PreviousCertificateHash) is at key
// epoch 0 and every share in it came out of the key generation. A later
// certificate is at a later key epoch, names a well-formed previous
// certificate hash, and every share in it is carried or restored for the key
// of exactly that certificate.
func (c *AccountCertificate) checkKeyAttestationSeatsAndOrigins() Check {
	const name = "key attestations cover every seat with consistent origins"

	if detail := c.keySeatsDetail(); detail != "" {
		return Check{name, false, detail}
	}

	if detail := c.keyOriginsDetail(); detail != "" {
		return Check{name, false, detail}
	}

	return Check{name, true, ""}
}

// keySeatsDetail is check 20's seat half.
func (c *AccountCertificate) keySeatsDetail() string {
	covered := make(map[string]bool, len(c.KeyAttestations))

	for i, a := range c.KeyAttestations {
		if detail := c.keySeatDetail(i, a, covered); detail != "" {
			return detail
		}
	}

	for _, id := range c.VaultManifest.ParticipantIDs() {
		if seat, _ := c.VaultManifest.SeatOf(id); !covered[seat] {
			return fmt.Sprintf("seat %q has no key attestation", seat)
		}
	}

	return ""
}

// keySeatDetail checks that attestation i names its signer's seat in the
// vault version and that no earlier attestation named it, and records it.
func (c *AccountCertificate) keySeatDetail(i int, a *KeyAttestation, covered map[string]bool) string {
	if a == nil {
		return fmt.Sprintf("key attestation %d is nil", i)
	}

	seat, ok := c.VaultManifest.SeatOf(a.SignerID)
	if !ok {
		return fmt.Sprintf("key attestation signer %s holds no seat in the vault version", a.SignerID)
	}

	if a.Seat != seat {
		return fmt.Sprintf("key attestation for %s names seat %q, the vault version gives it %q",
			a.SignerID, a.Seat, seat)
	}

	if covered[seat] {
		return fmt.Sprintf("seat %q is attested more than once", seat)
	}

	covered[seat] = true

	return ""
}

// keyOriginsDetail is check 20's origin half. The attestations are non-nil:
// keySeatsDetail ran first.
func (c *AccountCertificate) keyOriginsDetail() string {
	first := c.PreviousCertificateHash == ""
	if first != (c.KeyEpoch == 0) {
		return fmt.Sprintf(
			"key epoch %d with previous certificate hash %q: only the account's first certificate, "+
				"at key epoch 0, names no previous certificate", c.KeyEpoch, c.PreviousCertificateHash)
	}

	if !first && !validCanonicalHash(c.PreviousCertificateHash) {
		return "certificate previous_certificate_hash is malformed"
	}

	for _, a := range c.KeyAttestations {
		detail := c.laterKeyOriginDetail(a)
		if first {
			detail = firstKeyOriginDetail(a)
		}

		if detail != "" {
			return detail
		}
	}

	return ""
}

// firstKeyOriginDetail checks that a share in the account's first
// certificate came out of the key generation.
func firstKeyOriginDetail(a *KeyAttestation) string {
	if a.Origin != KeyOriginDKG {
		return fmt.Sprintf("signer %s attests a %q key in the account's first certificate, want %q",
			a.SignerID, a.Origin, KeyOriginDKG)
	}

	return ""
}

// laterKeyOriginDetail checks that a share in a later certificate is carried
// or restored for the key of exactly the previous certificate.
func (c *AccountCertificate) laterKeyOriginDetail(a *KeyAttestation) string {
	if a.Origin != KeyOriginCarried && a.Origin != KeyOriginRestored {
		return fmt.Sprintf("signer %s attests a %q key in a later certificate, want %q or %q",
			a.SignerID, a.Origin, KeyOriginCarried, KeyOriginRestored)
	}

	if a.BaseCertificateHash != c.PreviousCertificateHash {
		return fmt.Sprintf("signer %s continues the key of certificate %s, the certificate names %s",
			a.SignerID, a.BaseCertificateHash, c.PreviousCertificateHash)
	}

	return ""
}
