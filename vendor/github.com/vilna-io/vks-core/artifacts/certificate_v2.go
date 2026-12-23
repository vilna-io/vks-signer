package artifacts

import (
	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
)

// canonicalV2 is the layout-2 encoding: Version, AccountID, the vault
// manifest and the account manifest in full, VaultHash, AccountManifestHash,
// KeyEpoch, DKGAttemptID, PublicKey, Address, PreviousCertificateHash, the
// lineage entries (each LineageEntry.Canonical), the key attestations (each
// its canonical bytes and identity signature), the activation tests and
// CreatedAtUnixMs.
//
// DKGAttestations and Acceptances are not encoded: the first does not exist
// in layout 2 and check 1 refuses it, the second is left out for the reason
// Canonical gives. A nil key attestation is encoded as two empty fields,
// never dereferenced.
func (c *AccountCertificate) canonicalV2() []byte {
	return canonical.New().
		Uint64(c.Version).
		Bytes(c.AccountID[:]).
		Nested(c.VaultManifest.Canonical()).
		Nested(c.AccountManifest.Canonical()).
		String(c.VaultHash).
		String(c.AccountManifestHash).
		Uint64(c.KeyEpoch).
		Bytes(c.DKGAttemptID[:]).
		Bytes(c.PublicKey).
		String(c.Address).
		String(c.PreviousCertificateHash).
		Repeated(len(c.Lineage), func(i int, sub *canonical.Encoder) {
			sub.Nested(c.Lineage[i].Canonical())
		}).
		Repeated(len(c.KeyAttestations), func(i int, sub *canonical.Encoder) {
			att := c.KeyAttestations[i]

			attCanonical, sig := []byte(nil), []byte(nil)
			if att != nil {
				attCanonical, sig = att.Canonical(), att.IdentitySignature
			}

			sub.Nested(encodeSignedPair(attCanonical, sig))
		}).
		Repeated(len(c.ActivationTests), func(i int, sub *canonical.Encoder) {
			sub.Nested(encodeActivationTest(c.ActivationTests[i]))
		}).
		Int64(c.CreatedAtUnixMs).
		Finish()
}

// draftChecksV2 is checks 1 through 13 of a layout-2 certificate. Checks 2,
// 3, 4, 6, 7, 12 and 13 are the layout-1 checks unchanged; the others read
// the key attestations instead of the DKG attestations, and checks 11 and 15
// verify the holders' signatures under the identity keys the key
// attestations present.
func (c *AccountCertificate) draftChecksV2(set chain.Set) []Check {
	return []Check{
		c.checkVaultManifestValidV2(),
		c.checkVaultHashMatches(),
		c.checkAccountManifestValidAndLinked(),
		c.checkAccountManifestHashMatches(),
		c.checkKeyStageBindings(),
		c.checkPublicKeyWellFormed(),
		c.checkAddressDerivesFromPublicKey(set),
		c.checkEveryParticipantKeyAttested(),
		c.checkKeyAttestationSignaturesVerify(),
		c.checkKeyAttestationsAgree(),
		c.checkActivationQuorumsAuthorized(c.keyAttestationIdentityKeys()),
		c.checkEveryMinimalQuorumTested(),
		c.checkActivationSignaturesVerify(),
	}
}

// lineageChecksV2 is checks 16 through 20 of a layout-2 certificate: the
// lineage and the seats its key attestations name. The lineage's continuity
// is computed once here and handed to the checks that read it.
func (c *AccountCertificate) lineageChecksV2() []Check {
	continuity := verifyLineageContinuity(c.Lineage)

	return []Check{
		c.checkLineageContinuous(continuity),
		c.checkLineageAccepted(continuity),
		c.checkLineageInvariants(continuity),
		c.checkLineageFresh(continuity),
		c.checkKeyAttestationSeatsAndOrigins(),
	}
}

// verifyV2 runs the twenty checks of a layout-2 certificate in number
// order:
//
//  1. the certificate is layout 2, its vault manifest valid (layout 1 or 2),
//     and it carries no DKG attestations;
//  2. to 4. as in layout 1;
//  5. every key attestation binds the certificate's account, account
//     manifest, key epoch and attempt;
//  6. and 7. as in layout 1;
//  8. exactly one key attestation per participant;
//  9. each key attestation presents the identity key whose fingerprint the
//     vault version records for its signer and verifies under it and the
//     account's key profile;
//  10. the key attestations agree, and with the certificate's key, address
//     and bindings;
//  11. to 13. as in layout 1, with activation attestations verified under the
//     key attestations' identity keys;
//  14. as in layout 1;
//  15. as in layout 1, with acceptances verified under the key attestations'
//     identity keys;
//  16. the lineage is continuous from its first version and its last
//     version is the certificate's vault manifest;
//  17. every layout-2 version of the lineage was accepted by all its
//     participants;
//  18. every version of the lineage is a valid successor of the one before;
//  19. no version of the lineage brings back a former participant or one of
//     its keys;
//  20. each key attestation names its holder's seat, every seat is covered
//     once, and the origins agree with the previous certificate and the key
//     epoch.
//
// Checks 17 to 19 judge the lineage only when it is continuous; otherwise
// they fail and say so. Together with checks 2 and 3 they bind the lineage
// to the certificate: the account manifest names the vault hash, the vault
// hash is the embedded manifest's, and the embedded manifest is the
// lineage's last version.
//
// What the lineage cannot prove stays with the caller, as VerifyLineage
// states: that its first version is the vault's genuine first version. A
// certificate whose key is carried or restored names the certificate it
// continues by hash only; VerifySuccessor checks the two together.
func (c *AccountCertificate) verifyV2(set chain.Set) VerifyResult {
	checks := c.draftChecksV2(set)
	checks = append(checks,
		c.checkEveryParticipantAccepted(),
		c.checkAcceptanceSignaturesVerifyV2(),
	)

	return VerifyResult{Checks: append(checks, c.lineageChecksV2()...)}
}

// keyAttestationIdentityKeys returns the identity key each key attestation
// presents, by signer id, skipping nil elements.
func (c *AccountCertificate) keyAttestationIdentityKeys() map[uuid.UUID]identity.PublicKey {
	pubByID := make(map[uuid.UUID]identity.PublicKey, len(c.KeyAttestations))
	for _, attestation := range c.KeyAttestations {
		if attestation != nil {
			pubByID[attestation.SignerID] = attestation.IdentityPublicKey
		}
	}

	return pubByID
}
