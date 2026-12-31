package artifacts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
)

// This file holds the twenty certificate checks and the per-check detail
// helpers they share; certificate.go keeps the type, its Canonical/Hash
// encoding and VerifyDraft/Verify.

// challengeHashPrefix is the required prefix of an ActivationTest's
// ChallengeHash, matching ActivationChallenge.Hash's own formatting.
const challengeHashPrefix = "sha256:"

// challengeHashHexLen is the length in hex characters of the digest
// ActivationChallenge.Hash carries after its "sha256:" prefix.
const challengeHashHexLen = sha256.Size * 2

// checkVaultHashMatches is check 2: VaultHash must be the embedded vault
// manifest's own exact hash.
func (c *AccountCertificate) checkVaultHashMatches() Check {
	const name = "vault hash matches vault manifest"
	if !validCanonicalHash(c.VaultHash) {
		return Check{name, false, "certificate vault_hash is malformed"}
	}

	want := c.VaultManifest.Hash()
	if c.VaultHash != want {
		return Check{name, false, fmt.Sprintf(
			"certificate vault_hash %s does not match the embedded vault manifest hash %s",
			c.VaultHash, want)}
	}

	return Check{name, true, ""}
}

// checkAccountManifestValidAndLinked is check 3: the embedded account
// manifest must satisfy its own rules, name this certificate's account and
// key epoch, and point at this certificate's vault.
//
// The vault link is the one an attacker most wants to break: an account
// manifest naming a different vault would be an account authorised by a
// roster this certificate does not carry, and every later check would still
// pass, since none of them reads the manifest's vault hash again.
func (c *AccountCertificate) checkAccountManifestValidAndLinked() Check {
	const name = "account manifest is valid and links to this vault"
	if c.AccountID == uuid.Nil {
		return Check{name, false, "certificate account_id is nil"}
	}

	err := c.AccountManifest.Validate()
	if err != nil {
		return Check{name, false, err.Error()}
	}

	if c.AccountManifest.AccountID != c.AccountID {
		return Check{name, false, "certificate account_id does not match the embedded account manifest"}
	}
	if c.AccountManifest.KeyEpoch != c.KeyEpoch {
		return Check{name, false, "certificate key_epoch does not match the embedded account manifest"}
	}
	if c.AccountManifest.VaultHash != c.VaultHash {
		return Check{name, false, fmt.Sprintf(
			"the account manifest names vault %s, the certificate names %s",
			c.AccountManifest.VaultHash, c.VaultHash)}
	}

	return Check{name, true, ""}
}

// checkAccountManifestHashMatches is check 4: AccountManifestHash must be
// the embedded account manifest's own exact hash.
func (c *AccountCertificate) checkAccountManifestHashMatches() Check {
	const name = "account manifest hash matches account manifest"
	if !validCanonicalHash(c.AccountManifestHash) {
		return Check{name, false, "certificate account_manifest_hash is malformed"}
	}

	want := c.AccountManifest.Hash()
	if c.AccountManifestHash != want {
		return Check{name, false, fmt.Sprintf(
			"certificate account_manifest_hash %s does not match the embedded account manifest hash %s",
			c.AccountManifestHash, want)}
	}

	return Check{name, true, ""}
}

// checkPublicKeyWellFormed is check 6: PublicKey must be a well-formed
// public key of the suite the account manifest declares -- SEC1 uncompressed
// and on the curve for secp256k1, a canonical 32-byte point for ed25519.
// The profile answers that; a length rule written here would be one curve's
// rule applied to both.
func (c *AccountCertificate) checkPublicKeyWellFormed() Check {
	const name = "public key is well formed"

	profile, detail := c.profile()
	if detail != "" {
		return Check{name, false, detail}
	}

	err := profile.ValidatePublicKey(c.PublicKey)
	if err != nil {
		return Check{name, false, err.Error()}
	}

	return Check{name, true, ""}
}

// checkAddressDerivesFromPublicKey is check 7: the certificate's single
// address must be exactly what the account's address format derives from its
// public key. One account, one format, one address, so this is
// one derivation and one comparison -- no set arithmetic to get wrong.
//
// The family comes from the caller's own chain.Set: which families a process
// serves is a decision of its composition root, not a side effect of what
// happened to link in. A family absent from that set fails this check with a
// clear message rather than skipping the derivation. Treating that as
// "nothing to check" would let a certificate with a swapped address pass --
// exactly the hostile hub scenario this check exists for.
//
// The account is built with chain.NewAccount, so the suite is derived from
// the format's own row in the protocol table and the key is validated
// against it before any family is consulted; the manifest's protocol block
// is never taken at its word here.
func (c *AccountCertificate) checkAddressDerivesFromPublicKey(set chain.Set) Check {
	const name = "address derives from public key"

	format := c.AccountManifest.AddressFormat

	// The resolution is Set.ForFormat, the seam's own: the same two
	// refusals -- an undeclared format, and a declared one whose family the
	// caller's set does not carry -- with the sentinels named in the detail.
	family, err := set.ForFormat(format)
	if err != nil {
		return Check{name, false, fmt.Sprintf(
			"resolving the family for address format %q: %v", format, err)}
	}

	acc, err := chain.NewAccount(format, c.PublicKey)
	if err != nil {
		return Check{name, false, fmt.Sprintf("building the %s account: %v", format, err)}
	}

	addr, err := family.DeriveAddress(acc)
	if err != nil {
		return Check{name, false, fmt.Sprintf("deriving the %s address: %v", format, err)}
	}

	if addr != c.Address {
		return Check{name, false, fmt.Sprintf(
			"recorded address %s does not match the address derived from the public key (%s)",
			c.Address, addr)}
	}

	return Check{name, true, ""}
}

// checkActivationQuorumsAuthorized is check 11: every activation test's
// quorum must actually be authorized by the vault's access rule, and its
// one-time attempt and challenge must be unique in the certificate. Each
// activation attestation verifies under the identity key pubByID records
// for its signer: the key its key attestation presents, which check 9
// compares with the vault's fingerprint.
func (c *AccountCertificate) checkActivationQuorumsAuthorized(pubByID map[uuid.UUID]identity.PublicKey) Check {
	const name = "activation quorums are authorized"
	seenActivationAttempts := make(map[uuid.UUID]struct{}, len(c.ActivationTests))
	seenChallengeHashes := make(map[string]struct{}, len(c.ActivationTests))

	for i, t := range c.ActivationTests {
		detail := c.activationTestDetail(i, t, pubByID, seenActivationAttempts, seenChallengeHashes)
		if detail != "" {
			return Check{name, false, detail}
		}
	}

	return Check{name, true, ""}
}

func (c *AccountCertificate) activationTestDetail(
	index int,
	test *ActivationTest,
	pubByID map[uuid.UUID]identity.PublicKey,
	seenAttempts map[uuid.UUID]struct{},
	seenChallengeHashes map[string]struct{},
) string {
	if test == nil {
		return fmt.Sprintf("activation test %d is nil", index)
	}
	if !c.VaultManifest.AccessRule.Authorizes(test.QuorumSignerIDs) {
		return fmt.Sprintf(
			"activation test %d's quorum is not authorized by the vault's access rule", index)
	}
	if detail := c.activationAttestationDetail(test, pubByID); detail != "" {
		return fmt.Sprintf("activation test %d: %s", index, detail)
	}

	attemptID := firstActivationAttemptID(test.Attestations)
	if _, duplicate := seenAttempts[attemptID]; duplicate {
		return fmt.Sprintf(
			"activation test %d: activation attempt_id is reused across activation tests", index)
	}
	seenAttempts[attemptID] = struct{}{}
	if _, duplicate := seenChallengeHashes[test.ChallengeHash]; duplicate {
		return fmt.Sprintf(
			"activation test %d: challenge_hash is reused across activation tests", index)
	}
	seenChallengeHashes[test.ChallengeHash] = struct{}{}

	return ""
}

func firstActivationAttemptID(attestations []*ActivationAttestation) uuid.UUID {
	for _, attestation := range attestations {
		if attestation != nil {
			return attestation.AttemptID
		}
	}

	return uuid.Nil
}

func (c *AccountCertificate) activationAttestationDetail(
	test *ActivationTest, pubByID map[uuid.UUID]identity.PublicKey,
) string {
	want := make(map[uuid.UUID]bool, len(test.QuorumSignerIDs))
	for _, signerID := range test.QuorumSignerIDs {
		want[signerID] = true
	}
	if detail := c.activationAttemptDetail(test.Attestations); detail != "" {
		return detail
	}
	seen := make(map[uuid.UUID]bool, len(test.Attestations))
	for i, attestation := range test.Attestations {
		detail := c.oneActivationAttestationDetail(test, attestation, want, seen, pubByID)
		if detail != "" {
			return fmt.Sprintf("activation attestation %d: %s", i, detail)
		}
	}
	if len(seen) != len(want) {
		return "activation attestations do not cover the exact quorum"
	}

	return ""
}

func (c *AccountCertificate) activationAttemptDetail(
	attestations []*ActivationAttestation,
) string {
	activationAttemptID := uuid.Nil
	for _, attestation := range attestations {
		if attestation == nil {
			continue
		}
		if attestation.AttemptID == c.DKGAttemptID {
			return "activation attempt_id reuses certificate dkg_attempt_id"
		}
		if activationAttemptID == uuid.Nil {
			activationAttemptID = attestation.AttemptID

			continue
		}
		if attestation.AttemptID != activationAttemptID {
			return "activation attestations do not share one activation attempt_id"
		}
	}

	return ""
}

func (c *AccountCertificate) oneActivationAttestationDetail(
	test *ActivationTest,
	attestation *ActivationAttestation,
	want, seen map[uuid.UUID]bool,
	pubByID map[uuid.UUID]identity.PublicKey,
) string {
	if attestation == nil {
		return "is nil"
	}
	if !want[attestation.SignerID] || seen[attestation.SignerID] {
		return "does not name one unique quorum member"
	}
	seen[attestation.SignerID] = true
	if !c.activationAttestationBindingsMatch(test, attestation) {
		return "has mismatched stage bindings"
	}
	pub, ok := pubByID[attestation.SignerID]
	if !ok {
		return "has no identity key"
	}
	err := attestation.Verify(pub)
	if err != nil {
		return err.Error()
	}

	return ""
}

func (c *AccountCertificate) activationAttestationBindingsMatch(
	test *ActivationTest, attestation *ActivationAttestation,
) bool {
	return attestation.AccountID == c.AccountID &&
		attestation.AccountManifestHash == c.AccountManifestHash &&
		attestation.KeyEpoch == c.KeyEpoch &&
		attestation.ChallengeHash == test.ChallengeHash &&
		quorumKey(attestation.QuorumSignerIDs) == quorumKey(test.QuorumSignerIDs)
}

// quorumKey renders a quorum as a canonical, order-independent string:
// members sorted, then joined. Used to compare quorums as sets rather than
// as ordered slices.
func quorumKey(ids []uuid.UUID) string {
	sorted := append([]uuid.UUID(nil), ids...)
	slices.SortFunc(sorted, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

	parts := make([]string, len(sorted))
	for i, id := range sorted {
		parts[i] = id.String()
	}

	return strings.Join(parts, ",")
}

// checkEveryMinimalQuorumTested is check 12: the set of quorums the
// certificate's activation tests cover must include every minimal quorum
// the vault's access rule admits.
func (c *AccountCertificate) checkEveryMinimalQuorumTested() Check {
	const name = "every minimal quorum was activation-tested"

	minimal, err := c.VaultManifest.AccessRule.MinimalQuorums()
	if err != nil {
		return Check{name, false, fmt.Sprintf("computing the vault's minimal quorums: %v", err)}
	}

	tested := make(map[string]bool, len(c.ActivationTests))
	for i, t := range c.ActivationTests {
		if t == nil {
			return Check{name, false, fmt.Sprintf("activation test %d is nil", i)}
		}

		tested[quorumKey(t.QuorumSignerIDs)] = true
	}

	for _, q := range minimal {
		if !tested[quorumKey(q)] {
			return Check{name, false,
				"a minimal quorum admitted by the vault's access rule was never activation-tested"}
		}
	}

	return Check{name, true, ""}
}

// decodeChallengeDigest parses an ActivationTest's ChallengeHash back into
// the 32-byte digest ActivationChallenge.Digest produced -- the same
// "sha256:" + 64 lowercase hex characters shape ActivationChallenge.Hash
// always emits. Any deviation -- wrong prefix, wrong length, uppercase hex,
// non-hex characters -- is an error, never a fallback value: silently
// treating a malformed hash as "nothing to check" would let a certificate
// with a bad activation record pass check 13 by accident.
func decodeChallengeDigest(hash string) ([32]byte, error) {
	var digest [32]byte

	if !strings.HasPrefix(hash, challengeHashPrefix) {
		return digest, fmt.Errorf(
			"%w: challenge hash %q does not have the %q prefix", ErrInvalid, hash, challengeHashPrefix)
	}

	hexPart := hash[len(challengeHashPrefix):]
	if len(hexPart) != challengeHashHexLen {
		return digest, fmt.Errorf(
			"%w: challenge hash %q has %d hex character(s) after the prefix, want %d", ErrInvalid,
			hash, len(hexPart), challengeHashHexLen)
	}

	for _, r := range hexPart {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return digest, fmt.Errorf("%w: challenge hash %q is not lowercase hex", ErrInvalid, hash)
		}
	}

	raw, err := hex.DecodeString(hexPart)
	if err != nil {
		return digest, fmt.Errorf("%w: challenge hash %q is not valid hex: %w", ErrInvalid, hash, err)
	}

	copy(digest[:], raw)

	return digest, nil
}

// checkActivationSignaturesVerify is check 13: every activation test's
// Signature must verify against the account public key and the digest its
// ChallengeHash names. This is a property of the account key and the
// challenge, not of any chain family -- it goes through the suite's key
// profile, never through anything in chain/evm.
func (c *AccountCertificate) checkActivationSignaturesVerify() Check {
	const name = "activation signatures verify against the account public key"

	profile, detail := c.profile()
	if detail != "" {
		return Check{name, false, detail}
	}

	for i, t := range c.ActivationTests {
		if t == nil {
			return Check{name, false, fmt.Sprintf("activation test %d is nil", i)}
		}

		digest, err := decodeChallengeDigest(t.ChallengeHash)
		if err != nil {
			return Check{name, false, fmt.Sprintf("activation test %d: %v", i, err)}
		}

		err = profile.Verify(c.PublicKey, digest[:], t.Signature)
		if err != nil {
			return Check{name, false, fmt.Sprintf("activation test %d: %v", i, err)}
		}
	}

	return Check{name, true, ""}
}

// checkEveryParticipantAccepted is check 14: Acceptances must hold exactly
// one acceptance per vault participant -- unique signer ids, every
// participant covered, and nobody from outside.
//
// One each, not "the same set": a signer's genuine acceptance present twice
// leaves the set of signer ids equal to the roster and every signature
// valid, so only the count makes the list mean what it says. The duplicate
// is cheap to mint, since Canonical excludes Acceptances and appending one
// does not move the hash they stand over.
func (c *AccountCertificate) checkEveryParticipantAccepted() Check {
	const name = "every participant accepted the certificate"

	accepted := make(map[uuid.UUID]bool, len(c.Acceptances))
	for i, a := range c.Acceptances {
		if a == nil {
			return Check{name, false, fmt.Sprintf("acceptance %d is nil", i)}
		}

		if accepted[a.SignerID] {
			return Check{name, false, fmt.Sprintf(
				"signer %s accepted more than once", a.SignerID)}
		}

		accepted[a.SignerID] = true
	}

	for _, id := range c.VaultManifest.ParticipantIDs() {
		if !accepted[id] {
			return Check{name, false, fmt.Sprintf("participant %s has no certificate acceptance", id)}
		}
	}

	// Ids are unique and every participant is covered, so a longer list can
	// only mean an id the vault does not name.
	if len(c.Acceptances) != len(c.VaultManifest.Participants) {
		return Check{name, false, "the certificate acceptances name a signer outside the vault's participants"}
	}

	return Check{name, true, ""}
}

// acceptanceSignaturesCheckName is the name of check 15.
const acceptanceSignaturesCheckName = "acceptance signatures verify"

// checkAcceptancesUnder is check 15's walk over the acceptances, each
// verified under the identity key pubByID records for its signer.
//
// The hash comparison is what binds an acceptance to *this* certificate
// rather than to whatever an attacker claims: without it, a genuinely-signed
// acceptance from before the certificate's PublicKey or Address were swapped
// would still verify -- its signature stands over its own recorded
// CertificateHash, which a signature check alone never compares against
// c.Hash() at all.
func (c *AccountCertificate) checkAcceptancesUnder(pubByID map[uuid.UUID]identity.PublicKey) Check {
	const name = acceptanceSignaturesCheckName

	certHash := c.Hash()

	for i, acc := range c.Acceptances {
		if acc == nil {
			return Check{name, false, fmt.Sprintf("acceptance %d is nil", i)}
		}

		detail := acceptanceSignatureDetail(acc, c.AccountID, c.AccountManifestHash, c.KeyEpoch, certHash, pubByID)
		if detail != "" {
			return Check{name, false, detail}
		}
	}

	return Check{name, true, ""}
}

// acceptanceSignatureDetail is check 15's per-acceptance logic: it returns
// "" if acc names certHash and verifies under the identity key pubByID
// records for its SignerID, and a detail message otherwise. acc is assumed
// non-nil -- the caller's own loop guards that before calling this.
func acceptanceSignatureDetail(
	acc *CertificateAcceptance, accountID uuid.UUID, accountManifestHash string, keyEpoch uint64,
	certHash string, pubByID map[uuid.UUID]identity.PublicKey,
) string {
	pub, ok := pubByID[acc.SignerID]
	if !ok {
		return fmt.Sprintf(
			"acceptance from %s has no corresponding attestation to source its identity key from", acc.SignerID)
	}

	if acc.CertificateHash != certHash {
		return "acceptance names a different certificate hash"
	}
	if acc.AccountID != accountID || acc.AccountManifestHash != accountManifestHash ||
		acc.KeyEpoch != keyEpoch {
		return "acceptance account/manifest/epoch does not match the certificate"
	}

	err := acc.Verify(pub)
	if err != nil {
		return fmt.Sprintf("acceptance from %s: %v", acc.SignerID, err)
	}

	return ""
}

// checkVaultManifestValid is check 1: the certificate is of the supported
// version and embeds a vault manifest that passes Validate.
func (c *AccountCertificate) checkVaultManifestValid() Check {
	const name = "vault manifest is valid"
	if c.Version != AccountCertificateVersion {
		return Check{name, false, fmt.Sprintf(
			"certificate version %d, want %d", c.Version, AccountCertificateVersion)}
	}

	err := c.VaultManifest.Validate()
	if err != nil {
		return Check{name, false, err.Error()}
	}

	return Check{name, true, ""}
}

// checkKeyStageBindings is check 5: every key attestation binds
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

// checkEveryParticipantKeyAttested is check 8: exactly one key attestation
// per participant of the certificate's vault version -- unique signer ids,
// every participant covered, and nobody from outside.
//
// One each, not "the same set": a holder's genuine attestation present twice
// leaves the set of signer ids equal to the roster and every signature
// valid, so only the count makes the list mean what it says. This is
// independent of check 10, which reports agreement vacuously for fewer than
// two attestations.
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

// checkKeyAttestationSignaturesVerify is check 9: every key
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

// checkKeyAttestationsAgree is check 10: the key attestations describe one
// key (AgreeOnKeyAttestations), and the first of them names the
// certificate's own public key, address and bindings, which ties those
// claims of the certificate to something every holder signed. Check 7
// re-derives an address from c.PublicKey and compares it with c.Address --
// both the certificate's own claims, so a self-consistent swap of the two
// passes it; this comparison does not.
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

// checkAcceptanceSignaturesVerify is check 15: every acceptance names this
// certificate's hash and verifies under the identity key its signer's key
// attestation presents. An acceptance carries no public key of its own; the
// key attestations are where the certificate embeds one, and check 9
// establishes that each presents its holder's vault-declared key.
func (c *AccountCertificate) checkAcceptanceSignaturesVerify() Check {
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

// checkLineageAccepted is check 17: every version of the lineage carries a
// verified acceptance by each of its participants (VerifyLineage's
// acceptances part).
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
