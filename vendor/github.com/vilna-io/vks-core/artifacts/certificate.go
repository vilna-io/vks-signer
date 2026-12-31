package artifacts

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
)

// AccountCertificateVersion is the only AccountCertificate format this
// package produces and accepts. A certificate carries the vault's lineage
// from its first version to the certificate's own, one key attestation per
// seat holder and, for a key that outlives a change of holders, the hash of
// the certificate it continues.
const AccountCertificateVersion uint64 = 1

// CertificateAcceptanceVersion is the only CertificateAcceptance.Version
// this package produces.
const CertificateAcceptanceVersion uint64 = 1

// ActivationTest is one record of the activation self-test the account ran
// for one authorized quorum: which signers took part, the challenge they
// answered, the signature their quorum produced over it, and each
// participating signer's own attestation that they took part. Only
// Signature is checked against the account public key
// (AccountCertificate.Verify check 13) -- it is the account's own
// cryptographic proof, not a claim by any one signer. Attestations travels
// with it as supporting evidence.
type ActivationTest struct {
	QuorumSignerIDs []uuid.UUID
	ChallengeHash   string
	Signature       []byte
	Attestations    []*ActivationAttestation
}

// CertificateAcceptance is a signer's signed statement that it has seen a
// finished AccountCertificate and accepts the account it describes.
// CertificateHash must be the certificate's own Hash() -- see
// AccountCertificate.Canonical's doc comment for why that value is
// computable before any acceptance exists to sign over. Check 15 enforces
// this directly: it rejects any acceptance whose CertificateHash does not
// equal c.Hash(), which is what binds an acceptance to *this* certificate
// rather than to whatever an attacker claims.
type CertificateAcceptance struct {
	Version             uint64
	SignerID            uuid.UUID
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	CertificateHash     string
	CreatedAtUnixMs     int64
	IdentitySignature   []byte
}

// NewCertificateAcceptance builds and signs a CertificateAcceptance from the
// values a carries. Version and IdentitySignature are always the
// constructor's own, never the caller's.
func NewCertificateAcceptance(priv identity.PrivateKey, a CertificateAcceptance) (*CertificateAcceptance, error) {
	a.Version = CertificateAcceptanceVersion
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainCertificateAcceptance, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing certificate acceptance: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's domain-independent canonical encoding, excluding
// IdentitySignature for the same reason VaultAcceptance.Canonical does.
// Field order below is the wire format.
func (a *CertificateAcceptance) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.SignerID[:]).
		Bytes(a.AccountID[:]).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		String(a.CertificateHash).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks a.IdentitySignature against a.Canonical() under pub.
func (a *CertificateAcceptance) Verify(pub identity.PublicKey) error {
	if a.Version != CertificateAcceptanceVersion {
		return fmt.Errorf(
			"%w: certificate acceptance version %d, want %d", ErrUnsupported, a.Version, CertificateAcceptanceVersion)
	}
	if a.SignerID == uuid.Nil || a.AccountID == uuid.Nil {
		return fmt.Errorf(
			"%w: signer_id and account_id are required", ErrInvalid)
	}
	if !validCanonicalHash(a.AccountManifestHash) {
		return fmt.Errorf(
			"%w: account_manifest_hash is malformed", ErrInvalid)
	}

	err := identity.Verify(pub, canonical.DomainCertificateAcceptance, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying certificate acceptance: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// AccountCertificate is self-contained proof that an account is what it
// claims to be. Both manifests travel in full -- the vault that authorised
// the account and the account manifest that started its ceremony -- each
// beside its own exact hash, so Verify catches drift in either without
// trusting an external source.
//
// The certificate hash binds the roster and access rule for independent confirmation.
//
// The vault manifest is one version of the vault, and Lineage carries every
// version from the first to that one, each with the acceptances that made it
// final, so a verifier sees every step by which the roster changed. In
// KeyAttestations each holder attests the key, its seat, the public part of
// its share, the library session of the run that produced the share and,
// above key epoch 0, the certificate that run started from. DKGAttemptID is
// the attempt all key attestations share: the key generation for a new key,
// the change of access that moved the key to this version otherwise.
type AccountCertificate struct {
	Version             uint64
	AccountID           uuid.UUID
	VaultManifest       VaultManifest
	VaultHash           string
	AccountManifest     AccountManifest
	AccountManifestHash string
	KeyEpoch            uint64
	DKGAttemptID        uuid.UUID
	PublicKey           []byte
	Address             string
	ActivationTests     []*ActivationTest
	Acceptances         []*CertificateAcceptance
	CreatedAtUnixMs     int64
	KeyAttestations     []*KeyAttestation
	// PreviousCertificateHash is the hash of the certificate whose key this
	// one continues; empty for the account's first certificate.
	PreviousCertificateHash string
	// Lineage is the vault's versions from the first to the certificate's
	// own.
	Lineage []LineageEntry
}

// Canonical returns c's domain-independent canonical encoding. Acceptances
// is deliberately excluded: a CertificateAcceptance's CertificateHash is
// meant to be this very Hash, and a signer has to be able to compute it
// before any acceptance -- including its own -- exists to sign over. Were
// Acceptances part of Canonical, the certificate's hash would depend on how
// many acceptances had been collected so far, and no participant could ever
// compute the value the others are being asked to sign.
//
// Both nested manifests are encoded in full first, then their two hashes,
// then everything else. Bodies before summaries, so a reader of the bytes
// meets the objects being summarised before the summary of them.
//
// A nil element of KeyAttestations or ActivationTests is encoded as though
// its fields were empty, never dereferenced: Canonical has no error return,
// so it cannot report the problem itself, and it must still not panic on
// hub-supplied input. The checks that walk these same slices directly are
// what actually report a nil element as a failing check; this only has to
// stay total.
//
// The fields are Version, AccountID, the vault manifest and the account
// manifest in full, VaultHash, AccountManifestHash, KeyEpoch, DKGAttemptID,
// PublicKey, Address, PreviousCertificateHash, the lineage entries (each
// LineageEntry.Canonical), the key attestations (each its canonical bytes and
// identity signature, two empty fields for a nil one), the activation tests
// and CreatedAtUnixMs. Check 1 and DecodeAccountCertificate refuse any version
// but AccountCertificateVersion.
func (c *AccountCertificate) Canonical() []byte {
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

// encodeSignedPair is the block an attestation or an acceptance travels in
// inside a certificate: its canonical bytes and the identity signature over
// them. Two empty fields stand for a nil element.
func encodeSignedPair(artifactCanonical, signature []byte) []byte {
	return canonical.New().
		Bytes(artifactCanonical).
		Bytes(signature).
		Finish()
}

// encodeActivationTest is one activation test's element of a certificate. A
// nil test is encoded as the four empty fields of a zero-valued one.
func encodeActivationTest(t *ActivationTest) []byte {
	if t == nil {
		return canonical.New().
			Repeated(0, func(int, *canonical.Encoder) {}).
			String("").
			Bytes(nil).
			Repeated(0, func(int, *canonical.Encoder) {}).
			Finish()
	}

	return t.canonical()
}

// canonical returns t's contribution to AccountCertificate.Canonical.
// QuorumSignerIDs is sorted on a copy, the same convention
// ActivationAttestation.Canonical uses for the same field. It is unexported
// because an ActivationTest has no identity of its own outside the
// certificate that carries it -- nothing signs or hashes one in isolation.
//
// A nil element of Attestations is encoded as though its fields were empty,
// never dereferenced, for the same reason AccountCertificate.Canonical does
// the same for its own lists: this method has no error return, and must stay
// total.
func (t *ActivationTest) canonical() []byte {
	sorted := append([]uuid.UUID(nil), t.QuorumSignerIDs...)
	slices.SortFunc(sorted, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

	return canonical.New().
		Repeated(len(sorted), func(i int, sub *canonical.Encoder) {
			sub.Bytes(sorted[i][:])
		}).
		String(t.ChallengeHash).
		Bytes(t.Signature).
		Repeated(len(t.Attestations), func(i int, sub *canonical.Encoder) {
			att := t.Attestations[i]

			attCanonical, sig := []byte(nil), []byte(nil)
			if att != nil {
				attCanonical, sig = att.Canonical(), att.IdentitySignature
			}

			sub.Nested(encodeSignedPair(attCanonical, sig))
		}).
		Finish()
}

// Hash is the certificate's identity: "sha256:<hex>" over Canonical,
// domain-separated as VKS_ACCOUNT_CERTIFICATE_V1.
func (c *AccountCertificate) Hash() string {
	return canonical.HashString(canonical.DomainAccountCertificate, c.Canonical())
}

// Check is one named, independent guarantee AccountCertificate.Verify
// evaluated. Detail is empty when Passed is true.
type Check struct {
	Name   string
	Passed bool
	Detail string
}

// VerifyResult is the full set of checks AccountCertificate.Verify ran, in
// the order they ran, suitable for a complete verification report.
type VerifyResult struct {
	Checks []Check
}

// OK reports whether every check passed. An empty Checks list is never OK:
// VerifyResult{}'s zero value would otherwise report OK() == true, making an
// empty check list indistinguishable from a full list of passes.
func (r VerifyResult) OK() bool {
	if len(r.Checks) == 0 {
		return false
	}

	for _, c := range r.Checks {
		if !c.Passed {
			return false
		}
	}

	return true
}

// FirstFailure returns the first failed check, for a short report. The
// second return is false if every check passed.
func (r VerifyResult) FirstFailure() (Check, bool) {
	for _, c := range r.Checks {
		if !c.Passed {
			return c, true
		}
	}

	return Check{Name: "", Passed: true, Detail: ""}, false
}

// VerifyDraft runs checks 1 through 13 and then the lineage and seat checks
// 16 through 20 — everything Verify runs except the two acceptance checks
// (14, 15), which cannot hold before any acceptance exists (the fixpoint). A
// draft that passes is exactly as trustworthy as a full certificate minus
// its acceptances: still entirely internal (see Verify's doc comment on what
// NO check compares against).
//
// set is the caller's chain families (see Verify).
func (c *AccountCertificate) VerifyDraft(set chain.Set) VerifyResult {
	return VerifyResult{Checks: append(c.draftChecks(set), c.lineageChecks()...)}
}

// Verify runs every offline check the certificate admits: nothing but the
// certificate itself and the caller's chain set, no hub, no network, no
// signer. It always runs every check and returns the full list -- it
// never stops at the first failure. That is twenty checks in number order,
// VerifyDraft's checks with the two acceptance checks (14, 15) in their
// place:
//
//  1. the certificate is of the supported version and its vault manifest
//     valid;
//  2. the vault hash is the embedded vault manifest's;
//  3. the account manifest is valid and names this account, key epoch and
//     vault;
//  4. the account manifest hash is the embedded account manifest's;
//  5. every key attestation binds the certificate's account, account
//     manifest, key epoch and attempt;
//  6. the public key is well formed for the account's suite;
//  7. the address derives from the public key through the caller's family;
//  8. exactly one key attestation per participant;
//  9. each key attestation presents the identity key whose fingerprint the
//     vault version records for its signer and verifies under it and the
//     key profile of the account manifest's suite, which also validates its
//     own public share;
//  10. the key attestations agree, including on the library session id, and
//     with the certificate's key, address and bindings;
//  11. every activation quorum is authorized, with unique attempts and
//     challenges, and its activation attestations verify under the key
//     attestations' identity keys;
//  12. every minimal quorum was activation-tested;
//  13. every activation signature verifies under the account key;
//  14. exactly one acceptance per participant;
//  15. every acceptance names this certificate's hash and verifies under its
//     signer's key attestation identity key;
//  16. the lineage is continuous from its first version and its last
//     version is the certificate's vault manifest;
//  17. every version of the lineage was accepted by all its participants;
//  18. every version of the lineage is a valid successor of the one before;
//  19. no version of the lineage brings back a former participant or one of
//     its keys;
//  20. each key attestation names its holder's seat, every seat is covered
//     once, the previous certificate hash is empty exactly at key epoch 0
//     and well-formed otherwise, and every key attestation's base
//     certificate hash is the previous certificate hash.
//
// Checks 17 to 19 judge the lineage only when it is continuous; otherwise
// they fail and say so. Together with checks 2 and 3 they bind the lineage
// to the certificate: the account manifest names the vault hash, the vault
// hash is the embedded manifest's, and the embedded manifest is the
// lineage's last version.
//
// What the lineage cannot prove stays with the caller, as VerifyLineage
// states: that its first version is the vault's genuine first version. A
// certificate above key epoch 0 names the certificate it continues by hash
// only; VerifySuccessor checks the two together.
//
// A certificate's own public shares are each holder's signed claim, which
// Verify does not check. Before signing its acceptance of a certificate, each
// holder compares the own public share the certificate records for its seat
// with the share it holds, matched to its pending run by the certificate's
// DKGAttemptID. No check compares the other seats' shares with anything: the
// holders' equal library session ids (check 10) and the activation test of
// every minimal quorum (check 12) tie the shares to one sharing of the key.
//
// set is the chain families the verifying process serves: check 7 derives
// the account's address through the family that serves the manifest's
// address format. A family the set does not carry fails that check -- it is
// never a reason to skip it (see checkAddressDerivesFromPublicKey).
//
// Verify establishes internal consistency, not real-world participant identity.
// Callers must independently authenticate the roster and confirm that the named
// nodes hold the claimed identity keys.
//
// Verify never panics on any input, including a certificate deserialised
// from adversarial JSON: a nil element of KeyAttestations, ActivationTests,
// ActivationTests[].Attestations or Acceptances, or a nil decision in
// Lineage, is reported as a failing check with a clear detail, the same
// standard canonical.Decoder holds itself to for the same reason -- this is
// the one function in the module most exposed to a hub-supplied file.
func (c *AccountCertificate) Verify(set chain.Set) VerifyResult {
	checks := c.draftChecks(set)
	checks = append(checks,
		c.checkEveryParticipantAccepted(),
		c.checkAcceptanceSignaturesVerify(),
	)

	return VerifyResult{Checks: append(checks, c.lineageChecks()...)}
}

// profile resolves the key profile the embedded account manifest's suite
// selects. The second return is a detail message naming why there is none,
// so each check that needs a profile can report the same reason in its own
// name rather than all of them sharing one.
func (c *AccountCertificate) profile() (keyprofile.Profile, string) {
	profile, ok := keyprofile.For(c.AccountManifest.Suite)
	if !ok {
		return nil, fmt.Sprintf(
			"suite %q has no key profile in this build", c.AccountManifest.Suite)
	}

	return profile, ""
}

// draftChecks is checks 1 through 13. Checks 1, 5, 8, 9 and 10 read the
// key attestations, and check 11 verifies the holders' activation
// attestations under the identity keys the key attestations present.
func (c *AccountCertificate) draftChecks(set chain.Set) []Check {
	return []Check{
		c.checkVaultManifestValid(),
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

// lineageChecks is checks 16 through 20: the lineage and the seats its key
// attestations name. The lineage's continuity is computed once here and
// handed to the checks that read it.
func (c *AccountCertificate) lineageChecks() []Check {
	continuity := verifyLineageContinuity(c.Lineage)

	return []Check{
		c.checkLineageContinuous(continuity),
		c.checkLineageAccepted(continuity),
		c.checkLineageInvariants(continuity),
		c.checkLineageFresh(continuity),
		c.checkKeyAttestationSeatsAndBase(),
	}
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
