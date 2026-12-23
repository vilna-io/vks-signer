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

// The AccountCertificate layouts this package produces and accepts.
//
// Layout 1 certifies a key generated in a layout-1 vault and carries DKG
// attestations. Layout 2 also carries the vault's lineage from its first
// version to the certificate's own, one key attestation per seat holder and,
// for a key that outlives a change of holders, the hash of the certificate it
// continues. A layout-1 certificate encodes exactly the bytes it always has,
// so its hash, and every acceptance of it, stay valid.
const (
	AccountCertificateVersion1 uint64 = 1
	AccountCertificateVersion2 uint64 = 2
)

// accountCertificateLayouts is the list the decoder and check 1 accept.
//
//nolint:gochecknoglobals // accepted layout list, read by the decoder and check 1 only
var accountCertificateLayouts = []uint64{AccountCertificateVersion1, AccountCertificateVersion2}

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
// In layout 2 the vault manifest is one version of the vault, and Lineage
// carries every version from the first to that one, each with the
// acceptances that made it final, so a verifier sees every step by which the
// roster changed. KeyAttestations replaces DKGAttestations: each holder
// attests the key, its seat, the public part of its share and how it came to
// hold it. DKGAttemptID is the attempt all key attestations share: the key
// generation for a new key, the attempt that moved the key to this version
// otherwise.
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
	DKGAttestations     []*DKGAttestation // layout 1 only
	ActivationTests     []*ActivationTest
	Acceptances         []*CertificateAcceptance
	CreatedAtUnixMs     int64
	KeyAttestations     []*KeyAttestation // layout 2 only
	// PreviousCertificateHash is, in layout 2, the hash of the certificate
	// whose key this one continues; empty for the account's first
	// certificate. Layout 1 has no such field.
	PreviousCertificateHash string
	// Lineage is, in layout 2, the vault's versions from the first to the
	// certificate's own. Layout 1 has no such field.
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
// A nil element of DKGAttestations or ActivationTests is encoded as though
// its fields were empty, never dereferenced: Canonical has no error return,
// so it cannot report the problem itself, and it must still not panic on
// hub-supplied input. The checks that walk these same slices directly are
// what actually report a nil element as a failing check; this only has to
// stay total.
//
// Version 2 selects the layout-2 encoding (see canonicalV2). Every other
// version is encoded in layout 1, which leaves out KeyAttestations,
// PreviousCertificateHash and Lineage; check 1 refuses a layout-1
// certificate that sets any of them, because the hash would not cover them.
func (c *AccountCertificate) Canonical() []byte {
	if c.Version == AccountCertificateVersion2 {
		return c.canonicalV2()
	}

	return c.canonicalV1()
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

// VerifyDraft runs checks 1 through 13 — everything Verify runs except the
// two acceptance checks (14, 15), which cannot hold before any acceptance
// exists (the fixpoint). A draft that passes is exactly as trustworthy
// as a full certificate minus its acceptances: still entirely internal
// (see Verify's doc comment on what NO check compares against).
//
// For a layout-2 certificate it runs checks 1 through 13 in their layout-2
// form and then the lineage and seat checks 16 through 20.
//
// set is the caller's chain families (see Verify).
func (c *AccountCertificate) VerifyDraft(set chain.Set) VerifyResult {
	if c.Version == AccountCertificateVersion2 {
		return VerifyResult{Checks: append(c.draftChecksV2(set), c.lineageChecksV2()...)}
	}

	return VerifyResult{Checks: []Check{
		c.checkVaultManifestValid(),
		c.checkVaultHashMatches(),
		c.checkAccountManifestValidAndLinked(),
		c.checkAccountManifestHashMatches(),
		c.checkStageBindings(),
		c.checkPublicKeyWellFormed(),
		c.checkAddressDerivesFromPublicKey(set),
		c.checkEveryParticipantAttested(),
		c.checkAttestationSignaturesVerify(),
		c.checkAttestationsAgree(),
		c.checkActivationQuorumsAuthorized(c.dkgIdentityKeys()),
		c.checkEveryMinimalQuorumTested(),
		c.checkActivationSignaturesVerify(),
	}}
}

// Verify runs every offline check the certificate admits: nothing but the
// certificate itself and the caller's chain set, no hub, no network, no
// signer. It always runs every check and returns the full list -- it
// never stops at the first failure. For layout 1 that is fifteen checks:
// exactly VerifyDraft's thirteen plus the two acceptance checks (14, 15); the list of what runs
// lives once, in VerifyDraft, not twice.
//
// A layout-2 certificate runs twenty checks in number order: the fifteen in
// their layout-2 form, then checks 16 through 20 (see verifyV2). Any other
// version runs the layout-1 list, whose check 1 refuses it.
//
// A layout-2 certificate's own public shares are each holder's signed
// claim, which Verify does not check. Before accepting a layout-2
// certificate, a participant compares its own seat's attested own public
// share with the share it holds, and each other seat's with every copy of
// that seat it already stores and, when the certificate continues a
// layout-2 certificate, with the share that certificate records for the
// seat (VerifySuccessor makes the latter comparison). Where it stores no
// copy of a seat and no earlier certificate records a share for it, as in
// an account's first certificate, there is nothing to compare with: that own
// public share stays its holder's signed claim, and neither a verified copy
// nor a confirmed backup round shows that the seat can be restored to the
// account's key.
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
// from adversarial JSON: a nil element of DKGAttestations, KeyAttestations,
// ActivationTests, ActivationTests[].Attestations or Acceptances, or a nil
// decision in Lineage, is reported as a failing check with a clear detail, the same standard canonical.Decoder holds
// itself to for the same reason -- this is the one function in the module
// most exposed to a hub-supplied file.
func (c *AccountCertificate) Verify(set chain.Set) VerifyResult {
	if c.Version == AccountCertificateVersion2 {
		return c.verifyV2(set)
	}

	result := c.VerifyDraft(set)
	result.Checks = append(result.Checks,
		c.checkEveryParticipantAccepted(),
		c.checkAcceptanceSignaturesVerify(),
	)

	return result
}

// canonicalV1 is the layout-1 encoding, unchanged since the layout was
// introduced.
func (c *AccountCertificate) canonicalV1() []byte {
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
		Repeated(len(c.DKGAttestations), func(i int, sub *canonical.Encoder) {
			att := c.DKGAttestations[i]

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

// profile resolves the key profile the embedded account manifest's suite
// selects. The second return is a detail message naming why there is none,
// so each check that needs a profile can report the same reason in its own
// name rather than all of them sharing one.
func (c *AccountCertificate) profile() (keyprofile.Profile, string) {
	profile, ok := keyprofile.For(c.AccountManifest.Protocol.Suite)
	if !ok {
		return nil, fmt.Sprintf(
			"suite %q has no key profile in this build", c.AccountManifest.Protocol.Suite)
	}

	return profile, ""
}
