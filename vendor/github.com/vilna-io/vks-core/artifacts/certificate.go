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

// AccountCertificateVersion is the only AccountCertificate.Version this
// package produces.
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
	DKGAttestations     []*DKGAttestation
	ActivationTests     []*ActivationTest
	Acceptances         []*CertificateAcceptance
	CreatedAtUnixMs     int64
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
		Repeated(len(c.DKGAttestations), func(i int, sub *canonical.Encoder) {
			att := c.DKGAttestations[i]

			attCanonical, sig := []byte(nil), []byte(nil)
			if att != nil {
				attCanonical, sig = att.Canonical(), att.IdentitySignature
			}

			sub.Nested(canonical.New().
				Bytes(attCanonical).
				Bytes(sig).
				Finish())
		}).
		Repeated(len(c.ActivationTests), func(i int, sub *canonical.Encoder) {
			t := c.ActivationTests[i]
			if t == nil {
				sub.Nested(canonical.New().
					Repeated(0, func(int, *canonical.Encoder) {}).
					String("").
					Bytes(nil).
					Repeated(0, func(int, *canonical.Encoder) {}).
					Finish())

				return
			}

			sub.Nested(t.canonical())
		}).
		Int64(c.CreatedAtUnixMs).
		Finish()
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

			sub.Nested(canonical.New().
				Bytes(attCanonical).
				Bytes(sig).
				Finish())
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
// empty check list indistinguishable from fifteen passes.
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
// exists (R-24e's fixpoint). A draft that passes is exactly as trustworthy
// as a full certificate minus its acceptances: still entirely internal
// (see Verify's doc comment on what NO check compares against).
//
// set is the caller's chain families (see Verify).
func (c *AccountCertificate) VerifyDraft(set chain.Set) VerifyResult {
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
		c.checkActivationQuorumsAuthorized(),
		c.checkEveryMinimalQuorumTested(),
		c.checkActivationSignaturesVerify(),
	}}
}

// Verify runs every offline check the certificate admits: nothing but the
// certificate itself and the caller's chain set, no hub, no network, no
// signer. It always runs all fifteen checks and returns the full list -- it
// never stops at the first failure. It is exactly VerifyDraft's thirteen
// checks plus the two acceptance checks (14, 15); the list of what runs
// lives once, in VerifyDraft, not twice.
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
// from adversarial JSON: a nil element of DKGAttestations, ActivationTests,
// ActivationTests[].Attestations or Acceptances is reported as a failing
// check with a clear detail, the same standard canonical.Decoder holds
// itself to for the same reason -- this is the one function in the module
// most exposed to a hub-supplied file.
func (c *AccountCertificate) Verify(set chain.Set) VerifyResult {
	result := c.VerifyDraft(set)
	result.Checks = append(result.Checks,
		c.checkEveryParticipantAccepted(),
		c.checkAcceptanceSignaturesVerify(),
	)

	return result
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
