package backuptest

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// ActivationNonceLen is the length of an activation challenge's one-time
// nonce.
const ActivationNonceLen = 32

// accountWindow is how long the account manifest the fixture makes stays
// open.
const accountWindow = time.Hour

// Account is one account of a vault after its key generation and
// certification: its manifest, every party's share, and the final
// certificate.
type Account struct {
	ID       ids.AccountID
	Manifest artifacts.AccountManifest
	// Shares is each party's framed material, as CreateShare returned it. It
	// is zeroed when the test ends.
	Shares map[ids.SignerID]mpc.Material
	// Certificate is final: the key generation attestations, an activation
	// test for every minimal quorum and every participant's acceptance.
	Certificate *artifacts.AccountCertificate
	// Attested is each party's key attestation as its custodian signed it,
	// the pair a node stores as its answer to the key generation. It is nil
	// for an account certified in the first layout.
	Attested map[ids.SignerID]artifact.Signed
}

// CertifiedAccountV1 makes an EVM account of version and certifies it in
// the first certificate layout, the way an earlier build's hub certified
// one: key generation attestations, no seats, no own public shares and no
// lineage. The key generation runs with each party's own backend over a
// mesh of its own; every minimal quorum of the version's rule then signs
// its activation challenge through SignDigests, again each member on its
// own backend; every party signs its key generation and activation
// attestations and its acceptance with its custodian. chains must serve the
// EVM family, through which the address is derived.
//
// The certificate passes artifact.VerifyCertificate for every party under
// its own local view, and artifact.VerifyFinalCertificate for any node that
// verified version.
func CertifiedAccountV1(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
) Account {
	t.Helper()

	instant := now()
	descriptor := parties[0].Backend.Descriptors()[0]

	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.Must(uuid.NewV7()),
		VaultHash:     version.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          descriptor.Suite,
			Scheme:         descriptor.Scheme,
			Curve:          descriptor.Curve,
			Backend:        descriptor.Backend,
			BackendVersion: descriptor.Version,
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: instant.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: instant.Add(accountWindow).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	shares, publicKey := generateKey(t, parties, version, descriptor.Suite)
	address := deriveAddress(t, chains, manifest.AddressFormat, publicKey)

	certificate := &artifacts.AccountCertificate{
		Version:             artifacts.AccountCertificateVersion1,
		AccountID:           manifest.AccountID,
		VaultManifest:       version,
		VaultHash:           version.Hash(),
		AccountManifest:     manifest,
		AccountManifestHash: manifest.Hash(),
		KeyEpoch:            manifest.KeyEpoch,
		DKGAttemptID:        uuid.Must(uuid.NewV7()),
		PublicKey:           publicKey,
		Address:             address,
		DKGAttestations:     nil,
		ActivationTests:     nil,
		Acceptances:         nil,
		CreatedAtUnixMs:     instant.UnixMilli(),

		KeyAttestations:         nil,
		PreviousCertificateHash: "",
		Lineage:                 nil,
	}

	for _, party := range parties {
		certificate.DKGAttestations = append(certificate.DKGAttestations,
			dkgAttestation(t, party, certificate, instant))
	}

	quorums, err := version.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for _, quorum := range quorums {
		certificate.ActivationTests = append(certificate.ActivationTests,
			activationTest(t, parties, version, shares, certificate, quorum, descriptor.Suite, instant))
	}

	for _, party := range parties {
		certificate.Acceptances = append(certificate.Acceptances,
			certificateAcceptance(t, party, certificate, instant))
	}

	return Account{
		ID: ids.AccountID(manifest.AccountID), Manifest: manifest, Shares: shares, Certificate: certificate,
		Attested: nil,
	}
}

// CertifiedAccount makes an EVM account of version and certifies it in the
// second certificate layout, the way the product certifies a new account.
// The key generation, the activation tests and the acceptances run as
// CertifiedAccountV1 runs them; each party then attests the key with its
// custodian, naming its seat in version and the own public share its
// backend reads from its share, and the certificate carries the lineage of
// version every party holds. version must be a version the parties hold:
// FirstVersion, FirstVersionV2, AcceptFirstVersion or a Successor they are
// seated in. chains must serve the EVM family.
//
// The certificate passes artifact.VerifyCertificate for every party under
// its own local view, its seat and the attestation it signed (Attested)
// included, and artifact.VerifyFinalCertificate for a node whose chain is
// the lineage or continues it.
func CertifiedAccount(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
) Account {
	t.Helper()

	return certifiedAt(t, parties, version, chains, 0, "", uuid.Must(uuid.NewV7()), nil)
}

// ContinuingAccount is an account CertifiedAccount makes, certified the way
// a later certificate of an account is: at keyEpoch, above zero, naming
// previous as the certificate it continues, every party attesting its share
// as carried for the key of that certificate. The account is a fresh one,
// so previous names no certificate of it. Every core check of the
// certificate passes, and a node that holds no file of the account takes it
// on its own by the rule for a certificate that continues another.
func ContinuingAccount(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
	keyEpoch uint64, previous string,
) Account {
	t.Helper()

	require.Positive(t, keyEpoch, "a continuing certificate is above key epoch zero")
	require.NotEmpty(t, previous, "a continuing certificate names the certificate it continues")

	return certifiedAt(t, parties, version, chains, keyEpoch, previous, uuid.Must(uuid.NewV7()), nil)
}

// ForgedContinuation is a certificate of predecessor's account at keyEpoch,
// above zero, naming predecessor's certificate as the one it continues,
// certified as ContinuingAccount certifies one but under a fresh key: every
// core check of the certificate on its own passes, and it does not continue
// predecessor's certificate, whose key it does not carry.
func ForgedContinuation(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
	keyEpoch uint64, predecessor Account,
) Account {
	t.Helper()

	require.Positive(t, keyEpoch, "a continuing certificate is above key epoch zero")

	return certifiedAt(t, parties, version, chains, keyEpoch, predecessor.Certificate.Hash(), predecessor.ID.UUID(),
		nil)
}

// HonestContinuation is the certificate at keyEpoch, above zero, that
// continues predecessor's under version, a Successor that gives the seat of
// replaced to newcomer: the same account, key and address, every kept
// holder attesting its own share as carried, and newcomer attesting as
// restored the share replaced held, which it is given here as a copy. Every
// core check passes, the successor checks against predecessor's certificate
// included.
func HonestContinuation(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
	keyEpoch uint64, predecessor Account, newcomer, replaced ids.SignerID,
) Account {
	t.Helper()

	require.Positive(t, keyEpoch, "a continuing certificate is above key epoch zero")

	shares := make(map[ids.SignerID]mpc.Material, len(parties))
	for _, party := range parties {
		shares[party.ID] = predecessor.Shares[party.ID]
	}

	shares[newcomer] = predecessor.Shares[replaced]

	key := &accountKey{
		shares: shares, publicKey: predecessor.Certificate.PublicKey, restored: map[ids.SignerID]bool{newcomer: true},
	}

	return certifiedAt(t, parties, version, chains, keyEpoch, predecessor.Certificate.Hash(), predecessor.ID.UUID(),
		key)
}

// accountKey is the key a certificate is made for: each party's share, the
// account's public key, and the parties whose share is restored rather than
// carried.
type accountKey struct {
	shares    map[ids.SignerID]mpc.Material
	publicKey []byte
	restored  map[ids.SignerID]bool
}

// certifiedAt is CertifiedAccount at keyEpoch, naming previous: the
// account's first certificate at key epoch 0 with no previous certificate,
// or a later one, of the account accountID, under key, or a fresh key from
// a key generation when key is nil.
func certifiedAt(
	t *testing.T, parties []Party, version artifacts.VaultManifest, chains chain.Set,
	keyEpoch uint64, previous string, accountID uuid.UUID, key *accountKey,
) Account {
	t.Helper()

	instant := now()
	descriptor := parties[0].Backend.Descriptors()[0]

	lineage, held := parties[0].lineages.lineageOf(version.Hash())
	require.True(t, held, "party %s does not hold the version the account is made under", parties[0].ID)

	manifest := accountManifest(t, accountID, version, descriptor, keyEpoch, instant)

	carried := key
	if carried == nil {
		shares, publicKey := generateKey(t, parties, version, descriptor.Suite)
		carried = &accountKey{shares: shares, publicKey: publicKey, restored: nil}
	}

	shares, publicKey := carried.shares, carried.publicKey

	certificate := &artifacts.AccountCertificate{
		Version:                 artifacts.AccountCertificateVersion2,
		AccountID:               manifest.AccountID,
		VaultManifest:           version,
		VaultHash:               version.Hash(),
		AccountManifest:         manifest,
		AccountManifestHash:     manifest.Hash(),
		KeyEpoch:                manifest.KeyEpoch,
		DKGAttemptID:            uuid.Must(uuid.NewV7()),
		PublicKey:               publicKey,
		Address:                 deriveAddress(t, chains, manifest.AddressFormat, publicKey),
		DKGAttestations:         nil,
		ActivationTests:         nil,
		Acceptances:             nil,
		CreatedAtUnixMs:         instant.UnixMilli(),
		KeyAttestations:         nil,
		PreviousCertificateHash: previous,
		Lineage:                 lineage,
	}

	attested := make(map[ids.SignerID]artifact.Signed, len(parties))

	for _, party := range parties {
		signed, attestation := keyAttestation(
			t,
			party,
			version,
			shares[party.ID],
			certificate,
			carried.restored[party.ID],
			instant,
		)
		attested[party.ID] = signed
		certificate.KeyAttestations = append(certificate.KeyAttestations, attestation)
	}

	quorums, err := version.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for _, quorum := range quorums {
		certificate.ActivationTests = append(certificate.ActivationTests,
			activationTest(t, parties, version, shares, certificate, quorum, descriptor.Suite, instant))
	}

	for _, party := range parties {
		certificate.Acceptances = append(certificate.Acceptances,
			certificateAcceptance(t, party, certificate, instant))
	}

	return Account{
		ID: ids.AccountID(manifest.AccountID), Manifest: manifest, Shares: shares, Certificate: certificate,
		Attested: attested,
	}
}

// accountManifest is the account manifest of accountID at keyEpoch under
// version, in the protocol descriptor names.
func accountManifest(
	t *testing.T, accountID uuid.UUID, version artifacts.VaultManifest, descriptor mpc.Descriptor,
	keyEpoch uint64, instant time.Time,
) artifacts.AccountManifest {
	t.Helper()

	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID,
		VaultHash:     version.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          descriptor.Suite,
			Scheme:         descriptor.Scheme,
			Curve:          descriptor.Curve,
			Backend:        descriptor.Backend,
			BackendVersion: descriptor.Version,
		},
		KeyEpoch:        keyEpoch,
		CreatedAtUnixMs: instant.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: instant.Add(accountWindow).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	return manifest
}

// keyAttestation is party's signed statement of the key it holds a share
// of, in the form a certificate of the second layout carries: its seat in
// version, the own public share its backend reads from share, the key
// generation as origin, or the key of the certificate a later certificate
// continues, carried, or restored when restored is set. It is signed with
// party's custodian, as the node signs the attestation it reports, and
// returned both as the signed pair and decoded as the certificate carries
// it.
func keyAttestation(
	t *testing.T,
	party Party,
	version artifacts.VaultManifest,
	share mpc.Material,
	certificate *artifacts.AccountCertificate,
	restored bool,
	instant time.Time,
) (artifact.Signed, *artifacts.KeyAttestation) {
	t.Helper()

	seat, seated := version.SeatOf(party.ID.UUID())
	require.True(t, seated, "party %s holds no seat in the version", party.ID)

	ownPublicShare, err := party.Backend.OwnPublicShare(t.Context(), share)
	require.NoError(t, err)

	origin := artifacts.KeyOriginDKG

	switch {
	case certificate.PreviousCertificateHash != "" && restored:
		origin = artifacts.KeyOriginRestored
	case certificate.PreviousCertificateHash != "":
		origin = artifacts.KeyOriginCarried
	default:
	}

	//nolint:exhaustruct_v5 // the custodian sets the version, the identity key and the signature.
	signed, err := party.Custodian.SignKeyAttestation(t.Context(), artifacts.KeyAttestation{
		AccountID:           certificate.AccountID,
		AccountManifestHash: certificate.AccountManifestHash,
		KeyEpoch:            certificate.KeyEpoch,
		AttemptID:           certificate.DKGAttemptID,
		PublicKey:           certificate.PublicKey,
		Address:             certificate.Address,
		SignerID:            party.ID.UUID(),
		Seat:                seat,
		OwnPublicShare:      ownPublicShare,
		Origin:              origin,
		BaseCertificateHash: certificate.PreviousCertificateHash,
		CreatedAtUnixMs:     instant.UnixMilli(),
	})
	require.NoError(t, err)

	attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	require.NoError(t, err)

	attestation.IdentitySignature = signed.IdentitySignature

	return signed, attestation
}

// generateKey runs one key generation over version, every party on its own
// backend, and returns each party's share and the account's public key.
func generateKey(
	t *testing.T, parties []Party, version artifacts.VaultManifest, suite protocol.Suite,
) (map[ids.SignerID]mpc.Material, []byte) {
	t.Helper()

	roster := make([]ids.SignerID, len(parties))
	for i, party := range parties {
		roster[i] = party.ID
	}

	transports := NewMesh(roster)
	results := make([]mpc.CreateShareResult, len(parties))
	errs := make([]error, len(parties))

	RunAll(t, len(parties), func(i int) {
		results[i], errs[i] = parties[i].createShare(t.Context(), cbmpc.CreateShareRequest{
			Self: parties[i].ID, Roster: roster, Version: version, Suite: suite,
		}, transports[parties[i].ID])
	})

	shares := make(map[ids.SignerID]mpc.Material, len(parties))

	for i, party := range parties {
		require.NoErrorf(t, errs[i], "the key generation of party %s", party.ID)
		require.Equal(t, results[0].PublicKey, results[i].PublicKey, "the parties disagree on the account key")

		shares[party.ID] = results[i].Material
		t.Cleanup(results[i].Material.Zero)
	}

	return shares, results[0].PublicKey
}

func deriveAddress(t *testing.T, chains chain.Set, format protocol.AddressFormat, publicKey []byte) string {
	t.Helper()

	family, err := chains.ForFormat(format)
	require.NoError(t, err, "the chain set must serve the account's address format")

	account, err := chain.NewAccount(format, publicKey)
	require.NoError(t, err)

	address, err := family.DeriveAddress(account)
	require.NoError(t, err)

	return address
}

// dkgAttestation is party's signed statement of what the key generation
// produced, in the form a certificate of the first layout carries. It is
// signed with party's custodian through the test seam, since no production
// path signs one.
func dkgAttestation(
	t *testing.T, party Party, certificate *artifacts.AccountCertificate, instant time.Time,
) *artifacts.DKGAttestation {
	t.Helper()

	//nolint:exhaustruct_v5 // the custodian sets the version, the identity key and the signature.
	attestation, err := keyprotector.SignDKGAttestationForTest(t.Context(), party.Custodian, artifacts.DKGAttestation{
		AccountID:           certificate.AccountID,
		AccountManifestHash: certificate.AccountManifestHash,
		KeyEpoch:            certificate.KeyEpoch,
		AttemptID:           certificate.DKGAttemptID,
		PublicKey:           certificate.PublicKey,
		Address:             certificate.Address,
		SignerID:            party.ID.UUID(),
		CreatedAtUnixMs:     instant.UnixMilli(),
	})
	require.NoError(t, err)

	return attestation
}

// activationTest has quorum sign a fresh activation challenge, every member
// on its own backend, and every member attest that it took part. The
// library hands the signature to the quorum's first member.
func activationTest(
	t *testing.T,
	parties []Party,
	version artifacts.VaultManifest,
	shares map[ids.SignerID]mpc.Material,
	certificate *artifacts.AccountCertificate,
	quorum accessrule.Quorum,
	suite protocol.Suite,
	instant time.Time,
) *artifacts.ActivationTest {
	t.Helper()

	nonce := make([]byte, ActivationNonceLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           certificate.AccountID,
		AccountManifestHash: certificate.AccountManifestHash,
		KeyEpoch:            certificate.KeyEpoch,
		AttemptID:           uuid.Must(uuid.NewV7()),
		PublicKey:           certificate.PublicKey,
		Nonce:               nonce,
	}
	digest := challenge.Digest()

	members := make([]ids.SignerID, len(quorum))
	signers := make([]Party, len(quorum))

	for i, member := range quorum {
		members[i] = ids.SignerID(member)
		signers[i] = partyOf(t, parties, members[i])
	}

	transports := NewMesh(members)
	signatures := make([][]chain.Signature, len(members))
	errs := make([]error, len(members))

	RunAll(t, len(members), func(i int) {
		party := signers[i]
		signatures[i], errs[i] = party.signDigests(t.Context(), cbmpc.SignDigestsRequest{
			Self: party.ID, Quorum: members, Version: version, Suite: suite, MaterialSuite: suite,
			Requests: []chain.SigningRequest{{Index: 0, Message: digest[:], Label: "activation self-test"}},
		}, shares[party.ID], transports[party.ID])
	})

	for i, member := range members {
		require.NoErrorf(t, errs[i], "the activation self-test of party %s", member)
	}

	require.Len(t, signatures[0], 1, "the quorum's first member receives the one signature")

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum,
		ChallengeHash:   challenge.Hash(),
		Signature:       signatures[0][0].Value,
		Attestations:    nil,
	}

	for _, party := range signers {
		attestation := &artifacts.ActivationAttestation{
			Version:             artifacts.ActivationAttestationVersion,
			SignerID:            party.ID.UUID(),
			AccountID:           certificate.AccountID,
			AccountManifestHash: certificate.AccountManifestHash,
			KeyEpoch:            certificate.KeyEpoch,
			AttemptID:           challenge.AttemptID,
			ChallengeHash:       challenge.Hash(),
			QuorumSignerIDs:     quorum,
			CreatedAtUnixMs:     instant.UnixMilli(),
			IdentitySignature:   nil,
		}

		signature, signErr := party.Custodian.SignActivationAttestation(
			t.Context(), domainsigner.ActivationAttestationCanonical(attestation.Canonical()))
		require.NoError(t, signErr)

		attestation.IdentitySignature = signature
		test.Attestations = append(test.Attestations, attestation)
	}

	return test
}

// certificateAcceptance is party's acceptance of the certificate as it
// stands without acceptances, which is what its hash covers.
func certificateAcceptance(
	t *testing.T, party Party, certificate *artifacts.AccountCertificate, instant time.Time,
) *artifacts.CertificateAcceptance {
	t.Helper()

	acceptance := &artifacts.CertificateAcceptance{
		Version:             artifacts.CertificateAcceptanceVersion,
		SignerID:            party.ID.UUID(),
		AccountID:           certificate.AccountID,
		AccountManifestHash: certificate.AccountManifestHash,
		KeyEpoch:            certificate.KeyEpoch,
		CertificateHash:     certificate.Hash(),
		CreatedAtUnixMs:     instant.UnixMilli(),
		IdentitySignature:   nil,
	}

	signature, err := party.Custodian.SignCertificateAcceptance(
		t.Context(), domainsigner.CertificateAcceptanceCanonical(acceptance.Canonical()))
	require.NoError(t, err)

	acceptance.IdentitySignature = signature

	return acceptance
}
