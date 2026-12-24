package artifact_test

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// A vault, an account inside it, and a certificate that stands up to
// vks-core's own fifteen checks.
//
// Every signature below is a real one: the DKG attestations under each
// participant's identity key, the activation self-test signature under the
// account's own secp256k1 key, and each acceptance under its signer's identity
// key. A fixture whose signatures did not verify would make every test here
// pass for the wrong reason -- the first failing check would be a signature
// rather than the property the test names.

const (
	// activationNonceLen is the one-time nonce length an activation challenge
	// carries.
	activationNonceLen = 32
	// backendVersion is an opaque compatibility identity. Its exact text is
	// not the subject here; the manifest and the fixture must agree on it.
	backendVersion = "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta"
)

// certParty is one vault participant with its real identity key.
type certParty struct {
	signerID       uuid.UUID
	private        identity.PrivateKey
	public         identity.PublicKey
	encFingerprint identity.Fingerprint
}

// certFixture is the whole self-consistent world one certificate describes.
type certFixture struct {
	parties      []certParty
	vault        artifacts.VaultManifest
	account      artifacts.AccountManifest
	accountKey   *secp256k1.PrivateKey
	publicKey    []byte
	address      string
	chains       chain.Set
	dkgAttemptID uuid.UUID
	now          time.Time
}

// families is the chain set the fixture verifies through: the EVM family the
// manifest's address format names. Check 7 derives through it, which is what
// keeps these tests honest about a family the set does not carry — that check
// would FAIL, not skip.
func (f *certFixture) families() chain.Set { return f.chains }

func newCertFixture(t *testing.T) *certFixture {
	t.Helper()

	now := time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC)

	parties := []certParty{newCertParty(t), newCertParty(t), newCertParty(t)}

	// Sorted, because a vault manifest requires its participants in ascending
	// signer-id order and refuses any other.
	slices.SortFunc(parties, func(left, right certParty) int {
		return bytes.Compare(left.signerID[:], right.signerID[:])
	})

	participants := make([]artifacts.Participant, len(parties))
	for index, party := range parties {
		participants[index] = artifacts.Participant{
			SignerID:                 party.signerID,
			IdentityKeyFingerprint:   party.public.Fingerprint(),
			EncryptionKeyFingerprint: party.encFingerprint,
		}
	}

	// The demo access structure: one required party and two optional at
	// threshold 1, so there are two minimal quorums and the certificate needs
	// an activation test for each.
	vaultManifest := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion1,
		VaultID:      uuid.New(),
		Participants: participants,
		AccessRule: accessrule.Rule{
			Required:  []accessrule.SignerID{parties[0].signerID},
			Optional:  []accessrule.SignerID{parties[1].signerID, parties[2].signerID},
			Threshold: 1,
		},
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, vaultManifest.Validate())

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	publicKey := accountKey.PubKey().SerializeUncompressed()

	accountManifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.New(),
		VaultHash:     vaultManifest.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: backendVersion,
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: now.Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate())

	//nolint:exhaustive // the fixture certificate names one format, so the set carries exactly its family.
	families := chain.Set{protocol.FamilyEVM: evm.Family{}}

	family, err := families.ForFormat(accountManifest.AddressFormat)
	require.NoError(t, err, "the EVM family must be in the set: certificate check 7 derives through it")

	chainAccount, err := chain.NewAccount(accountManifest.AddressFormat, publicKey)
	require.NoError(t, err)

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	return &certFixture{
		parties: parties, vault: vaultManifest, account: accountManifest,
		accountKey: accountKey, publicKey: publicKey, address: address,
		chains: families, dkgAttemptID: uuid.New(), now: now,
	}
}

func newCertParty(t *testing.T) certParty {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return certParty{
		signerID: uuid.New(), private: private, public: public,
		encFingerprint: encPublic.Fingerprint(),
	}
}

// draft is the certificate as the first round announces it: every attestation
// and activation test present, no acceptances.
func (f *certFixture) draft(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	attestations := make([]*artifacts.DKGAttestation, 0, len(f.parties))

	for _, party := range f.parties {
		attestation, err := artifacts.NewDKGAttestation(party.private, artifacts.DKGAttestation{
			AccountID:           f.account.AccountID,
			AccountManifestHash: f.account.Hash(),
			KeyEpoch:            f.account.KeyEpoch,
			AttemptID:           f.dkgAttemptID,
			PublicKey:           f.publicKey,
			Address:             f.address,
			SignerID:            party.signerID,
			CreatedAtUnixMs:     f.now.UnixMilli(),
		})
		require.NoError(t, err)

		attestations = append(attestations, attestation)
	}

	quorums, err := f.vault.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	tests := make([]*artifacts.ActivationTest, 0, len(quorums))
	for index, quorum := range quorums {
		tests = append(tests, f.activationTest(t, index, quorum))
	}

	return &artifacts.AccountCertificate{
		Version:             artifacts.AccountCertificateVersion1,
		AccountID:           f.account.AccountID,
		VaultManifest:       f.vault,
		VaultHash:           f.vault.Hash(),
		AccountManifest:     f.account,
		AccountManifestHash: f.account.Hash(),
		KeyEpoch:            f.account.KeyEpoch,
		DKGAttemptID:        f.dkgAttemptID,
		PublicKey:           f.publicKey,
		Address:             f.address,
		DKGAttestations:     attestations,
		ActivationTests:     tests,
		Acceptances:         nil,
		CreatedAtUnixMs:     f.now.UnixMilli(),
	}
}

// complete is the draft with one acceptance from every participant, which is
// what the second round announces.
func (f *certFixture) complete(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	certificate := f.draft(t)
	certificate.Acceptances = f.acceptancesFor(t, certificate, f.parties)

	return certificate
}

func (f *certFixture) acceptancesFor(
	t *testing.T, certificate *artifacts.AccountCertificate, parties []certParty,
) []*artifacts.CertificateAcceptance {
	t.Helper()

	acceptances := make([]*artifacts.CertificateAcceptance, 0, len(parties))

	for _, party := range parties {
		acceptance, err := artifacts.NewCertificateAcceptance(party.private, artifacts.CertificateAcceptance{
			SignerID:            party.signerID,
			AccountID:           f.account.AccountID,
			AccountManifestHash: f.account.Hash(),
			KeyEpoch:            f.account.KeyEpoch,
			CertificateHash:     certificate.Hash(),
			CreatedAtUnixMs:     f.now.UnixMilli(),
		})
		require.NoError(t, err)

		acceptances = append(acceptances, acceptance)
	}

	return acceptances
}

func (f *certFixture) activationTest(
	t *testing.T, index int, quorum accessrule.Quorum,
) *artifacts.ActivationTest {
	t.Helper()

	challenge := &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           f.account.AccountID,
		AccountManifestHash: f.account.Hash(),
		KeyEpoch:            f.account.KeyEpoch,
		AttemptID:           uuid.New(),
		PublicKey:           f.publicKey,
		Nonce:               bytes.Repeat([]byte{byte(0x10 + index)}, activationNonceLen),
	}

	digest := challenge.Digest()
	signature := dcrecdsa.Sign(f.accountKey, digest[:]).Serialize()

	attestations := make([]*artifacts.ActivationAttestation, 0, len(quorum))

	for _, member := range quorum {
		party := f.partyOf(t, member)

		attestation, err := artifacts.NewActivationAttestation(
			party.private, artifacts.ActivationAttestation{
				SignerID:            party.signerID,
				AccountID:           f.account.AccountID,
				AccountManifestHash: f.account.Hash(),
				KeyEpoch:            f.account.KeyEpoch,
				AttemptID:           challenge.AttemptID,
				ChallengeHash:       challenge.Hash(),
				QuorumSignerIDs:     quorum,
				CreatedAtUnixMs:     f.now.UnixMilli(),
			})
		require.NoError(t, err)

		attestations = append(attestations, attestation)
	}

	return &artifacts.ActivationTest{
		QuorumSignerIDs: quorum,
		ChallengeHash:   challenge.Hash(),
		Signature:       signature,
		Attestations:    attestations,
	}
}

func (f *certFixture) partyOf(t *testing.T, signerID uuid.UUID) certParty {
	t.Helper()

	for _, party := range f.parties {
		if party.signerID == signerID {
			return party
		}
	}

	require.FailNow(t, "assertion failed", "no fixture party carries signer id %s", signerID)

	return certParty{}
}

// local is what this signer holds about the account the certificate describes:
// the vault manifest a manager accepted here, and the key and address this
// node's own ceremony produced.
func (f *certFixture) local() artifact.Local {
	return artifact.Local{
		Vault:               f.vault,
		AccountID:           ids.AccountID(f.account.AccountID),
		AccountManifestHash: f.account.Hash(),
		KeyEpoch:            f.account.KeyEpoch,
		PublicKey:           f.publicKey,
		Address:             f.address,
	}
}

// ecdsaProfile is the key profile the fixture's suite selects. A DKG
// attestation's own Verify takes it as a parameter rather than choosing one,
// because the suite belongs to the account manifest -- an attestation that
// picked its own profile could pick the one its key happens to be well-formed
// under.
func ecdsaProfile(t *testing.T) keyprofile.Profile {
	t.Helper()

	profile, ok := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, ok)

	return profile
}

// layoutTwo is the fixture's world certified in the second layout: the
// vault's first version names a seat for every participant and carries every
// participant's acceptance, and every participant attests the key with its
// seat and an own public share of its own. parties[0] is this signer.
// lineage is the vault's lineage up to the version the account is made
// under: the first version alone, or with a later version after it
// (newLaterLayoutTwo).
//
// The attestations are signed once, here, so this signer's stored
// attestation and the one every certificate built from the fixture carries
// are the same bytes, as they are when the hub relays the attestation this
// signer reported.
type layoutTwo struct {
	*certFixture

	lineage      []artifacts.LineageEntry
	attestations []*artifacts.KeyAttestation
}

func newLayoutTwo(t *testing.T) *layoutTwo {
	t.Helper()

	fixture := newCertFixture(t)

	manifest := fixture.vault
	manifest.Version = artifacts.VaultManifestVersion2
	manifest.Change = artifacts.ChangeCreated
	manifest.AccessRule = manifest.AccessRule.Canonicalize()
	manifest.Participants = slices.Clone(manifest.Participants)

	for index := range manifest.Participants {
		manifest.Participants[index].Seat = artifacts.NewSeat(uuid.New())
	}

	require.NoError(t, manifest.Validate())

	world := &layoutTwo{certFixture: fixture, lineage: nil, attestations: nil}
	world.makeUnder(t, []artifacts.LineageEntry{accepted(t, fixture, manifest, fixture.parties)})

	return world
}

// newLaterLayoutTwo is the second-layout world one version later: the
// vault's first version seats another holder where parties[2] sits, the
// version after it gives that seat to parties[2], and the account is made
// under the later version, so the certificate's lineage holds both.
func newLaterLayoutTwo(t *testing.T) *layoutTwo {
	t.Helper()

	world := newLayoutTwo(t)
	later := world.vault
	leaving := newCertParty(t)
	arriving := world.parties[2]

	first := later
	first.Participants = slices.Clone(later.Participants)

	for index, participant := range first.Participants {
		if participant.SignerID == arriving.signerID {
			first.Participants[index] = artifacts.Participant{
				SignerID: leaving.signerID, Seat: participant.Seat,
				IdentityKeyFingerprint:   leaving.public.Fingerprint(),
				EncryptionKeyFingerprint: leaving.encFingerprint,
			}
		}
	}

	slices.SortFunc(first.Participants, func(left, right artifacts.Participant) int {
		return bytes.Compare(left.SignerID[:], right.SignerID[:])
	})

	first.AccessRule = accessrule.Rule{
		Required:  []accessrule.SignerID{world.parties[0].signerID},
		Optional:  []accessrule.SignerID{world.parties[1].signerID, leaving.signerID},
		Threshold: 1,
	}.Canonicalize()
	require.NoError(t, first.Validate())

	later.Sequence = 1
	later.PreviousVaultHash = first.Hash()
	later.Change = artifacts.ChangeReplacement
	require.NoError(t, artifacts.CheckSuccessor(first, later))

	holders := []certParty{world.parties[0], world.parties[1], leaving}
	slices.SortFunc(holders, func(left, right certParty) int {
		return bytes.Compare(left.signerID[:], right.signerID[:])
	})

	world.makeUnder(t, []artifacts.LineageEntry{
		accepted(t, world.certFixture, first, holders),
		accepted(t, world.certFixture, later, world.parties),
	})

	return world
}

// makeUnder makes the fixture's account under the last version of lineage,
// a lineage that verifies, and has every party attest the key under it.
func (f *layoutTwo) makeUnder(t *testing.T, lineage []artifacts.LineageEntry) {
	t.Helper()

	require.NoError(t, artifacts.VerifyLineage(lineage))

	f.lineage = lineage
	f.vault = lineage[len(lineage)-1].Manifest
	f.account.VaultHash = f.vault.Hash()
	require.NoError(t, f.account.Validate())

	f.attestations = nil

	for _, party := range f.parties {
		f.attestations = append(f.attestations, f.keyAttestation(t, party, f.dkgAttemptID, ownPublicShare(t)))
	}
}

// accepted is manifest with the acceptance of every one of parties, which
// must be its participants in signer-id order.
func accepted(
	t *testing.T, fixture *certFixture, manifest artifacts.VaultManifest, parties []certParty,
) artifacts.LineageEntry {
	t.Helper()

	entry := artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}

	for _, party := range parties {
		acceptance, err := artifacts.NewVaultAcceptance(party.private, manifest.Hash(), party.signerID,
			artifacts.DecisionAccepted, fixture.now.UnixMilli())
		require.NoError(t, err)

		entry.Acceptances = append(entry.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: party.public})
	}

	return entry
}

// keyAttestation is party's attestation of the fixture's key under attempt,
// with own as its own public share and the seat the fixture's vault gives
// it.
func (f *certFixture) keyAttestation(
	t *testing.T, party certParty, attempt uuid.UUID, own []byte,
) *artifacts.KeyAttestation {
	t.Helper()

	seat, seated := f.vault.SeatOf(party.signerID)
	require.True(t, seated)

	attestation, err := artifacts.NewKeyAttestation(party.private, artifacts.KeyAttestation{
		AccountID:           f.account.AccountID,
		AccountManifestHash: f.account.Hash(),
		KeyEpoch:            f.account.KeyEpoch,
		AttemptID:           attempt,
		PublicKey:           f.publicKey,
		Address:             f.address,
		SignerID:            party.signerID,
		Seat:                seat,
		OwnPublicShare:      own,
		Origin:              artifacts.KeyOriginDKG,
		BaseCertificateHash: "",
		CreatedAtUnixMs:     f.now.UnixMilli(),
	})
	require.NoError(t, err)

	return attestation
}

// ownPublicShare is a compressed secp256k1 point of a key made for the
// test: the form an own public share takes. Only the point is kept.
func ownPublicShare(t *testing.T) []byte {
	t.Helper()

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	return key.PubKey().SerializeCompressed()
}

// draft is the second-layout certificate as the first round announces it:
// every key attestation, the lineage of the vault's first version and every
// activation test, no acceptances. Each call carries copies of the
// attestations, so a test that bends one bends its own certificate only.
func (f *layoutTwo) draft(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	certificate := f.certFixture.draft(t)
	certificate.Version = artifacts.AccountCertificateVersion2
	certificate.DKGAttestations = nil
	certificate.Lineage = slices.Clone(f.lineage)
	certificate.PreviousCertificateHash = ""
	certificate.KeyAttestations = make([]*artifacts.KeyAttestation, 0, len(f.attestations))

	for _, attestation := range f.attestations {
		copied := *attestation
		certificate.KeyAttestations = append(certificate.KeyAttestations, &copied)
	}

	return certificate
}

// complete is the second-layout draft with one acceptance from every
// participant.
func (f *layoutTwo) complete(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	certificate := f.draft(t)
	certificate.Acceptances = f.acceptancesFor(t, certificate, f.parties)

	return certificate
}

// chain is the node's chain of the vault by hash while the version the
// account is made under is its current final version: the hashes of the
// lineage.
func (f *layoutTwo) chain() []string {
	links := make([]string, 0, len(f.lineage))
	for _, entry := range f.lineage {
		links = append(links, entry.Manifest.Hash())
	}

	return links
}

// laterChain is the node's chain after a later version of the vault became
// final. Only the later version's hash is read when a lineage is placed
// against a chain, so it is a manifest that follows the account's version
// and nothing more.
func (f *layoutTwo) laterChain() []string {
	later := f.vault
	later.Sequence++
	later.PreviousVaultHash = f.vault.Hash()
	later.Change = artifacts.ChangeReplacement
	later.CreatedAtUnixMs++

	return append(f.chain(), later.Hash())
}

// local is what this signer holds about the second-layout account: the
// first-layout local half, the seat and the attestation it stored, and its
// chain of the vault.
func (f *layoutTwo) local() artifact.Local {
	local := f.certFixture.local()
	own := f.attestations[0]

	local.Seat = own.Seat
	local.KeyAttestation = artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}
	local.Chain = f.chain()

	return local
}

// binding is what a holder without the account matches the second-layout
// certificate to: its account and the node's chain.
func (f *layoutTwo) binding(links []string) artifact.FinalBinding {
	return artifact.FinalBinding{AccountID: ids.AccountID(f.account.AccountID), Chain: links}
}
