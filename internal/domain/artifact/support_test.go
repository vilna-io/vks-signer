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
