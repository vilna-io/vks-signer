// service_test.go mirrors service.go, which declares the Worker, its
// Dependencies and the application-service ports the worker reacts through.
// It carries the shared fixture and the hand-written doubles every case in
// this package composes it from, and NO Test functions of its own: the cases
// live in the test files named for the source files whose behaviour they pin
// (vaults_test.go, ceremonies_test.go, certificates_test.go,
// transactions_test.go, closures_test.go, terminal_test.go, errors_test.go,
// wire_test.go, decision_contract_test.go, and the package-internal
// in-package test and *_live_test.go files).

package announcementresponder_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	dcrsecp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// testChains is the chain set every test worker in this package runs with:
// the families the fixtures' accounts and intents name. It stands in for the
// composition root's ProvideChainSet, and is what keeps certificate check 7
// and the describe step runnable wherever these tests run.
//
//nolint:exhaustive,gochecknoglobals // only EVM and Bitcoin (the formats the fixtures' accounts and intents name), shared by every test worker in this package.
var testChains = chain.Set{
	protocol.FamilyEVM:     evm.Family{},
	protocol.FamilyBitcoin: bitcoin.Family{},
}

// terminalRow is one terminal transition a fake service recorded: the state
// and the reason, together, because the pair is what decides whether the Hub
// may mint a replacement.
type terminalRow struct {
	state account.AttemptState
	code  string
}

// testNow is the instant every fixture in this package is dated from. It is
// fixed so a window is a decision rather than a race.
func testNow() time.Time { return time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC) }

const activationNonceLen = 32

// The network every transaction fixture in this package is for, in both the
// forms an intent carries it: the CAIP-2 label the manager is shown and the
// numeric chain id the digest commits to. They are written as one pair so a
// fixture cannot drift into the very disagreement these tests exist to refuse.
const (
	fixtureCAIP2   = "eip155:11155111"
	fixtureChainID = uint64(11155111)
)

// fixture is one vault, one account inside it and its own real key material,
// so a manifest, a challenge, a certificate and an intent all describe ONE
// account.
type fixture struct {
	vaultID       uuid.UUID
	accountID     uuid.UUID
	signerID      ids.SignerID
	roster        []ids.SignerID
	vaultManifest artifacts.VaultManifest
	accountM      artifacts.AccountManifest
	addressFormat protocol.AddressFormat
	suite         protocol.Suite

	// The participants' real identity keys and the account's real secp256k1
	// key. A certificate is self-verifying, so a fixture that stands up to
	// AccountCertificate.Verify has to carry signatures that actually verify.
	identities map[ids.SignerID]identity.PrivateKey
	publics    map[ids.SignerID]identity.PublicKey
	// root is the first version with every participant's acceptance, set
	// when the vault's first version names seats (namingSeats).
	root       *artifacts.LineageEntry
	accountKey *dcrsecp256k1.PrivateKey
	publicKey  []byte
	address    string

	// A REAL EVM payload, for the network f.intent()'s own CAIP-2 label
	// names. It is encoded once here rather than written as a literal
	// because the receive path decodes it: the two chain ids have to
	// agree, and a fixture that carried arbitrary bytes would be refused at
	// the ingress by every test in this package.
	intentPayload []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	roster := []ids.SignerID{
		ids.SignerID(uuid.MustParse("11111111-1111-4111-8111-111111111111")),
		ids.SignerID(uuid.MustParse("22222222-2222-4222-8222-222222222222")),
		ids.SignerID(uuid.MustParse("33333333-3333-4333-8333-333333333333")),
	}

	vaultID := uuid.MustParse("44444444-4444-4444-8444-444444444444")
	accountID := uuid.MustParse("77777777-7777-4777-8777-777777777777")

	identities := make(map[ids.SignerID]identity.PrivateKey, len(roster))
	publics := make(map[ids.SignerID]identity.PublicKey, len(roster))
	participants := make([]artifacts.Participant, len(roster))

	for index, id := range roster {
		public, private, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		identities[id] = private
		publics[id] = public

		participants[index] = artifacts.Participant{
			SignerID:                 id.UUID(),
			IdentityKeyFingerprint:   public.Fingerprint(),
			EncryptionKeyFingerprint: fingerprint(byte(index) + 0x40),
		}
	}

	rule := accessrule.Rule{
		Required:  []accessrule.SignerID{roster[0].UUID()},
		Optional:  []accessrule.SignerID{roster[1].UUID(), roster[2].UUID()},
		Threshold: 1,
	}

	vaultManifest := artifacts.VaultManifest{
		Version:         artifacts.VaultManifestVersion1,
		VaultID:         vaultID,
		Participants:    participants,
		AccessRule:      rule,
		CreatedAtUnixMs: testNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: testNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, vaultManifest.Validate(), "the shared fixture vault manifest must be valid")

	// A real account key: the certificate's activation signatures are
	// verified against this very point by check 13.
	accountKey, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	publicKey := accountKey.PubKey().SerializeUncompressed()

	accountManifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID,
		VaultHash:     vaultManifest.Hash(),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: testNow().Add(-time.Hour).UnixMilli(),
		ExpiresAtUnixMs: testNow().Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, accountManifest.Validate(), "the shared fixture account manifest must be valid")

	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, publicKey)
	require.NoError(t, err)

	family, familyErr := testChains.ForFormat(chainAccount.Format)
	require.NoError(t, familyErr, "the EVM family must be in the set the test workers run with")

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: fixtureChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		To:    "0x000000000000000000000000000000000000dEaD",
		Value: "10000000000000000",
	})
	require.NoError(t, err)

	return &fixture{
		vaultID: vaultID, accountID: accountID, signerID: roster[0], roster: roster,
		vaultManifest: vaultManifest, accountM: accountManifest,
		addressFormat: protocol.AddressFormatEVM, suite: protocol.SuiteCBMPCEcdsaMPACv1,
		identities: identities, publics: publics, accountKey: accountKey,
		publicKey: publicKey, address: address,
		intentPayload: payload,
	}
}

func fingerprint(seed byte) identity.Fingerprint {
	return identity.Fingerprint("sha256:" + hexOf(bytes.Repeat([]byte{seed}, 32)))
}

func hexOf(raw []byte) string {
	const digits = "0123456789abcdef"

	out := make([]byte, 0, len(raw)*2)
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}

	return string(out)
}

// withAccessRule gives the fixture vault a different access structure and
// repairs the manifest's own hash-dependent fields, so what comes out is a
// manifest artifacts.VaultManifest.Validate still accepts.
func (f *fixture) withAccessRule(t *testing.T, rule accessrule.Rule) {
	t.Helper()

	f.vaultManifest.AccessRule = rule
	require.NoError(t, f.vaultManifest.Validate(), "vks-core does not accept the rewritten manifest")

	f.accountM.VaultHash = f.vaultManifest.Hash()
	require.NoError(t, f.accountM.Validate())
}

// namingSeats gives the fixture vault a first version in the second
// manifest layout: a seat for every participant, the rule's lists in the
// order the layout requires and every participant's acceptance, which the
// vault row keeps as its root entry. The account manifest follows it.
func (f *fixture) namingSeats(t *testing.T) {
	t.Helper()

	manifest := f.vaultManifest
	manifest.Version = artifacts.VaultManifestVersion2
	manifest.Change = artifacts.ChangeCreated
	manifest.AccessRule = manifest.AccessRule.Canonicalize()
	manifest.Participants = slices.Clone(manifest.Participants)

	for index := range manifest.Participants {
		manifest.Participants[index].Seat = artifacts.NewSeat(uuid.New())
	}

	require.NoError(t, manifest.Validate())

	root := artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}

	for _, id := range f.roster {
		acceptance, err := artifacts.NewVaultAcceptance(f.identities[id], manifest.Hash(), id.UUID(),
			artifacts.DecisionAccepted, testNow().UnixMilli())
		require.NoError(t, err)

		root.Acceptances = append(root.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: f.publics[id]})
	}

	require.NoError(t, artifacts.VerifyLineage([]artifacts.LineageEntry{root}))

	f.vaultManifest = manifest
	f.root = &root
	f.accountM.VaultHash = manifest.Hash()
	require.NoError(t, f.accountM.Validate())
}

func (f *fixture) vaultRow(state vault.State) *vault.Vault {
	return &vault.Vault{
		RootEntry:  f.root,
		VaultID:    ids.VaultID(f.vaultID),
		State:      state,
		VaultHash:  f.vaultManifest.Hash(),
		Manifest:   f.vaultManifest,
		ReceivedAt: testNow().Add(-time.Hour),
		ExpiresAt:  time.UnixMilli(f.vaultManifest.ExpiresAtUnixMs).UTC(),
		CreatedAt:  testNow().Add(-time.Hour),
		UpdatedAt:  testNow().Add(-time.Hour),
	}
}

// storedVaultAcceptance is a stored manager decision with bytes nothing
// recomputes.
func storedVaultAcceptance(canonicalBytes, signature []byte) *vault.StoredAcceptance {
	stored := artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}.Encode()

	return &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: stored,
		ArtifactHash:  artifact.Hash(stored),
		DecidedAt:     testNow(),
	}
}

func (f *fixture) vaultControl() pairing.Control {
	return pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: f.vaultManifest.Canonical()}
}

func (f *fixture) accountManifestControl(attemptID ids.AttemptID) pairing.Control {
	return pairing.Control{
		Class:          pairing.ControlAccountManifest,
		Canonical:      f.accountM.Canonical(),
		AccountID:      ids.AccountID(f.accountID),
		AttemptID:      attemptID,
		KeyEpoch:       0,
		StartsAtUnixMs: testNow().UnixMilli(),
		DeadlineUnixMs: testNow().Add(30 * time.Minute).UnixMilli(),
	}
}

// accountRow is the account this signer holds, in the named state. A
// provisioning row carries no public projection yet; activeAccountRow below
// is the one that does.
func (f *fixture) accountRow(state account.State) *account.Account {
	return &account.Account{
		AccountID:           ids.AccountID(f.accountID),
		VaultID:             ids.VaultID(f.vaultID),
		AddressFormat:       f.addressFormat,
		Family:              protocol.FamilyEVM,
		Suite:               f.suite,
		KeyEpoch:            0,
		State:               state,
		Manifest:            f.accountM,
		AccountManifestHash: account.ManifestHash(f.accountM),
		CreatedAt:           testNow(),
		UpdatedAt:           testNow(),
	}
}

// activeAccountRow is the account after its certificate activated it: the
// public key and address this signer's own DKG produced, published.
func (f *fixture) activeAccountRow(certificateHash string) *account.Account {
	row := f.accountRow(account.StateActive)
	row.PublicKey = f.publicKey
	address := f.address
	row.Address = null.From(address)
	hash := certificateHash
	row.ActiveCertificateHash = null.From(hash)

	return row
}

func (f *fixture) epochRow() *account.Epoch {
	return &account.Epoch{
		AccountID: ids.AccountID(f.accountID),
		KeyEpoch:  0,
		State:     account.EpochStatePreparing,
		CreatedAt: testNow(),
		UpdatedAt: testNow(),
	}
}

func (f *fixture) attemptRow(
	attemptID ids.AttemptID,
	kind account.AttemptKind,
	state account.AttemptState,
) *account.Attempt {
	return &account.Attempt{
		AttemptID:    attemptID,
		AccountID:    ids.AccountID(f.accountID),
		KeyEpoch:     0,
		Kind:         kind,
		State:        state,
		RequestBytes: f.accountM.Canonical(),
		RequestHash:  f.accountM.Hash(),
		ExpiresAt:    testNow().Add(30 * time.Minute),
		CreatedAt:    testNow(),
		UpdatedAt:    testNow(),
	}
}

func (f *fixture) challenge(attemptID ids.AttemptID) *artifacts.ActivationChallenge {
	return &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           attemptID.UUID(),
		PublicKey:           f.publicKey,
		Nonce:               bytes.Repeat([]byte{0x2b}, activationNonceLen),
	}
}

func (f *fixture) activationControl(attemptID ids.AttemptID) pairing.Control {
	return f.activationControlFor(f.challenge(attemptID), attemptID)
}

// activationControlFor is the same control, over a challenge the caller
// built directly -- how a test puts a bent challenge on the wire without
// touching anything else about the announcement.
func (f *fixture) activationControlFor(
	challenge *artifacts.ActivationChallenge, attemptID ids.AttemptID,
) pairing.Control {
	return pairing.Control{
		Class:           pairing.ControlActivationRequest,
		Canonical:       challenge.Canonical(),
		AttemptID:       attemptID,
		QuorumSignerIDs: []ids.SignerID{f.roster[0], f.roster[1]},
		DeadlineUnixMs:  testNow().Add(30 * time.Minute).UnixMilli(),
	}
}

func (f *fixture) intent() *artifacts.TransactionIntent {
	return &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.MustParse("88888888-8888-4888-8888-888888888888"),
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		ChainGID:            fixtureCAIP2,
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             f.intentPayload,
		CreatedAtUnixMs:     testNow().Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}
}

// evmIntent is f.intent() carrying a REAL EVM payload for payloadChainID,
// wrapped in the CAIP-2 label caip2. The two are separate parameters because
// a hostile Hub is exactly the party that can make them disagree.
func (f *fixture) evmIntent(t *testing.T, caip2 string, payloadChainID uint64) *artifacts.TransactionIntent {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: payloadChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		To:    "0x000000000000000000000000000000000000dEaD",
		Value: "10000000000000000",
	})
	require.NoError(t, err)

	intent := f.intent()
	intent.ChainGID = caip2
	intent.Payload = payload

	require.NoError(t, intent.Validate(),
		"the intent is structurally valid; only the two chain ids are free to disagree")

	return intent
}

func (f *fixture) decisionControl() pairing.Control {
	return f.decisionControlFor(f.intent())
}

func (*fixture) decisionControlFor(intent *artifacts.TransactionIntent) pairing.Control {
	return pairing.Control{
		Class:     pairing.ControlTransactionDecision,
		Canonical: intent.Canonical(),
	}
}

func (f *fixture) signingControl(attemptID ids.AttemptID) pairing.Control {
	return pairing.Control{
		Class:           pairing.ControlSigningAttempt,
		Canonical:       f.intent().Canonical(),
		AttemptID:       attemptID,
		QuorumSignerIDs: []ids.SignerID{f.roster[0], f.roster[1]},
		DeadlineUnixMs:  testNow().Add(30 * time.Minute).UnixMilli(),
	}
}

func (f *fixture) transactionRow(state transactiondomain.State) *transactiondomain.Transaction {
	intent := f.intent()

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intent.IntentID),
		AccountID:   ids.AccountID(f.accountID),
		KeyEpoch:    0,
		Kind:        intent.Kind,
		ChainGID:    intent.ChainGID,
		State:       state,
		IntentBytes: intent.Canonical(),
		IntentHash:  intent.Hash(),
		ReceivedAt:  testNow().Add(-time.Minute),
		ExpiresAt:   testNow().Add(time.Hour),
		CreatedAt:   testNow().Add(-time.Minute),
		UpdatedAt:   testNow().Add(-time.Minute),
	}
}

// ---------------------------------------------------------------------------
// A certificate that stands up to AccountCertificate.Verify.
//
// Every signature below is a real one: the DKG attestations under each
// participant's identity key, the activation self-test signature under the
// account's own secp256k1 key, and each acceptance under its signer's
// identity key. A fixture whose signatures did not verify would make every
// certificate test pass for the wrong reason -- the first failing check would
// be a signature rather than the property the test names.
// ---------------------------------------------------------------------------

func (*fixture) dkgAttemptID() uuid.UUID {
	return uuid.MustParse("99999999-9999-4999-8999-999999999999")
}

// dkgAttestation is this signer's OWN signed DKG result, exactly as
// mpcattempt.Execution.RunDKG would have produced it and exactly as this
// package's certificate handler reads it back from an attempt's response
// bytes.
func (f *fixture) dkgAttestation(t *testing.T) *artifacts.DKGAttestation {
	t.Helper()

	attestation, err := artifacts.NewDKGAttestation(f.identities[f.signerID], artifacts.DKGAttestation{
		Version:             artifacts.DKGAttestationVersion,
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           f.dkgAttemptID(),
		PublicKey:           f.publicKey,
		Address:             f.address,
		SignerID:            f.signerID.UUID(),
		CreatedAtUnixMs:     testNow().UnixMilli(),
	})
	require.NoError(t, err)

	return attestation
}

// keyAttestation is this signer's OWN signed key attestation for attempt, as
// mpcattempt.Execution.RunDKG produces it: the seat this signer holds in the
// fixture's version, the dkg origin and a well-formed own public share.
func (f *fixture) keyAttestation(t *testing.T, attempt ids.AttemptID) artifact.Signed {
	t.Helper()

	seat, seated := f.vaultManifest.SeatOf(f.signerID.UUID())
	require.True(t, seated)

	share, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	attestation, err := artifacts.NewKeyAttestation(f.identities[f.signerID], artifacts.KeyAttestation{
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           attempt.UUID(),
		PublicKey:           f.publicKey,
		Address:             f.address,
		SignerID:            f.signerID.UUID(),
		Seat:                seat,
		OwnPublicShare:      share.PubKey().SerializeCompressed(),
		Origin:              artifacts.KeyOriginDKG,
		CreatedAtUnixMs:     testNow().UnixMilli(),
	})
	require.NoError(t, err)

	return artifact.Signed{Canonical: attestation.Canonical(), IdentitySignature: attestation.IdentitySignature}
}

// keyAttemptRow is the succeeded key generation attempt of this signer whose
// stored answer is its key attestation.
func (f *fixture) keyAttemptRow(t *testing.T) (*account.Attempt, artifact.Signed) {
	t.Helper()

	attempt := ids.AttemptID(f.dkgAttemptID())
	attestation := f.keyAttestation(t, attempt)

	row := f.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	row.ResponseBytes = artifact.SignedResponse(attestation).Encode()
	row.ResponseHash = null.From(artifact.Hash(row.ResponseBytes))

	return row, attestation
}

// dkgAttemptRow is the succeeded DKG attempt this signer holds, its response
// bytes exactly what the certificate handler decodes to build the local half
// of a certificate check.
func (f *fixture) dkgAttemptRow(t *testing.T) *account.Attempt {
	t.Helper()

	attestation := f.dkgAttestation(t)
	response := artifact.Response{Canonical: attestation.Canonical(), IdentitySignature: attestation.IdentitySignature}

	row := f.attemptRow(ids.AttemptID(f.dkgAttemptID()), account.AttemptKindDKG, account.AttemptStateSucceeded)
	row.ResponseBytes = response.Encode()
	hash := artifact.Hash(row.ResponseBytes)
	row.ResponseHash = null.From(hash)

	return row
}

// certificate builds a complete, self-verifying certificate over the
// fixture's own account.
func (f *fixture) certificate(t *testing.T) *artifacts.AccountCertificate {
	t.Helper()

	attestations := make([]*artifacts.DKGAttestation, 0, len(f.roster))

	for _, id := range f.roster {
		attestation, err := artifacts.NewDKGAttestation(f.identities[id], artifacts.DKGAttestation{
			Version:             artifacts.DKGAttestationVersion,
			AccountID:           f.accountID,
			AccountManifestHash: f.accountM.Hash(),
			KeyEpoch:            0,
			AttemptID:           f.dkgAttemptID(),
			PublicKey:           f.publicKey,
			Address:             f.address,
			SignerID:            id.UUID(),
			CreatedAtUnixMs:     testNow().UnixMilli(),
		})
		require.NoError(t, err)

		attestations = append(attestations, attestation)
	}

	quorums, err := f.vaultManifest.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	tests := make([]*artifacts.ActivationTest, 0, len(quorums))

	for index, quorum := range quorums {
		tests = append(tests, f.activationTest(t, index, quorum))
	}

	return &artifacts.AccountCertificate{
		Version:             artifacts.AccountCertificateVersion1,
		AccountID:           f.accountID,
		VaultManifest:       f.vaultManifest,
		VaultHash:           f.vaultManifest.Hash(),
		AccountManifest:     f.accountM,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		DKGAttemptID:        f.dkgAttemptID(),
		PublicKey:           f.publicKey,
		Address:             f.address,
		DKGAttestations:     attestations,
		ActivationTests:     tests,
		Acceptances:         nil,
		CreatedAtUnixMs:     testNow().UnixMilli(),
	}
}

// certificateV2 is the certificate of the fixture's account in the second
// layout: own, the attestation this signer stored, for its own seat, a key
// attestation of every other participant with an own public share of its
// own, and the lineage of the vault's first version.
func (f *fixture) certificateV2(t *testing.T, own artifact.Signed) *artifacts.AccountCertificate {
	t.Helper()

	certificate := f.certificate(t)
	certificate.Version = artifacts.AccountCertificateVersion2
	certificate.DKGAttestations = nil
	certificate.PreviousCertificateHash = ""
	certificate.Lineage = []artifacts.LineageEntry{{Manifest: f.vaultManifest, Acceptances: nil}}

	if f.root != nil {
		certificate.Lineage = []artifacts.LineageEntry{*f.root}
	}

	for _, id := range f.roster {
		if id == f.signerID {
			attestation, err := artifacts.DecodeKeyAttestation(own.Canonical)
			require.NoError(t, err)

			attestation.IdentitySignature = own.IdentitySignature
			certificate.KeyAttestations = append(certificate.KeyAttestations, attestation)

			continue
		}

		certificate.KeyAttestations = append(certificate.KeyAttestations, f.keyAttestationOf(t, id))
	}

	return certificate
}

// keyAttestationOf is participant id's attestation of the fixture's key,
// with an own public share of a key made for it here.
func (f *fixture) keyAttestationOf(t *testing.T, id ids.SignerID) *artifacts.KeyAttestation {
	t.Helper()

	seat, seated := f.vaultManifest.SeatOf(id.UUID())
	require.True(t, seated)

	share, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	attestation, err := artifacts.NewKeyAttestation(f.identities[id], artifacts.KeyAttestation{
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           f.dkgAttemptID(),
		PublicKey:           f.publicKey,
		Address:             f.address,
		SignerID:            id.UUID(),
		Seat:                seat,
		OwnPublicShare:      share.PubKey().SerializeCompressed(),
		Origin:              artifacts.KeyOriginDKG,
		CreatedAtUnixMs:     testNow().UnixMilli(),
	})
	require.NoError(t, err)

	return attestation
}

func (f *fixture) activationTest(t *testing.T, index int, quorum []uuid.UUID) *artifacts.ActivationTest {
	t.Helper()

	activationAttempt := uuid.MustParse(fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", index))

	challenge := &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           f.accountID,
		AccountManifestHash: f.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           activationAttempt,
		PublicKey:           f.publicKey,
		Nonce:               bytes.Repeat([]byte{byte(0x10 + index)}, activationNonceLen),
	}

	digest := challenge.Digest()
	signature := dcrecdsa.Sign(f.accountKey, digest[:]).Serialize()

	attestations := make([]*artifacts.ActivationAttestation, 0, len(quorum))

	for _, member := range quorum {
		signerID := ids.SignerID(member)

		attestation, err := artifacts.NewActivationAttestation(
			f.identities[signerID], artifacts.ActivationAttestation{
				Version:             artifacts.ActivationAttestationVersion,
				SignerID:            member,
				AccountID:           f.accountID,
				AccountManifestHash: f.accountM.Hash(),
				KeyEpoch:            0,
				AttemptID:           activationAttempt,
				ChallengeHash:       challenge.Hash(),
				QuorumSignerIDs:     quorum,
				CreatedAtUnixMs:     testNow().UnixMilli(),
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

// acceptancesFor signs one certificate acceptance per named signer, exactly
// as each of them would.
func (f *fixture) acceptancesFor(
	t *testing.T,
	certificate *artifacts.AccountCertificate,
	signers []ids.SignerID,
) []pairing.SignedArtifact {
	t.Helper()

	out := make([]pairing.SignedArtifact, 0, len(signers))

	for _, id := range signers {
		acceptance, err := artifacts.NewCertificateAcceptance(
			f.identities[id], artifacts.CertificateAcceptance{
				Version:             artifacts.CertificateAcceptanceVersion,
				SignerID:            id.UUID(),
				AccountID:           f.accountID,
				AccountManifestHash: f.accountM.Hash(),
				KeyEpoch:            0,
				CertificateHash:     certificate.Hash(),
				CreatedAtUnixMs:     testNow().UnixMilli(),
			})
		require.NoError(t, err)

		out = append(out, pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		})
	}

	return out
}

func (*fixture) certificateControl(
	certificate *artifacts.AccountCertificate,
	acceptances []pairing.SignedArtifact,
) pairing.Control {
	return pairing.Control{
		Class:       pairing.ControlAccountCertificate,
		Canonical:   certificate.Canonical(),
		Acceptances: acceptances,
	}
}

// ---------------------------------------------------------------------------
// The application-service doubles. The single-method ports keep hand stubs;
// the three multimethod ports whose hand doubles became
// mini-frameworks — Ceremonies, Transactions, AttemptExecution — are served by
// the generated mocks (mocks_test.go), armed through the harness helpers
// below. Each helper arms exactly one call: .Once() on every expectation, a
// channel hand-off for every argument a test asserts on.
// ---------------------------------------------------------------------------

// stubAdmissions is the single-method Admissions port: the whole local
// commitment of one account-manifest announcement — the account, its first
// epoch and the Hub-minted attempt over them — recorded the way the tests read
// it. Start runs synchronously on the test's own goroutine, so the fields are
// plain: a test sets the knobs before the announcement and reads the recorded
// calls after it, with no lock anywhere.
type stubAdmissions struct {
	started []workersannouncementresponder.Foundation
	adopted []workersannouncementresponder.Adoption

	attempt  *account.Attempt
	startErr error

	// Consult the domain's remint rules against this shared attempt so tests can
	// observe whether a live sibling prevents replacement.
	blockedBy *account.Attempt
}

func (s *stubAdmissions) Start(
	_ context.Context,
	foundation workersannouncementresponder.Foundation,
	adoption workersannouncementresponder.Adoption,
) (*account.Attempt, error) {
	s.started = append(s.started, foundation)
	s.adopted = append(s.adopted, adoption)

	// blockedBy stands for the OTHER attempts of this account epoch
	// (accountservice's own SelectOthersForKind, adoption.go), never the
	// one this very call is re-admitting: a re-announcement of blockedBy's
	// own id is what settle/settleLive exist to answer, not a sibling
	// conflict.
	if s.blockedBy != nil && s.blockedBy.AttemptID != adoption.AttemptID {
		if !s.blockedBy.State.Terminal() {
			return nil, werr.Wrapf(
				errors.Join(account.ErrAttemptStillLive, account.ErrAttemptNotRemintable),
				"attempt %s is still live for this account epoch",
				s.blockedBy.AttemptID,
			)
		}

		if adoption.Kind == account.AttemptKindDKG && !s.blockedBy.Remintable() {
			return nil, werr.Wrapf(
				account.ErrAttemptNotRemintable,
				"attempt %s ended in a state this account epoch cannot replace",
				s.blockedBy.AttemptID,
			)
		}
	}

	if s.startErr != nil {
		return nil, s.startErr
	}

	return s.attempt, nil
}

type fakeVaults struct {
	mu sync.Mutex

	announced []artifacts.VaultManifest
	value     *vault.Vault
	err       error
}

func (f *fakeVaults) Announce(_ context.Context, manifest artifacts.VaultManifest) (*vault.Vault, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.announced = append(f.announced, manifest)

	if f.err != nil {
		return nil, f.err
	}

	return f.value, nil
}

// fakeVersions records what reaches the later-version path and answers with
// a canned outcome.
type fakeVersions struct {
	mu sync.Mutex

	invited   []artifacts.VaultManifest
	lineages  [][]artifacts.LineageEntry
	decisions [][]artifact.Signed
	notices   []pairing.VaultNotice
	vaultIDs  []ids.VaultID
	handled   vault.Handled
	err       error
}

func (f *fakeVersions) Invited(_ context.Context, manifest artifacts.VaultManifest) (vault.Handled, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.invited = append(f.invited, manifest)

	return f.handled, f.err
}

func (f *fakeVersions) Lineage(
	_ context.Context, vaultID ids.VaultID, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.vaultIDs = append(f.vaultIDs, vaultID)
	f.lineages = append(f.lineages, entries)

	return f.handled, f.err
}

func (f *fakeVersions) Notice(_ context.Context, notice pairing.VaultNotice) (vault.Handled, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.notices = append(f.notices, notice)

	return f.handled, f.err
}

func (f *fakeVersions) OwnDecisions(
	_ context.Context, vaultID ids.VaultID, decisions []artifact.Signed,
) (vault.Handled, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.vaultIDs = append(f.vaultIDs, vaultID)
	f.decisions = append(f.decisions, decisions)

	return f.handled, f.err
}

// fakeAcceptedVaults resolves vault versions by hash: byHash holds vault rows,
// read as their first version, and later the later versions the node stored.
type fakeAcceptedVaults struct {
	mu     sync.Mutex
	byHash map[string]*vault.Vault
	later  map[string]vault.Version
	// chain, when set, is the chain of every vault, whatever byHash and
	// later hold.
	chain []vault.Version
	err   error
}

func (f *fakeAcceptedVaults) VersionByHash(_ context.Context, hash string) (vault.Version, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var none vault.Version

	if f.err != nil {
		return none, false, f.err
	}

	if later, ok := f.later[hash]; ok {
		return later, true, nil
	}

	row := f.byHash[hash]
	if row == nil {
		return none, false, nil
	}

	zero, _ := vault.VersionZero(row)

	return zero, true, nil
}

// Chain is the chain of the vault with vaultID: its first version, read
// from a row of byHash on the node's chain, then every later final version,
// by sequence.
func (f *fakeAcceptedVaults) Chain(_ context.Context, vaultID ids.VaultID) ([]vault.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	if f.chain != nil {
		return slices.Clone(f.chain), nil
	}

	var links []vault.Version

	for _, row := range f.byHash {
		zero, onChain := vault.VersionZero(row)
		if row.VaultID == vaultID && onChain {
			links = append(links, zero)
		}
	}

	if len(links) != 1 {
		return nil, nil
	}

	for _, later := range f.later {
		if later.VaultID == vaultID && later.Status == vault.VersionStatusFinal {
			links = append(links, later)
		}
	}

	slices.SortFunc(links, func(a, b vault.Version) int { return cmp.Compare(a.Sequence, b.Sequence) })

	return links, nil
}

// fakeAccounts is the account PROJECTION only. Admission is not here and
// cannot be: the account, its first epoch and the Hub's attempt over them are
// one transaction, and stubAdmissions.Start is the double for the whole of it.
type fakeAccounts struct {
	mu sync.Mutex

	value  *account.Account
	getErr error
}

func (f *fakeAccounts) Account(_ context.Context, _ ids.AccountID) (*account.Account, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.getErr != nil {
		return nil, false, f.getErr
	}

	return f.value, f.value != nil, nil
}

// fakeEvidence records every append-only chain entry a test can assert on,
// with the subject the worker named it under.
type fakeEvidence struct {
	mu       sync.Mutex
	recorded []audit.EventType
	subjects []audit.Subject
	// Preserve hashes to verify that audit evidence uses trusted local bindings.
	hashes []string
	err    error
}

func (f *fakeEvidence) Record(
	_ context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string, _ time.Time,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.recorded = append(f.recorded, eventType)
	f.subjects = append(f.subjects, subject)
	f.hashes = append(f.hashes, payloadHash)

	return f.err
}

// fakeCloser is the Hub-statement half: what Close was told about the account
// a closure names, and the outcome it answers with.
type fakeCloser struct {
	mu sync.Mutex

	calls []closureCall

	outcome workersannouncementresponder.ClosureOutcome
	err     error
}

// closureCall is one Close request: the three values the frame carried, kept
// together because the assertion is that ALL THREE reached the service whole.
type closureCall struct {
	accountID    ids.AccountID
	manifestHash string
	reason       string
}

func (f *fakeCloser) Close(
	_ context.Context, accountID ids.AccountID, manifestHash, reason string,
) (workersannouncementresponder.Closure, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, closureCall{accountID: accountID, manifestHash: manifestHash, reason: reason})

	if f.err != nil {
		return workersannouncementresponder.Closure{}, f.err
	}

	return workersannouncementresponder.Closure{Outcome: f.outcome}, nil
}

// fakeEnvelopes backs Relay's Envelopes port with a deterministic, in-memory
// seal/open pair: no HPKE, no signature, just enough to exercise the relay
// plane's own bookkeeping over a "sealed" envelope that is really the
// plaintext wrapped once.
type fakeEnvelopes struct{}

func (fakeEnvelopes) SealEnvelope(
	_ context.Context, header envelope.Header, _ envelope.EncryptionPublicKey, plaintext []byte,
) (*envelope.Envelope, error) {
	return &envelope.Envelope{
		Header: header, Encapsulation: []byte("encap"), Ciphertext: plaintext, SenderSignature: []byte("sig"),
	}, nil
}

func (fakeEnvelopes) OpenEnvelope(
	_ context.Context, value *envelope.Envelope, _ identity.PublicKey,
) ([]byte, error) {
	return value.Ciphertext, nil
}

func newWorker(deps workersannouncementresponder.Dependencies) *workersannouncementresponder.Worker {
	if deps.Now == nil {
		deps.Now = testNow
	}

	return workersannouncementresponder.New(deps)
}

// laterVersion is version 1 of the fixture vault in a status: the same
// holders in their seats, so the account checks read it as they read the
// first version.
func (f *fixture) laterVersion(t *testing.T, status vault.VersionStatus) vault.Version {
	t.Helper()

	manifest := f.vaultManifest
	manifest.Version = artifacts.VaultManifestVersion2
	manifest.Sequence = 1
	manifest.PreviousVaultHash = f.vaultManifest.Hash()
	manifest.Change = artifacts.ChangeReplacement
	manifest.Participants = slices.Clone(f.vaultManifest.Participants)

	// A successor keeps the seats of the version it follows: a first version
	// of the first layout derives each holder's seat from its signer id, and
	// one that names seats keeps them.
	for i := range manifest.Participants {
		if manifest.Participants[i].Seat == "" {
			manifest.Participants[i].Seat = artifacts.PartyName(manifest.Participants[i].SignerID)
		}
	}

	require.NoError(t, manifest.Validate())

	return vault.Version{
		VaultID: ids.VaultID(f.vaultID), VaultHash: manifest.Hash(), Sequence: 1,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: testNow(), StatusAt: testNow(),
	}
}

// ---------------------------------------------------------------------------
// harness wires one Worker over the fakes above, and the three helpers below
// it are how every test in this package reads its answer.
// ---------------------------------------------------------------------------

type harness struct {
	vaults         *fakeVaults
	versions       *fakeVersions
	acceptedVaults *fakeAcceptedVaults
	accounts       *fakeAccounts
	admissions     *stubAdmissions
	ceremonies     *workersannouncementresponder.MockCeremonies
	transactions   *workersannouncementresponder.MockTransactions
	evidence       *fakeEvidence
	execution      *workersannouncementresponder.MockAttemptExecution
	closer         *fakeCloser
	histories      *fakeHistories
	transfers      *fakeTransfers
	switches       *fakeSwitches
	trySelfTests   *workersannouncementresponder.MockTrySelfTests
	relay          *workersannouncementresponder.Relay
	worker         *workersannouncementresponder.Worker
	now            func() time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	// new() rather than a composite literal: every field but one is set per
	// test, and the zero value is what each of them starts from.
	h := &harness{
		vaults:         new(fakeVaults),
		versions:       new(fakeVersions),
		acceptedVaults: new(fakeAcceptedVaults),
		accounts:       new(fakeAccounts),
		admissions:     new(stubAdmissions),
		ceremonies:     workersannouncementresponder.NewMockCeremonies(t),
		transactions:   workersannouncementresponder.NewMockTransactions(t),
		evidence:       new(fakeEvidence),
		execution:      workersannouncementresponder.NewMockAttemptExecution(t),
		closer:         new(fakeCloser),
		histories:      new(fakeHistories),
		transfers:      new(fakeTransfers),
		switches:       new(fakeSwitches),
		trySelfTests:   workersannouncementresponder.NewMockTrySelfTests(t),
		relay:          nil,
		worker:         nil,
		now:            testNow,
	}
	h.acceptedVaults.byHash = map[string]*vault.Vault{}

	h.relay = workersannouncementresponder.NewRelay(fakeEnvelopes{}, h.ceremonies, testNow)
	h.worker = newWorker(h.dependencies(false))

	return h
}

// newRestoreHarness is newHarness for a build that announces share restore.
func newRestoreHarness(t *testing.T) *harness {
	t.Helper()

	h := newHarness(t)
	h.worker = newWorker(h.dependencies(true))

	return h
}

// dependencies are the harness's doubles as the worker's dependencies.
func (h *harness) dependencies(restoreAnnounced bool) workersannouncementresponder.Dependencies {
	return workersannouncementresponder.Dependencies{
		Vaults:           h.vaults,
		Versions:         h.versions,
		AcceptedVaults:   h.acceptedVaults,
		Accounts:         h.accounts,
		Admissions:       h.admissions,
		Ceremonies:       h.ceremonies,
		Transactions:     h.transactions,
		Evidence:         h.evidence,
		Execution:        h.execution,
		Closer:           h.closer,
		Histories:        h.histories,
		Transfers:        h.transfers,
		Switches:         h.switches,
		TrySelfTests:     h.trySelfTests,
		Relay:            h.relay,
		Chains:           testChains,
		Now:              h.now,
		RestoreAnnounced: workersannouncementresponder.RestoreAnnouncement(restoreAnnounced),
	}
}

// Mock helpers expect one call and return captured arguments through channels
// to avoid racing worker goroutines. Leaving a call unarmed makes it fail as
// unexpected.

// recordWait is how long a test waits for a recorded call the worker was
// expected to make. Announce runs synchronously, so anything armed and reached
// has already happened by the time the announcement returns; the window
// exists so a call that never came fails the test instead of hanging it.
const recordWait = 2 * time.Second

// adopt arms one Adopt call, answering with the canned attempt or error.
func (h *harness) adopt(t *testing.T, attempt *account.Attempt, err error) {
	t.Helper()

	h.ceremonies.EXPECT().Adopt(mock.Anything, mock.Anything).Return(attempt, err).Once()
}

// begin arms one Begin call.
func (h *harness) begin(t *testing.T) <-chan ids.AttemptID {
	t.Helper()

	begun := make(chan ids.AttemptID, 1)
	h.ceremonies.EXPECT().Begin(mock.Anything, mock.Anything).
		Run(func(_ context.Context, attemptID ids.AttemptID) { begun <- attemptID }).
		Return(nil).Once()

	return begun
}

// succeed arms one Succeed call, answering with the canned attempt or error.
func (h *harness) succeed(
	t *testing.T, attempt *account.Attempt, err error,
) <-chan workersannouncementresponder.Outcome {
	t.Helper()

	succeeded := make(chan workersannouncementresponder.Outcome, 1)
	h.ceremonies.EXPECT().Succeed(mock.Anything, mock.Anything).
		Run(func(_ context.Context, outcome workersannouncementresponder.Outcome) { succeeded <- outcome }).
		Return(attempt, err).Once()

	return succeeded
}

// fail arms one Fail call and reports whether THIS call recorded the terminal
// transition.
func (h *harness) fail(t *testing.T, recorded bool, err error) <-chan terminalRow {
	t.Helper()

	failed := make(chan terminalRow, 1)
	h.ceremonies.EXPECT().Fail(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, _ ids.AttemptID, state account.AttemptState, code string) {
			failed <- terminalRow{state: state, code: code}
		}).
		Return(recorded, err).Once()

	return failed
}

// epochOf arms one Epoch call, answering with the canned epoch. No caller in
// this suite has ever needed it to answer with an error instead, so it takes
// none (unparam).
func (h *harness) epochOf(t *testing.T, epoch *account.Epoch) {
	t.Helper()

	h.ceremonies.EXPECT().Epoch(mock.Anything, mock.Anything, mock.Anything).
		Return(epoch, true, nil).Once()
}

// acceptCertificate arms one Accept call, answering with the canned
// certificate or error.
func (h *harness) acceptCertificate(
	t *testing.T, certificate *account.Certificate, err error,
) <-chan workersannouncementresponder.CertificateAcceptance {
	t.Helper()

	accepted := make(chan workersannouncementresponder.CertificateAcceptance, 1)
	h.ceremonies.EXPECT().Accept(mock.Anything, mock.Anything).
		Run(func(_ context.Context, certification workersannouncementresponder.CertificateAcceptance) {
			accepted <- certification
		}).
		Return(certificate, err).Once()

	return accepted
}

// activate arms one Activate call.
func (h *harness) activate(t *testing.T, err error) <-chan workersannouncementresponder.Activation {
	t.Helper()

	activated := make(chan workersannouncementresponder.Activation, 1)
	h.ceremonies.EXPECT().Activate(mock.Anything, mock.Anything).
		Run(func(_ context.Context, activation workersannouncementresponder.Activation) { activated <- activation }).
		Return(err).Once()

	return activated
}

// announceIntent arms one Transactions.Announce call: the candidate the worker
// hands over comes back through the channel, the canned stored row or error is
// what the worker sees committed.
func (h *harness) announceIntent(
	t *testing.T, stored *transactiondomain.Transaction, err error,
) <-chan *transactiondomain.Transaction {
	t.Helper()

	announced := make(chan *transactiondomain.Transaction, 1)
	h.transactions.EXPECT().Announce(mock.Anything, mock.Anything).
		Run(func(_ context.Context, candidate *transactiondomain.Transaction) {
			announced <- candidate
		}).
		Return(stored, err).Once()

	return announced
}

// willGet arms one Transactions.Get call: the stored transaction the signing
// path resolves the announced intent against.
func (h *harness) willGet(t *testing.T, stored *transactiondomain.Transaction) {
	t.Helper()

	h.transactions.EXPECT().Get(mock.Anything, mock.Anything).Return(stored, true, nil).Once()
}

// completeParticipation arms one CompleteParticipation call.
func (h *harness) completeParticipation(
	t *testing.T,
	intentID ids.IntentID,
	attemptID ids.AttemptID,
	err error,
) <-chan ids.AttemptID {
	t.Helper()

	participated := make(chan ids.AttemptID, 1)
	h.transactions.EXPECT().CompleteParticipation(mock.Anything, intentID, attemptID).
		Run(func(_ context.Context, _ ids.IntentID, attemptID ids.AttemptID) { participated <- attemptID }).
		Return(err).Once()

	return participated
}

// adoptSigning arms one AdoptSigning call, answering with the canned attempt
// or error.
func (h *harness) adoptSigning(t *testing.T, attempt *account.Attempt, err error) {
	t.Helper()

	h.transactions.EXPECT().AdoptSigning(mock.Anything, mock.Anything).
		Return(attempt, err).Once()
}

// beginSigning arms one BeginSigning call.
func (h *harness) beginSigning(t *testing.T) <-chan ids.AttemptID {
	t.Helper()

	begun := make(chan ids.AttemptID, 1)
	h.transactions.EXPECT().BeginSigning(mock.Anything, mock.Anything).
		Run(func(_ context.Context, attemptID ids.AttemptID) { begun <- attemptID }).
		Return(nil).Once()

	return begun
}

// completeSigning arms one CompleteSigning call.
func (h *harness) completeSigning(
	t *testing.T, err error,
) <-chan workersannouncementresponder.SigningCompletion {
	t.Helper()

	completed := make(chan workersannouncementresponder.SigningCompletion, 1)
	h.transactions.EXPECT().CompleteSigning(mock.Anything, mock.Anything).
		Run(func(_ context.Context, outcome workersannouncementresponder.SigningCompletion) { completed <- outcome }).
		Return(err).Once()

	return completed
}

// failSigning arms one FailSigning call and reports whether THIS call
// recorded the terminal transition.
func (h *harness) failSigning(t *testing.T, recorded bool, err error) <-chan terminalRow {
	t.Helper()

	failed := make(chan terminalRow, 1)
	h.transactions.EXPECT().FailSigning(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, _ ids.AttemptID, state account.AttemptState, code string) {
			failed <- terminalRow{state: state, code: code}
		}).
		Return(recorded, err).Once()

	return failed
}

// noopRelease supplies a release callback for tests concerned only with its
// invocation. Use an observable callback when release ownership or timing matters.
func noopRelease() {}

// runDKG arms one native DKG run, answering with the canned result or error
// and handing the request it received back over its own channel.
func (h *harness) runDKG(
	t *testing.T, result workersannouncementresponder.DKGResult, err error,
) <-chan workersannouncementresponder.DKGRequest {
	t.Helper()

	return h.runDKGWithRelease(t, result, noopRelease, err)
}

// runDKGWithRelease is runDKG with the release closure under the test's own
// control, for the tests that need to observe WHEN the worker calls it
// rather than merely that the mock was reached.
func (h *harness) runDKGWithRelease(
	t *testing.T, result workersannouncementresponder.DKGResult, release func(), err error,
) <-chan workersannouncementresponder.DKGRequest {
	t.Helper()

	requests := make(chan workersannouncementresponder.DKGRequest, 1)
	h.execution.EXPECT().RunDKG(mock.Anything, mock.Anything).
		Run(func(_ context.Context, request workersannouncementresponder.DKGRequest) {
			requests <- request
		}).
		Return(result, release, err).Once()

	return requests
}

// runActivation arms one native activation self-test.
func (h *harness) runActivation(
	t *testing.T, result workersannouncementresponder.ActivationResult, err error,
) <-chan workersannouncementresponder.ActivationRequest {
	t.Helper()

	requests := make(chan workersannouncementresponder.ActivationRequest, 1)
	h.execution.EXPECT().RunActivationSelfTest(mock.Anything, mock.Anything).
		Run(func(_ context.Context, request workersannouncementresponder.ActivationRequest) {
			requests <- request
		}).
		Return(result, noopRelease, err).Once()

	return requests
}

// runSigning arms one native signing run.
func (h *harness) runSigning(
	t *testing.T, result workersannouncementresponder.SigningResult, err error,
) {
	t.Helper()

	h.execution.EXPECT().RunSigning(mock.Anything, mock.Anything).
		Return(result, noopRelease, err).Once()
}

// announce runs one control announcement through the worker and requires it
// to finish without error -- the shape almost every test in this package
// wants; the few that assert on the ERROR itself call Announce directly.
func (h *harness) announce(t *testing.T, control pairing.Control) *pairing.SignerFrame {
	t.Helper()

	frame, err := h.worker.Announce(t.Context(), control, nil)
	require.NoError(t, err)

	return frame
}

// requireResponse requires frame to be a committed response of the named
// class, and returns it.
func requireResponse(t *testing.T, frame *pairing.SignerFrame, class pairing.ResponseClass) *pairing.ControlResponse {
	t.Helper()

	require.NotNil(t, frame, "expected a response, got silence")
	require.Equal(t, pairing.SignerFrameResponse, frame.Kind)
	require.Equal(t, class, frame.Response.Class)

	return frame.Response
}

// requireRefusal requires frame to be a protocol error carrying the named
// code, and returns it.
func requireRefusal(t *testing.T, frame *pairing.SignerFrame, code pairing.ErrorCode) *pairing.ProtocolError {
	t.Helper()

	require.NotNil(t, frame, "expected a refusal, got silence")
	require.Equal(t, pairing.SignerFrameError, frame.Kind)
	require.Equal(t, code, frame.Error.Code)

	return frame.Error
}

// wireCorrelation is what a refusal must SAY on the wire, axis by axis.
//
// session.proto fixes the rule these assertions hold to — "ProtocolError
// carries every correlation value known at the failure site" — and the reason
// is what a terminal answer is FOR: mapping a failure onto a terminal code
// does not make it actionable if the frame names nothing to act on. Four of
// the six control classes declare no correlation at all on the wire, so what
// this pins per arm is that the refusal was assembled from the artifact and
// the rows, not from the frame.
//
// ABSENCE is asserted as hard as presence, and the zero value of each field is
// how a test spells it. Epoch zero is the real epoch of every initial key
// generation, so an epoch left out and an epoch set to zero are two different
// answers to the Hub.
type wireCorrelation struct {
	accountID    uuid.UUID
	manifestHash string
	keyEpoch     *uint64
	attemptID    ids.AttemptID
	resourceID   uuid.UUID
}

// accountAxes is what every refusal about the fixture's own account carries:
// the account, the manifest hash it binds and the key epoch it runs under.
// The two identifiers a caller adds are the ones the arm under test decides.
func (f *fixture) accountAxes() wireCorrelation {
	epoch := f.accountM.KeyEpoch

	return wireCorrelation{
		accountID:    f.accountID,
		manifestHash: f.accountM.Hash(),
		keyEpoch:     &epoch,
		attemptID:    ids.AttemptID{},
		resourceID:   uuid.Nil,
	}
}

// withAttempt names the attempt the refusal tells the Hub to terminate.
func (w wireCorrelation) withAttempt(attemptID ids.AttemptID) wireCorrelation {
	w.attemptID = attemptID

	return w
}

// withResource names the LOCAL identifier a control without an attempt is
// about: the vault an invitation names, the transaction a decision request
// names. It is the one correlation value the wire cannot supply.
func (w wireCorrelation) withResource(resource uuid.UUID) wireCorrelation {
	w.resourceID = resource

	return w
}

// withoutEpoch is the answer to an announcement whose own axes contradict the
// artifact it carries: this signer knows no epoch for it, and saying one would
// pick the winner the refusal exists to say it cannot pick.
func (w wireCorrelation) withoutEpoch() wireCorrelation {
	w.keyEpoch = nil

	return w
}

// forAccount replaces the account the refusal is expected to name, for the
// arms where the FRAME's own id is the correlation and the artifact's is not.
func (w wireCorrelation) forAccount(accountID uuid.UUID) wireCorrelation {
	w.accountID = accountID

	return w
}

func requireCorrelation(t *testing.T, refusal *pairing.ProtocolError, want wireCorrelation) {
	t.Helper()

	require.Equal(t, want.accountID, refusal.AccountID.UUID(),
		"the refusal names the wrong account, so nothing about it can be acted on")
	require.Equal(t, want.manifestHash, string(refusal.AccountManifestHash),
		"the refusal names the wrong account manifest")
	require.Equal(t, want.attemptID, refusal.AttemptID,
		"the refusal names the wrong attempt, and the attempt is what the Hub terminates")

	if want.keyEpoch == nil {
		require.Nil(t, refusal.KeyEpoch,
			"the refusal claimed a key epoch it has no basis for; epoch zero is a real epoch")
	} else {
		require.NotNil(t, refusal.KeyEpoch, "the refusal names no key epoch")
		require.Equal(t, *want.keyEpoch, *refusal.KeyEpoch,
			"the refusal names another epoch than the artifact it refused")
	}

	if want.resourceID == uuid.Nil {
		require.Empty(t, refusal.ControlResourceID, "the refusal named a local resource it is not about")
	} else {
		require.Equal(t, want.resourceID[:], refusal.ControlResourceID,
			"the refusal names no local resource, so the Hub cannot tell what it is about")
	}
}

// errStorage is the untyped persistence fault a transient database failure
// produces: nothing is written, nothing is answered, and the control stays
// due for the Hub's own retry.
var errStorage = errors.New("the database is away")
