package transferservice_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// draftScene is the world certified, one change of access later, at node a:
// the account's final certificate at key epoch 0 under the base version,
// made and accepted by a, b and c; a change run at key epoch 1 under the
// current version that succeeded at a, with a's pending share and the key
// attestation a answered for it; and the hub's draft of the certificate at
// key epoch 1, which carries every holder's key attestation, each with a new
// own public share, and an activation test of every minimal quorum. Every
// signature is a real one, so the draft passes every check the node runs
// and a case fails for the one rule it bends.
type draftScene struct {
	world

	node      *store
	key       *secp256k1.PrivateKey
	publicKey []byte
	address   string
	run       *account.Attempt
	draft     *artifacts.AccountCertificate
}

func newDraftScene(t *testing.T) draftScene {
	t.Helper()

	return newDraftSceneAt(t, 1, 0)
}

// newDraftSceneAt is the draft scene with the change run at keyEpoch, its
// stored request naming baseKeyEpoch as the key epoch it started from; the
// draft continues the certificate at key epoch 0 whatever the run's base.
func newDraftSceneAt(t *testing.T, keyEpoch, baseKeyEpoch uint64) draftScene {
	t.Helper()

	scene := draftScene{world: newWorld(t)}

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	scene.key, scene.publicKey = key, key.PubKey().SerializeUncompressed()
	scene.address = scene.addressOf(t)

	baseEntry := scene.accepted(t, scene.base, scene.a, scene.b, scene.c)
	scene.certificate = scene.certify(t, certified{
		version: scene.base, manifest: scene.manifest(0, scene.base.Hash()), attempt: uuid.New(), previous: "",
		lineage: []artifacts.LineageEntry{baseEntry},
	}, scene.a, scene.b, scene.c)
	scene.certificate.Acceptances = scene.acceptances(t, scene.certificate, scene.a, scene.b, scene.c)
	verified := scene.certificate.Verify(testChains)
	failure, _ := verified.FirstFailure()
	require.True(t, verified.OK(), "the base is not a final certificate: %s %s", failure.Name, failure.Detail)

	scene.baseRow = finalRow(scene.certificate, scene.now)

	frame := atKeyEpoch(scene.frame(), keyEpoch)
	frame.BaseKeyEpoch = baseKeyEpoch
	scene.draft = scene.certify(t, certified{
		version: scene.current, manifest: *frame.Decoded, attempt: frame.AttemptID.UUID(),
		previous: scene.certificate.Hash(), lineage: []artifacts.LineageEntry{baseEntry, *scene.memory.Chain[1].Entry},
	}, scene.a, scene.b, scene.n)
	continued := artifacts.VerifySuccessorDraft(scene.certificate, scene.draft, testChains)
	failure, _ = continued.FirstFailure()
	require.True(t, continued.OK(), "the draft does not continue the base: %s %s", failure.Name, failure.Detail)

	own := attestationOfSigner(scene.draft, scene.a.id)

	run := storedRun(t, frame)
	require.NoError(t, run.Run(scene.now))

	response := artifact.SignedResponse(artifact.Signed{
		Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature,
	}).Encode()
	require.NoError(t, run.Succeed(response, artifact.Hash(response), scene.now))

	scene.run = run
	scene.node = newStore(scene.world)
	scene.node.runs[run.AttemptID] = run
	scene.node.shares[int64(keyEpoch)] = &account.Material{
		AccountID:      scene.accountID,
		KeyEpoch:       int64(keyEpoch),
		State:          account.MaterialStatePending,
		AttemptID:      run.AttemptID,
		PublicKey:      scene.publicKey,
		OwnPublicShare: slices.Clone(own.OwnPublicShare),
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		SealedBytes:    []byte("the sealed share of the run"),
	}

	return scene
}

// addressOf is the address the account's key derives to.
func (s draftScene) addressOf(t *testing.T) string {
	t.Helper()

	manifest := s.manifest(0, s.base.Hash())

	family, err := testChains.ForFormat(manifest.AddressFormat)
	require.NoError(t, err)

	chainAccount, err := chain.NewAccount(manifest.AddressFormat, s.publicKey)
	require.NoError(t, err)

	address, err := family.DeriveAddress(chainAccount)
	require.NoError(t, err)

	return address
}

// accepted is version with the acceptance of each of holders.
func (s draftScene) accepted(t *testing.T, version artifacts.VaultManifest, holders ...holder) artifacts.LineageEntry {
	t.Helper()

	entry := artifacts.LineageEntry{Manifest: version, Acceptances: nil}

	for _, member := range holders {
		decision, err := artifacts.NewVaultAcceptance(member.private, version.Hash(), member.id.UUID(),
			artifacts.DecisionAccepted, s.now.UnixMilli())
		require.NoError(t, err)

		entry.Acceptances = append(entry.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: decision, IdentityPublicKey: member.public})
	}

	slices.SortFunc(entry.Acceptances, func(x, y artifacts.SignedVaultDecision) int {
		return bytes.Compare(x.Acceptance.SignerID[:], y.Acceptance.SignerID[:])
	})
	require.NoError(t, entry.VerifyAcceptances())

	return entry
}

// certified is what a certificate of the account's key is made of: the
// vault version and the account manifest it stands under, the run that
// produced the key, the hash of the certificate it continues and the vault's
// lineage up to the version.
type certified struct {
	version  artifacts.VaultManifest
	manifest artifacts.AccountManifest
	attempt  uuid.UUID
	previous string
	lineage  []artifacts.LineageEntry
}

// certify is the certificate of the account's key as made, without
// acceptances: every holder's key attestation, each with an own public share
// of its own and one session id, and an activation test of every minimal
// quorum of the version.
func (s draftScene) certify(t *testing.T, made certified, holders ...holder) *artifacts.AccountCertificate {
	t.Helper()

	version, manifest, attempt, previous, lineage := made.version, made.manifest, made.attempt, made.previous,
		made.lineage

	certificate := &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: s.accountID.UUID(), VaultManifest: version,
		VaultHash: version.Hash(), AccountManifest: manifest, AccountManifestHash: manifest.Hash(),
		KeyEpoch: manifest.KeyEpoch, DKGAttemptID: attempt, PublicKey: s.publicKey, Address: s.address,
		CreatedAtUnixMs: s.now.UnixMilli(), PreviousCertificateHash: previous, Lineage: lineage,
	}

	session := randomBytes(t)

	for _, member := range holders {
		seat, seated := version.SeatOf(member.id.UUID())
		require.True(t, seated)

		certificate.KeyAttestations = append(certificate.KeyAttestations, s.attest(t, member, artifacts.KeyAttestation{
			AccountID: s.accountID.UUID(), AccountManifestHash: manifest.Hash(), KeyEpoch: manifest.KeyEpoch,
			AttemptID: attempt, PublicKey: s.publicKey, Address: s.address, SignerID: member.id.UUID(), Seat: seat,
			OwnPublicShare: ownPublicShare(t), LibrarySessionID: session, BaseCertificateHash: previous,
			CreatedAtUnixMs: s.now.UnixMilli(),
		}))
	}

	quorums, err := version.AccessRule.MinimalQuorums()
	require.NoError(t, err)

	for _, quorum := range quorums {
		certificate.ActivationTests = append(certificate.ActivationTests, s.activationTest(t, manifest, quorum))
	}

	return certificate
}

// attest is member's signed key attestation of value.
func (draftScene) attest(t *testing.T, member holder, value artifacts.KeyAttestation) *artifacts.KeyAttestation {
	t.Helper()

	attestation, err := artifacts.NewKeyAttestation(member.private, value)
	require.NoError(t, err)

	return attestation
}

// activationTest is quorum's self-test of the account's key under manifest:
// a fresh challenge signed with the key, and each member's attestation.
func (s draftScene) activationTest(
	t *testing.T, manifest artifacts.AccountManifest, quorum []uuid.UUID,
) *artifacts.ActivationTest {
	t.Helper()

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: s.accountID.UUID(),
		AccountManifestHash: manifest.Hash(), KeyEpoch: manifest.KeyEpoch, AttemptID: uuid.New(),
		PublicKey: s.publicKey, Nonce: randomBytes(t),
	}
	digest := challenge.Digest()

	test := &artifacts.ActivationTest{
		QuorumSignerIDs: quorum, ChallengeHash: challenge.Hash(),
		Signature: dcrecdsa.Sign(s.key, digest[:]).Serialize(),
	}

	for _, id := range quorum {
		member := s.holderOf(t, id)

		attestation, err := artifacts.NewActivationAttestation(member.private, artifacts.ActivationAttestation{
			SignerID: id, AccountID: s.accountID.UUID(), AccountManifestHash: manifest.Hash(),
			KeyEpoch: manifest.KeyEpoch, AttemptID: challenge.AttemptID, ChallengeHash: challenge.Hash(),
			QuorumSignerIDs: quorum, CreatedAtUnixMs: s.now.UnixMilli(),
		})
		require.NoError(t, err)

		test.Attestations = append(test.Attestations, attestation)
	}

	return test
}

// acceptances are holders' acceptances of certificate.
func (s draftScene) acceptances(
	t *testing.T, certificate *artifacts.AccountCertificate, holders ...holder,
) []*artifacts.CertificateAcceptance {
	t.Helper()

	accepted := make([]*artifacts.CertificateAcceptance, 0, len(holders))

	for _, member := range holders {
		acceptance, err := artifacts.NewCertificateAcceptance(member.private, artifacts.CertificateAcceptance{
			SignerID: member.id.UUID(), AccountID: certificate.AccountID,
			AccountManifestHash: certificate.AccountManifestHash, KeyEpoch: certificate.KeyEpoch,
			CertificateHash: certificate.Hash(), CreatedAtUnixMs: s.now.UnixMilli(),
		})
		require.NoError(t, err)

		accepted = append(accepted, acceptance)
	}

	return accepted
}

// holderOf is the world's participant with id.
func (s draftScene) holderOf(t *testing.T, id uuid.UUID) holder {
	t.Helper()

	for _, member := range []holder{s.a, s.b, s.c, s.n} {
		if member.id.UUID() == id {
			return member
		}
	}

	require.FailNow(t, "no participant of the world has the id")

	return holder{}
}

// attestationOfSigner is certificate's key attestation by signer.
func attestationOfSigner(certificate *artifacts.AccountCertificate, signer ids.SignerID) *artifacts.KeyAttestation {
	for _, attestation := range certificate.KeyAttestations {
		if attestation.SignerID == signer.UUID() {
			return attestation
		}
	}

	return nil
}

// ownPublicShare is a compressed secp256k1 point of a key made for the
// case, the form an own public share takes.
func ownPublicShare(t *testing.T) []byte {
	t.Helper()

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	return key.PubKey().SerializeCompressed()
}

// randomBytes is 32 fresh random bytes.
func randomBytes(t *testing.T) []byte {
	t.Helper()

	value := make([]byte, 32)
	_, err := rand.Read(value)
	require.NoError(t, err)

	return value
}

// accept hands the scene's draft, or the one given, to node a.
func (s draftScene) accept(t *testing.T, draft *artifacts.AccountCertificate) transfer.Accepted {
	t.Helper()

	if draft == nil {
		draft = s.draft
	}

	accepted, err := s.node.service().AcceptDraft(t.Context(), s.accountID, draft)
	require.NoError(t, err)

	return accepted
}

// refusedFor asserts that the draft is refused for reason with nothing
// signed and nothing written.
func (s draftScene) refusedFor(t *testing.T, draft *artifacts.AccountCertificate, reason transfer.DraftReason) {
	t.Helper()

	accepted := s.accept(t, draft)
	require.Equal(t, reason, accepted.Refused)
	require.Nil(t, accepted.Acceptance)
	require.Zero(t, s.node.signatures, "a refused draft was signed")
	require.Empty(t, s.node.writes(), "a refused draft wrote")
	require.Empty(t, s.node.events)
}

// copied is a copy of the scene's draft whose lists can be bent on their
// own.
func (s draftScene) copied() *artifacts.AccountCertificate {
	draft := *s.draft
	draft.KeyAttestations = slices.Clone(s.draft.KeyAttestations)

	return &draft
}

// leftMemory is the node's memory once a later version of the vault than the
// draft's became final.
func (s draftScene) leftMemory() vault.Memory {
	later := s.version(2, s.current.Hash(), map[string]holder{
		artifacts.NewSeat(uuid.New()): s.a, artifacts.NewSeat(uuid.New()): s.b,
		artifacts.NewSeat(uuid.New()): s.n,
	})

	link := vault.Version{
		VaultID: s.vaultID, VaultHash: later.Hash(), Sequence: 2, PreviousVaultHash: s.current.Hash(),
		Manifest: later, Status: vault.VersionStatusFinal,
		Entry:     &artifacts.LineageEntry{Manifest: later, Acceptances: s.memory.Chain[1].Entry.Acceptances},
		ExpiresAt: s.now.Add(time.Hour), ReceivedAt: s.now, StatusAt: s.now,
	}

	moved := s.memory
	moved.Chain = append(slices.Clone(s.memory.Chain), link)
	moved.Versions = append(slices.Clone(s.memory.Versions), link)
	moved.Vault = new(vault.Vault)
	*moved.Vault = *s.memory.Vault
	moved.Vault.FinalSequence = 2

	return moved
}

// An honest draft is accepted in one unit under the locks, in the node's
// order: the vault row, then the share row, and the count row last, by the
// take. The unit takes one acceptance, stores the certificate row with the
// acceptance and no file, sets the share accepted and records the fact once
// on the audit chain, last. The acceptance answered is the one the row
// holds, signed once by the node about the draft.
func TestAnHonestDraftIsAcceptedUnderTheLocks(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)

	accepted := scene.accept(t, nil)
	require.Empty(t, accepted.Refused)

	row := scene.node.certificates[1]
	require.NotNil(t, row)
	require.Equal(t, scene.draft.Hash(), row.CertificateHash)
	require.Equal(t, scene.vaultID, row.VaultID)
	require.Equal(t, scene.current.Hash(), row.VaultHash)
	require.Nil(t, row.File)
	require.NotNil(t, row.Acceptance)
	require.True(t, bytes.Equal(row.Acceptance.Bytes, accepted.Acceptance), "the answer is not the stored row")

	signed, err := artifact.Decode(accepted.Acceptance)
	require.NoError(t, err)

	acceptance, err := artifacts.DecodeCertificateAcceptance(signed.Canonical)
	require.NoError(t, err)
	require.Equal(t, scene.a.id.UUID(), acceptance.SignerID)
	require.Equal(t, scene.draft.Hash(), acceptance.CertificateHash)
	require.Equal(t, scene.draft.AccountManifestHash, acceptance.AccountManifestHash)
	require.Equal(t, uint64(1), acceptance.KeyEpoch)

	require.Equal(t, 1, scene.node.signatures)
	require.Equal(t, []string{"lock vault", "lock share"}, scene.node.locks())
	require.Equal(t, []string{"TakeAcceptance", "PutAcceptance", "SetState"}, scene.node.writes())
	require.Equal(t, "audit once transfer_certificate_accepted", scene.node.calls[len(scene.node.calls)-1])
	require.Equal(t, []recordedEvent{{
		subject: audit.AccountSubject(scene.accountID), eventType: audit.EventTypeTransferCertificateAccepted,
		payloadHash: scene.draft.Hash(),
	}}, scene.node.events)
	require.Equal(t, account.MaterialStateAccepted, scene.node.shares[1].State)
	require.Equal(t, account.MaterialStateActive, scene.node.shares[0].State)
}

// A draft the node accepted is answered again with the acceptance it stored,
// byte for byte, without signing or writing anything.
func TestARepeatedDraftIsAnsweredFromStorage(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)
	first := scene.accept(t, nil)
	require.Empty(t, first.Refused)

	scene.node.calls = nil

	again := scene.accept(t, nil)
	require.Empty(t, again.Refused)
	require.True(t, bytes.Equal(first.Acceptance, again.Acceptance), "the repeat is not the stored acceptance")
	require.Equal(t, 1, scene.node.signatures, "the repeat was signed again")
	require.NotContains(t, scene.node.calls, "unit")
	require.Empty(t, scene.node.writes())
}

// A draft at a key epoch the node stores a row at, or at its floor, is
// refused: a row of another certificate at its key epoch, a row the node
// stored there without accepting it, and a key epoch at the greatest the
// node accepted.
func TestADraftAtAStoredKeyEpochOrTheFloorIsCheckFailed(t *testing.T) {
	t.Parallel()

	other := newDraftScene(t)
	other.node.certificates[1] = &account.CertificateRow{
		AccountID: other.accountID, KeyEpoch: 1, VaultID: other.vaultID, VaultHash: other.current.Hash(),
		CertificateHash: artifact.Hash([]byte("another certificate")),
		Acceptance:      &account.SignedBytes{Bytes: []byte("an acceptance"), Hash: artifact.Hash([]byte("a"))},
	}
	other.refusedFor(t, nil, transfer.DraftReasonStoredOther)

	unaccepted := newDraftScene(t)
	unaccepted.node.certificates[1] = &account.CertificateRow{
		AccountID: unaccepted.accountID, KeyEpoch: 1, VaultID: unaccepted.vaultID,
		VaultHash: unaccepted.current.Hash(), CertificateHash: unaccepted.draft.Hash(),
	}
	unaccepted.refusedFor(t, nil, transfer.DraftReasonStoredOther)

	floor := newDraftScene(t)
	floor.node.greatest = new(uint64(1))
	floor.refusedFor(t, nil, transfer.DraftReasonAtFloor)
}

// A draft of another run than the one whose share the node holds at its key
// epoch is refused no_share, and so is a draft at a key epoch where the
// node holds no share, or one it already accepted.
func TestADraftOfAnotherRunIsNoShare(t *testing.T) {
	t.Parallel()

	another := newDraftScene(t)
	draft := another.copied()
	draft.DKGAttemptID = uuid.New()
	another.refusedFor(t, draft, transfer.DraftReasonNoShare)

	erased := newDraftScene(t)
	delete(erased.node.shares, 1)
	erased.refusedFor(t, nil, transfer.DraftReasonNoShare)

	accepted := newDraftScene(t)
	accepted.node.shares[1].State = account.MaterialStateAccepted
	accepted.refusedFor(t, nil, transfer.DraftReasonNoShare)
}

// The own public share the draft records for the node's seat must be the one
// stored with the node's share: a share row whose own public share is
// another point refuses the draft, though the draft carries the node's own
// key attestation byte for byte.
func TestADraftWhoseOwnShareDiffersIsCheckFailed(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)
	scene.node.shares[1].OwnPublicShare = ownPublicShare(t)
	scene.refusedFor(t, nil, transfer.DraftReasonDraftInvalid)
}

// Every seat's own public share must be new: a draft in which another holder
// attests the share the base records for its seat is refused, though its
// attestation is validly signed and the node's own seat is untouched.
func TestADraftWhoseOtherSeatKeepsItsShareIsCheckFailed(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)
	draft := scene.copied()

	index := slices.IndexFunc(draft.KeyAttestations, func(attestation *artifacts.KeyAttestation) bool {
		return attestation.SignerID == scene.b.id.UUID()
	})
	kept := *draft.KeyAttestations[index]
	kept.OwnPublicShare = attestationOfSigner(scene.certificate, scene.b.id).OwnPublicShare
	draft.KeyAttestations[index] = scene.attest(t, scene.b, kept)

	scene.refusedFor(t, draft, transfer.DraftReasonDraftInvalid)
}

// A draft whose predecessor the node does not store as a final certificate
// is not taken yet: the hub delivers the predecessor first.
func TestADraftWithoutItsPredecessorIsNotYetBehind(t *testing.T) {
	t.Parallel()

	missing := newDraftScene(t)
	delete(missing.node.certificates, 0)
	missing.refusedFor(t, nil, transfer.DraftReasonPredecessorNotYet)

	unfinished := newDraftScene(t)
	unfinished.node.certificates[0] = &account.CertificateRow{
		AccountID: unfinished.accountID, KeyEpoch: 0, VaultID: unfinished.vaultID,
		VaultHash: unfinished.base.Hash(), CertificateHash: unfinished.certificate.Hash(),
	}
	unfinished.refusedFor(t, nil, transfer.DraftReasonPredecessorNotYet)
}

// A draft under a version the node has left is refused version_left, and one
// under a version that gives the node no seat not_participant's reason.
func TestADraftOfALeftVersionIsVersionLeft(t *testing.T) {
	t.Parallel()

	left := newDraftScene(t)
	left.node.memory = left.leftMemory()
	left.refusedFor(t, nil, transfer.DraftReasonVersionLeft)

	unseated := newDraftScene(t)
	unseated.node.self = identityOf(unseated.c)
	unseated.refusedFor(t, nil, transfer.DraftReasonNoSeat)
}

// A draft under a version the node does not hold as final yet is not taken
// yet.
func TestADraftOfAVersionNotFinalYetIsNotYetBehind(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)
	behind := scene.memory
	behind.Chain = behind.Chain[:1]
	behind.Versions = nil
	behind.Vault = new(vault.Vault)
	*behind.Vault = *scene.memory.Vault
	behind.Vault.FinalSequence = 0
	scene.node.memory = behind
	scene.refusedFor(t, nil, transfer.DraftReasonVersionNotYet)
}

// A draft of a vault the node holds no row of is refused not_participant's
// reason.
func TestADraftOfAnUnknownVaultIsNotParticipant(t *testing.T) {
	t.Parallel()

	scene := newDraftScene(t)
	scene.node.memory = vault.Memory{}
	scene.refusedFor(t, nil, transfer.DraftReasonUnknownVault)
}

// The seventeenth acceptance of the account within its count's window is
// not taken yet: refused on the count read, with nothing signed, and on the
// take under the locks, where the signature made is dropped unanswered and
// nothing is written past the take.
func TestTheSeventeenthAcceptanceIsNotYetWindowLimit(t *testing.T) {
	t.Parallel()

	spent := newDraftScene(t)
	spent.node.counts = []account.Counts{{Acceptances: account.MaxAcceptancesPerCount}}
	spent.refusedFor(t, nil, transfer.DraftReasonAcceptanceLimit)

	taken := newDraftScene(t)
	taken.node.counts = []account.Counts{{Acceptances: account.MaxAcceptancesPerCount - 1}}
	taken.node.acceptanceRefused = true

	accepted := taken.accept(t, nil)
	require.Equal(t, transfer.DraftReasonAcceptanceLimit, accepted.Refused)
	require.Nil(t, accepted.Acceptance)
	require.Equal(t, 1, taken.node.signatures)
	require.Equal(t, []string{"TakeAcceptance"}, taken.node.writes())
	require.NotContains(t, taken.node.certificates, int64(1))
	require.Equal(t, account.MaterialStatePending, taken.node.shares[1].State)
}

// A signature the unit does not store never leaves the node. Under the locks
// the judgement is made again and is the answer: another unit that stored
// the node's acceptance of the draft meanwhile answers with that
// acceptance, not the one just signed; a version the node left meanwhile
// refuses the draft with nothing written; and a unit that fails to commit
// answers nothing.
func TestASignatureTheUnitDoesNotStoreIsNeverAnswered(t *testing.T) {
	t.Parallel()

	stored := newDraftScene(t)
	earlier := []byte("the acceptance another unit stored")
	stored.node.onUnit = func() {
		stored.node.certificates[1] = &account.CertificateRow{
			AccountID: stored.accountID, KeyEpoch: 1, VaultID: stored.vaultID, VaultHash: stored.current.Hash(),
			CertificateHash: stored.draft.Hash(),
			Acceptance:      &account.SignedBytes{Bytes: earlier, Hash: artifact.Hash(earlier)},
		}
	}

	accepted := stored.accept(t, nil)
	require.Empty(t, accepted.Refused)
	require.True(t, bytes.Equal(earlier, accepted.Acceptance), "the answer is not the stored acceptance")
	require.Equal(t, 1, stored.node.signatures)
	require.Empty(t, stored.node.writes())

	left := newDraftScene(t)
	left.node.onUnit = func() { left.node.memory = left.leftMemory() }

	accepted = left.accept(t, nil)
	require.Equal(t, transfer.DraftReasonVersionLeft, accepted.Refused)
	require.Nil(t, accepted.Acceptance)
	require.Equal(t, 1, left.node.signatures)
	require.Empty(t, left.node.writes())

	lost := newDraftScene(t)
	lost.node.failUnit = errors.New("the commit failed")

	accepted, err := lost.node.service().AcceptDraft(t.Context(), lost.accountID, lost.draft)
	require.Error(t, err)
	require.Equal(t, transfer.Accepted{}, accepted)
	require.Equal(t, 1, lost.node.signatures)
}

// A draft must continue the certificate the run started from: with finals
// stored at key epochs 0 and 1 and a run that started from the one at 1, a
// draft that names the final at 0 is refused, though it passes every check
// of the core against that final.
func TestADraftThatContinuesAnotherStoredFinalThanTheRunsBaseIsCheckFailed(t *testing.T) {
	t.Parallel()

	scene := newDraftSceneAt(t, 2, 1)

	later := *scene.certificate
	later.KeyEpoch = 1
	scene.node.certificates[1] = finalRow(&later, scene.now)

	scene.refusedFor(t, nil, transfer.DraftReasonDraftInvalid)

	honest := newDraftSceneAt(t, 2, 0)
	honest.node.certificates[1] = finalRow(&later, honest.now)
	require.Empty(t, honest.accept(t, nil).Refused, "a draft of the run's own base was refused")
}
