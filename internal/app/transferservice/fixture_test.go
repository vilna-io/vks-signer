package transferservice_test

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// holder is one participant of the cases' vault, with its identity keys.
type holder struct {
	id         ids.SignerID
	public     identity.PublicKey
	private    identity.PrivateKey
	encryption identity.Fingerprint
}

// world is the vault and account the stub cases run in: the base version
// held by a, b and c under two of three, where the account's certificate at
// key epoch 0 stands, and the node's current final version, which gives c's
// seat to n. Every participant of the current version accepted it, so the
// node's record of it holds their identity keys. The change runs key epoch 1
// from the base at 0, by a and b.
type world struct {
	a, b, c, n  holder
	vaultID     ids.VaultID
	accountID   ids.AccountID
	base        artifacts.VaultManifest
	current     artifacts.VaultManifest
	memory      vault.Memory
	certificate *artifacts.AccountCertificate
	baseRow     *account.CertificateRow
	now         time.Time
}

func newHolder(t *testing.T) holder {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	encryption, _, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	return holder{id: ids.NewSignerID(), public: public, private: private, encryption: encryption.Fingerprint()}
}

func newWorld(t *testing.T) world {
	t.Helper()

	scene := world{
		a: newHolder(t), b: newHolder(t), c: newHolder(t), n: newHolder(t),
		vaultID: ids.VaultID(uuid.New()), accountID: ids.AccountID(uuid.New()),
		now: time.Now().UTC().Truncate(time.Millisecond),
	}

	seatA, seatB, seatC := artifacts.NewSeat(uuid.New()), artifacts.NewSeat(uuid.New()), artifacts.NewSeat(uuid.New())
	scene.base = scene.version(0, "", map[string]holder{seatA: scene.a, seatB: scene.b, seatC: scene.c})
	scene.current = scene.version(
		1,
		scene.base.Hash(),
		map[string]holder{seatA: scene.a, seatB: scene.b, seatC: scene.n},
	)
	scene.memory = scene.memoryOf(t)
	scene.certificate = scene.baseCertificate()
	scene.baseRow = finalRow(scene.certificate, scene.now)

	return scene
}

// version is the vault's version at sequence with each holder on its seat,
// under two of them all.
func (w world) version(sequence uint64, previous string, seats map[string]holder) artifacts.VaultManifest {
	participants := make([]artifacts.Participant, 0, len(seats))
	optional := make([]accessrule.SignerID, 0, len(seats))

	for seat, member := range seats {
		participants = append(participants, artifacts.Participant{
			SignerID: member.id.UUID(), Seat: seat, IdentityKeyFingerprint: member.public.Fingerprint(),
			EncryptionKeyFingerprint: member.encryption,
		})
		optional = append(optional, member.id.UUID())
	}

	slices.SortFunc(
		participants,
		func(x, y artifacts.Participant) int { return bytes.Compare(x.SignerID[:], y.SignerID[:]) },
	)

	change := artifacts.ChangeReplacement
	if sequence == 0 {
		change = artifacts.ChangeCreated
	}

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion, VaultID: w.vaultID.UUID(), Sequence: sequence,
		PreviousVaultHash: previous, Change: change, Participants: participants,
		AccessRule:      accessrule.Rule{Required: nil, Optional: optional, Threshold: 2}.Canonicalize(),
		CreatedAtUnixMs: w.now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: w.now.Add(time.Hour).UnixMilli(),
	}
}

// memoryOf is the node's memory of the vault: the first version accepted,
// the current version final after it, with every holder's acceptance.
func (w world) memoryOf(t *testing.T) vault.Memory {
	t.Helper()

	row := &vault.Vault{
		VaultID: w.vaultID, State: vault.StateAccepted, VaultHash: w.base.Hash(), Manifest: w.base,
		ReceivedAt: w.now, ExpiresAt: w.now.Add(time.Hour), CreatedAt: w.now, UpdatedAt: w.now,
		FinalSequence: 1, Membership: vault.MembershipMember,
	}
	zero, _ := vault.VersionZero(row)

	entry := &artifacts.LineageEntry{Manifest: w.current, Acceptances: nil}

	for _, member := range []holder{w.a, w.b, w.n} {
		accepted, err := artifacts.NewVaultAcceptance(member.private, w.current.Hash(), member.id.UUID(),
			artifacts.DecisionAccepted, w.now.UnixMilli())
		require.NoError(t, err)

		entry.Acceptances = append(entry.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: accepted, IdentityPublicKey: member.public})
	}

	slices.SortFunc(entry.Acceptances, func(x, y artifacts.SignedVaultDecision) int {
		return bytes.Compare(x.Acceptance.SignerID[:], y.Acceptance.SignerID[:])
	})
	require.NoError(t, entry.VerifyAcceptances())

	current := vault.Version{
		VaultID: w.vaultID, VaultHash: w.current.Hash(), Sequence: 1, PreviousVaultHash: w.base.Hash(),
		Manifest: w.current, Status: vault.VersionStatusFinal, Entry: entry,
		ExpiresAt: w.now.Add(time.Hour), ReceivedAt: w.now, StatusAt: w.now,
	}

	return vault.Memory{Vault: row, Chain: []vault.Version{zero, current}, Versions: []vault.Version{current}}
}

// baseCertificate is the account's final certificate at key epoch 0 under
// the base version.
func (w world) baseCertificate() *artifacts.AccountCertificate {
	manifest := w.manifest(0, w.base.Hash())

	return &artifacts.AccountCertificate{
		Version: artifacts.AccountCertificateVersion, AccountID: w.accountID.UUID(),
		VaultManifest: w.base, VaultHash: w.base.Hash(), AccountManifest: manifest,
		AccountManifestHash: manifest.Hash(), KeyEpoch: 0, DKGAttemptID: uuid.New(),
		PublicKey: append([]byte{0x02}, bytes.Repeat([]byte{0x05}, 32)...), Address: "0x0102030405",
		CreatedAtUnixMs: w.now.Add(-time.Hour).UnixMilli(),
	}
}

// manifest is the account's manifest at keyEpoch under the version with
// vaultHash.
func (w world) manifest(keyEpoch uint64, vaultHash string) artifacts.AccountManifest {
	return artifacts.AccountManifest{
		Version: artifacts.AccountManifestVersion, AccountID: w.accountID.UUID(), VaultHash: vaultHash,
		AddressFormat: protocol.AddressFormatEVM, Suite: protocol.SuiteCBMPCEcdsaMPACv1, KeyEpoch: keyEpoch,
		CreatedAtUnixMs: w.now.Add(-time.Minute).UnixMilli(), ExpiresAtUnixMs: w.now.Add(time.Hour).UnixMilli(),
	}
}

// finalRow is the node's row of a final certificate it stores, with a
// statement of the size the node stores beside every final.
func finalRow(certificate *artifacts.AccountCertificate, now time.Time) *account.CertificateRow {
	return &account.CertificateRow{
		AccountID: ids.AccountID(certificate.AccountID), KeyEpoch: int64(certificate.KeyEpoch),
		VaultID: ids.VaultID(certificate.VaultManifest.VaultID), VaultHash: certificate.VaultHash,
		CertificateHash: certificate.Hash(), File: certificate.EncodeFile(), StoredAt: now,
		Stored: &account.SignedArtifact{
			Canonical: bytes.Repeat([]byte{0x0c}, pairing.StoredCanonicalBytes),
			Signature: bytes.Repeat([]byte{0x0d}, pairing.StoredSignatureBytes),
		},
	}
}

// frame is the change the node admits: key epoch 1 from the base at 0 under
// the current version, run by a and b.
func (w world) frame() transfer.ChangeFrame {
	manifest := w.manifest(1, w.current.Hash())

	quorum := []ids.SignerID{w.a.id, w.b.id}
	slices.SortFunc(quorum, func(x, y ids.SignerID) int { return x.Compare(y) })

	return transfer.ChangeFrame{
		AccountID: w.accountID, AttemptID: ids.AttemptID(uuid.New()), Manifest: manifest.Canonical(),
		Decoded: &manifest, KeyEpoch: 1, BaseKeyEpoch: 0, Quorum: quorum, Proofs: nil,
		StartsAtUnixMs: w.now.UnixMilli(), DeadlineUnixMs: w.now.Add(30 * time.Minute).UnixMilli(),
	}
}

// atKeyEpoch is frame at keyEpoch, in the frame and in its manifest alike.
func atKeyEpoch(frame transfer.ChangeFrame, keyEpoch uint64) transfer.ChangeFrame {
	manifest := *frame.Decoded
	manifest.KeyEpoch = keyEpoch
	frame.Decoded, frame.Manifest, frame.KeyEpoch = &manifest, manifest.Canonical(), keyEpoch

	return frame
}

// spentKeyEpoch is the key epoch the cases' proofs prove spent.
const spentKeyEpoch uint64 = 5

// proof is signer's acceptance of the account's certificate at
// spentKeyEpoch, as a frame lists it among the proofs of a spent key epoch.
func (w world) proof(t *testing.T, signer holder) pairing.SignedArtifact {
	t.Helper()

	keyEpoch := spentKeyEpoch

	accepted, err := artifacts.NewCertificateAcceptance(signer.private, artifacts.CertificateAcceptance{
		SignerID: signer.id.UUID(), AccountID: w.accountID.UUID(),
		AccountManifestHash: w.manifest(keyEpoch, w.current.Hash()).Hash(), KeyEpoch: keyEpoch,
		CertificateHash: artifact.Hash([]byte("a certificate at a spent key epoch")),
		CreatedAtUnixMs: w.now.UnixMilli(),
	})
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: accepted.Canonical(), IdentitySignature: accepted.IdentitySignature}
}

// identityOf is the node's own identity as signer.
func identityOf(signer holder) domainsigner.Identity {
	return domainsigner.Identity{SignerID: signer.id, IdentityPublicKey: signer.public}
}

// activeShare is the node's active share of the account at key epoch 0.
func (w world) activeShare() *account.Material {
	return &account.Material{
		AccountID: w.accountID, KeyEpoch: 0, State: account.MaterialStateActive,
		PublicKey: w.certificate.PublicKey, Suite: protocol.SuiteCBMPCEcdsaMPACv1,
	}
}

// activeAccount is the node's row of the account, active at key epoch 0.
func (w world) activeAccount(t *testing.T) *account.Account {
	t.Helper()

	held, err := account.NewAccount(w.vaultID, w.certificate.AccountManifest, w.now)
	require.NoError(t, err)

	held.State = account.StateActive

	return held
}
