//nolint:testpackage // decodes account manifest frames through the unexported decodeHubFrame.
package hubclient

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	dcrsecp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// accountManifestFrame is an account manifest announcement carrying
// manifest and naming baseKeyEpoch as the base of a transfer.
func accountManifestFrame(manifest []byte, baseKeyEpoch uint64) *relayv1.HubFrame {
	accountID, attemptID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attemptID[:],
		StartsAtUnixMs: new(int64(100)), ManifestCanonical: manifest,
		KeyEpoch: new(uint64(4)), AttemptDeadlineUnixMs: new(int64(900)),
		BaseKeyEpoch: new(baseKeyEpoch),
	}.Build())

	return frame
}

// The base key epoch a transfer's manifest names reaches the worker beside
// the key epoch.
func TestTheAccountManifestCarriesTheBaseKeyEpoch(t *testing.T) {
	t.Parallel()

	control := decodedControl(t, accountManifestFrame([]byte("account-manifest"), 3), pairing.ControlAccountManifest)

	require.Equal(t, uint64(4), control.KeyEpoch)
	require.Equal(t, uint64(3), control.BaseKeyEpoch)
}

// A key generation starts from no base: a manifest at key epoch zero that
// names a base key epoch is malformed, while one naming none, or an absent
// field, reads as a key generation.
func TestAKeyGenerationNamingABaseIsUndecodable(t *testing.T) {
	t.Parallel()

	generation := func(baseKeyEpoch *uint64) *relayv1.HubFrame {
		accountID, attemptID := uuid.New(), uuid.New()

		frame := &relayv1.HubFrame{}
		frame.SetAccountManifest(relayv1.AccountManifest_builder{
			AccountId: accountID[:], AttemptId: attemptID[:], ManifestCanonical: []byte("account-manifest"),
			KeyEpoch: new(uint64(0)), BaseKeyEpoch: baseKeyEpoch,
		}.Build())

		return frame
	}

	frame, err := decodeHubFrame(generation(new(uint64(1))))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.False(t, frame.Control.AttemptID.IsZero(), "the refusal lost the attempt it names")

	for name, base := range map[string]*uint64{"a base of zero": new(uint64(0)), "no base": nil} {
		control := decodedControl(t, generation(base), pairing.ControlAccountManifest)
		require.Zero(t, control.BaseKeyEpoch, name)
		require.Zero(t, control.KeyEpoch, name)
	}
}

// The manifest an account manifest announcement carries is bounded before
// anything decodes or hashes it: one byte past the bound is refused with its
// class and its correlation and carries no manifest inland, and the largest
// manifest the core's constructors make fits.
func TestAnOversizedAccountManifestIsUndecodable(t *testing.T) {
	t.Parallel()

	frame, err := decodeHubFrame(accountManifestFrame(
		bytes.Repeat([]byte{0x5a}, account.MaxManifestCanonicalBytes+1), 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "an oversized manifest must not end the process")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.Empty(t, frame.Control.Canonical, "a refused manifest was carried inland")
	require.False(t, frame.Control.AttemptID.IsZero(), "a refused manifest lost the attempt its refusal names")

	_, err = decodeHubFrame(accountManifestFrame(nil, 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame, "an absent manifest is refused at decode")

	largest := largestAccountManifest(t).Canonical()
	require.LessOrEqual(t, len(largest), account.MaxManifestCanonicalBytes)

	control := decodedControl(t, accountManifestFrame(largest, 0), pairing.ControlAccountManifest)
	require.Equal(t, largest, control.Canonical)
}

// largestAccountManifest is the longest account manifest the core
// validates: the longest address format with its suite, every number at its
// widest, and backend strings far longer than any backend names itself.
func largestAccountManifest(t *testing.T) artifacts.AccountManifest {
	t.Helper()

	var format protocol.AddressFormat

	for _, candidate := range protocol.AddressFormatValues() {
		if _, derivable := protocol.SuiteOf(candidate); derivable && len(candidate) > len(format) {
			format = candidate
		}
	}

	suite, _ := protocol.SuiteOf(format)
	curve, _ := protocol.CurveOf(suite)
	scheme, _ := protocol.SchemeOf(suite)

	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.New(),
		VaultHash:     "sha256:" + strings.Repeat("f", 64),
		AddressFormat: format,
		Protocol: artifacts.ProtocolBlock{
			Suite: suite, Scheme: scheme, Curve: curve,
			Backend: strings.Repeat("b", 256), BackendVersion: strings.Repeat("v", 256),
		},
		KeyEpoch:        math.MaxUint64,
		CreatedAtUnixMs: math.MinInt64,
		ExpiresAtUnixMs: math.MaxInt64,
	}
	require.NoError(t, manifest.Validate())

	return manifest
}

// restoreIDs are the identifiers one test's restore frames name.
type restoreIDs struct {
	account, attempt uuid.UUID
	seat, backupHash string
}

func newRestoreIDs() restoreIDs {
	return restoreIDs{
		account: uuid.New(), attempt: uuid.Must(uuid.NewV7()),
		seat:       "urn:vks:seat:" + uuid.NewString(),
		backupHash: "sha256:" + strings.Repeat("e1", 32),
	}
}

// restoreRequestFrame is a request for the node's part of a restore of
// id's seat, carrying manifest and certificate when it is set.
func restoreRequestFrame(
	id restoreIDs, manifest []byte, certificate *relayv1.AccountCertificate,
) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetShareRestoreRequest(relayv1.ShareRestoreRequest_builder{
		AccountId: id.account[:], AttemptId: id.attempt[:], ManifestCanonical: manifest,
		Seat: new(id.seat), BackupHash: []byte(id.backupHash), AttemptDeadlineUnixMs: new(int64(1_800_000_000_000)),
		IncludeBackup: new(true), AccountCertificate: certificate,
	}.Build())

	return frame
}

func wireRestorePart(canonical []byte, tag byte) *relayv1.ShareRestorePart {
	return relayv1.ShareRestorePart_builder{Canonical: canonical, IdentitySignature: signature(tag)}.Build()
}

// restoreBundleFrame is a bundle for id's try with the given pieces.
func restoreBundleFrame(
	id restoreIDs, manifest []byte, copied *relayv1.ShareBackup, parts []*relayv1.ShareRestorePart,
	keys []*relayv1.RecoveryKeyAnnouncement,
) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetShareRestoreBundle(relayv1.ShareRestoreBundle_builder{
		AccountId: id.account[:], AttemptId: id.attempt[:], ManifestCanonical: manifest,
		AccountCertificate: wireCertificate(), Backup: copied, Parts: parts,
		AttemptDeadlineUnixMs: new(int64(1_800_000_000_000)), RecoveryKeys: keys,
	}.Build())

	return frame
}

// filled is size bytes of fill.
func filled(size int, fill byte) []byte { return bytes.Repeat([]byte{fill}, size) }

// A restore request decodes whole: its ids, its manifest, its seat, the hash
// of the copy it names, its deadline, whether the copy rides along, and the
// certificate when it carries one, the largest value of each the bounds
// admit included. Any value past its bound, a zero id or a malformed seat
// or hash is refused at decode, and the refused frame carries nothing but
// its kind.
func TestARestoreRequestDecodesWithinItsBounds(t *testing.T) {
	t.Parallel()

	id := newRestoreIDs()
	manifest := filled(account.MaxManifestCanonicalBytes, 0x4d)

	decoded, err := decodeHubFrame(restoreRequestFrame(id, manifest, wireCertificate()))
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &pairing.BackupFrame{
		Class: pairing.BackupClassRestoreRequest, AccountID: ids.AccountID(id.account),
		Request: &pairing.RestoreRequest{
			AccountID: ids.AccountID(id.account), AttemptID: ids.AttemptID(id.attempt), Manifest: manifest,
			Seat: id.seat, BackupHash: id.backupHash, DeadlineUnixMs: 1_800_000_000_000, IncludeBackup: true,
			Certificate: &pairing.CertificateFrame{
				Canonical: []byte("certificate"),
				Acceptances: []pairing.SignedArtifact{
					{Canonical: []byte("acceptance"), IdentitySignature: signature(9)},
				},
			},
		},
	}}, decoded)

	bare, err := decodeHubFrame(restoreRequestFrame(id, manifest, nil))
	require.NoError(t, err)
	require.Nil(t, bare.Backup.Request.Certificate, "a request without a certificate decoded one")

	nilAccount, nilAttempt := newRestoreIDs(), newRestoreIDs()
	nilAccount.account, nilAttempt.attempt = uuid.Nil, uuid.Nil

	badSeat, upperHash, shortHash := id, id, id
	badSeat.seat = "urn:vks:seat:" + strings.Repeat("z", 36)
	upperHash.backupHash = "sha256:" + strings.Repeat("E1", 32)
	shortHash.backupHash = "sha256:" + strings.Repeat("e1", 31)

	badAcceptance := wireCertificate()
	badAcceptance.GetAcceptances()[0].SetIdentitySignature(signature(1)[:63])

	emptyCertificate := wireCertificate()
	emptyCertificate.SetCertificateCanonical(nil)

	noDeadline := restoreRequestFrame(id, manifest, nil)
	noDeadline.GetShareRestoreRequest().SetAttemptDeadlineUnixMs(0)

	for name, wire := range map[string]*relayv1.HubFrame{
		"a manifest past its bound":           restoreRequestFrame(id, overLong(account.MaxManifestCanonicalBytes, 0x4d), nil),
		"no manifest":                         restoreRequestFrame(id, nil, nil),
		"a zero account":                      restoreRequestFrame(nilAccount, manifest, nil),
		"a zero attempt":                      restoreRequestFrame(nilAttempt, manifest, nil),
		"a malformed seat":                    restoreRequestFrame(badSeat, manifest, nil),
		"an uppercase backup hash":            restoreRequestFrame(upperHash, manifest, nil),
		"a short backup hash":                 restoreRequestFrame(shortHash, manifest, nil),
		"no deadline":                         noDeadline,
		"a certificate with no bytes":         restoreRequestFrame(id, manifest, emptyCertificate),
		"an acceptance signature of 63 bytes": restoreRequestFrame(id, manifest, badAcceptance),
	} {
		decoded, err := decodeHubFrame(wire)
		requireRefusedBackup(t, decoded, err, name)
	}
}

// A restore bundle decodes whole: its ids, its manifest, its certificate,
// the copy, the parts and the recovery key announcements, the largest value
// of each the bounds admit included. A value past its bound, a count outside
// one to four parts or two to five keys, a part that carries a copy of its
// own, a zero id or a missing piece is refused at decode, and the refused
// frame carries nothing but its kind.
func TestARestoreBundleDecodesWithinItsBounds(t *testing.T) {
	t.Parallel()

	id := newRestoreIDs()
	manifest := filled(account.MaxManifestCanonicalBytes, 0x4d)
	copied := wireShareBackup(filled(backup.MaxShareBackupCanonicalBytes, 0x43), 3)

	parts := func(count int) []*relayv1.ShareRestorePart {
		listed := make([]*relayv1.ShareRestorePart, 0, count)
		for index := range count {
			listed = append(listed, wireRestorePart(filled(transfer.MaxRestorePartCanonicalBytes, 0x50), byte(index+1)))
		}

		return listed
	}

	keys := func(count int) []*relayv1.RecoveryKeyAnnouncement {
		listed := make([]*relayv1.RecoveryKeyAnnouncement, 0, count)
		for index := range count {
			listed = append(listed, wireRecoveryKey(filled(backup.MaxRecoveryKeyCanonicalBytes, 0x4b), byte(index+1)))
		}

		return listed
	}

	decoded, err := decodeHubFrame(restoreBundleFrame(id, manifest, copied,
		parts(transfer.MaxBundleParts), keys(5)))
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameBackup, decoded.Kind)
	require.Equal(t, pairing.BackupClassRestoreBundle, decoded.Backup.Class)
	require.Equal(t, ids.AccountID(id.account), decoded.Backup.AccountID)

	bundle := decoded.Backup.Bundle
	require.NotNil(t, bundle)
	require.Equal(t, ids.AccountID(id.account), bundle.AccountID)
	require.Equal(t, ids.AttemptID(id.attempt), bundle.AttemptID)
	require.Equal(t, manifest, bundle.Manifest)
	require.Equal(t, []byte("certificate"), bundle.Certificate.Canonical)
	require.Len(t, bundle.Certificate.Acceptances, 1)
	require.Equal(t, copied.GetCanonical(), bundle.Backup.Canonical)
	require.Equal(t, signature(3), bundle.Backup.IdentitySignature)
	require.Len(t, bundle.Parts, transfer.MaxBundleParts)
	require.Equal(t, signature(1), bundle.Parts[0].IdentitySignature)
	require.Len(t, bundle.RecoveryKeys, 5)
	require.Equal(t, int64(1_800_000_000_000), bundle.DeadlineUnixMs)

	nilAccount, nilAttempt := newRestoreIDs(), newRestoreIDs()
	nilAccount.account, nilAttempt.attempt = uuid.Nil, uuid.Nil

	carrying := wireRestorePart([]byte("part"), 1)
	carrying.SetBackup(wireShareBackup([]byte("copy"), 2))

	shortPart := wireRestorePart([]byte("part"), 1)
	shortPart.SetIdentitySignature(signature(1)[:63])

	shortCopy := wireShareBackup([]byte("copy"), 3)
	shortCopy.SetIdentitySignature(signature(3)[:63])

	noCertificate := restoreBundleFrame(id, manifest, copied, parts(2), keys(2))
	noCertificate.GetShareRestoreBundle().ClearAccountCertificate()

	emptyCertificate := restoreBundleFrame(id, manifest, copied, parts(2), keys(2))
	emptyCertificate.GetShareRestoreBundle().GetAccountCertificate().SetCertificateCanonical(nil)

	noDeadline := restoreBundleFrame(id, manifest, copied, parts(2), keys(2))
	noDeadline.GetShareRestoreBundle().SetAttemptDeadlineUnixMs(0)

	for name, wire := range map[string]*relayv1.HubFrame{
		"a manifest past its bound": restoreBundleFrame(id, overLong(account.MaxManifestCanonicalBytes, 0x4d),
			copied, parts(2), keys(2)),
		"a copy past its bound": restoreBundleFrame(id, manifest,
			wireShareBackup(overLong(backup.MaxShareBackupCanonicalBytes, 0x43), 3), parts(2), keys(2)),
		"a part past its bound": restoreBundleFrame(id, manifest, copied,
			[]*relayv1.ShareRestorePart{wireRestorePart(overLong(transfer.MaxRestorePartCanonicalBytes, 0x50), 1)},
			keys(2)),
		"a recovery key past its bound": restoreBundleFrame(id, manifest, copied, parts(2),
			[]*relayv1.RecoveryKeyAnnouncement{
				wireRecoveryKey(overLong(backup.MaxRecoveryKeyCanonicalBytes, 0x4b), 1), wireRecoveryKey([]byte("k"), 2),
			}),
		"no parts":                     restoreBundleFrame(id, manifest, copied, nil, keys(2)),
		"five parts":                   restoreBundleFrame(id, manifest, copied, parts(transfer.MaxBundleParts+1), keys(2)),
		"one recovery key":             restoreBundleFrame(id, manifest, copied, parts(2), keys(1)),
		"six recovery keys":            restoreBundleFrame(id, manifest, copied, parts(2), keys(6)),
		"a part carrying a copy":       restoreBundleFrame(id, manifest, copied, []*relayv1.ShareRestorePart{carrying}, keys(2)),
		"a part signature of 63 bytes": restoreBundleFrame(id, manifest, copied, []*relayv1.ShareRestorePart{shortPart}, keys(2)),
		"a copy signature of 63 bytes": restoreBundleFrame(id, manifest, shortCopy, parts(2), keys(2)),
		"no copy":                      restoreBundleFrame(id, manifest, nil, parts(2), keys(2)),
		"no certificate":               noCertificate,
		"a certificate with no bytes":  emptyCertificate,
		"no deadline":                  noDeadline,
		"a zero account":               restoreBundleFrame(nilAccount, manifest, copied, parts(2), keys(2)),
		"a zero attempt":               restoreBundleFrame(nilAttempt, manifest, copied, parts(2), keys(2)),
		"no manifest":                  restoreBundleFrame(id, nil, copied, parts(2), keys(2)),
	} {
		decoded, err := decodeHubFrame(wire)
		requireRefusedBackup(t, decoded, err, name)
	}
}

// A part answers a request alone, the copy it was made from beside it only
// when the plane attached one; an attestation carries its own artifact. The
// bytes travel exactly as given, and an answer with no artifact is refused
// rather than sent.
func TestThePartAnswerCarriesTheCopyOnlyWhenAttached(t *testing.T) {
	t.Parallel()

	part := &pairing.SignedArtifact{Canonical: []byte("a signed part"), IdentitySignature: signature(7)}
	copied := &pairing.SignedArtifact{Canonical: []byte("the copy"), IdentitySignature: signature(8)}

	alone, err := encodeSignerFrame(pairing.SignerFrame{Kind: pairing.SignerFrameShareRestorePart, Artifact: part},
		testBackends())
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(alone))
	require.Equal(t, part.Canonical, alone.GetShareRestorePart().GetCanonical())
	require.Equal(t, part.IdentitySignature, alone.GetShareRestorePart().GetIdentitySignature())
	require.False(t, alone.GetShareRestorePart().HasBackup(), "a part sent alone carried a copy")

	attached, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameShareRestorePart, Artifact: part, Attached: copied,
	}, testBackends())
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(attached))
	require.True(t, attached.GetShareRestorePart().HasBackup())
	require.Equal(t, copied.Canonical, attached.GetShareRestorePart().GetBackup().GetCanonical())
	require.Equal(t, copied.IdentitySignature, attached.GetShareRestorePart().GetBackup().GetIdentitySignature())

	attestation, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameShareRestoreAttestation, Artifact: part,
	}, testBackends())
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(attestation))
	require.Equal(t, part.Canonical, attestation.GetShareRestoreAttestation().GetCanonical())
	require.Equal(t, part.IdentitySignature, attestation.GetShareRestoreAttestation().GetIdentitySignature())

	for _, kind := range []pairing.SignerFrameKind{
		pairing.SignerFrameShareRestorePart, pairing.SignerFrameShareRestoreAttestation,
	} {
		_, err = encodeSignerFrame(pairing.SignerFrame{Kind: kind}, testBackends())
		require.ErrorIs(t, err, pairing.ErrUnmappableFrame, "%s with no artifact was encoded", kind)
	}
}

// inventoryRequestFrame is the hub's request for the copies of the account
// rawAccount names in the vault rawVault names.
func inventoryRequestFrame(rawVault, rawAccount []byte) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetBackupInventoryRequest(relayv1.BackupInventoryRequest_builder{
		VaultId: rawVault, AccountId: rawAccount,
	}.Build())

	return frame
}

// An inventory request decodes to its vault and account and nothing else. A
// zero id, an id of another length or a missing one is refused at decode,
// and the refused frame carries nothing but its kind.
func TestAnInventoryRequestDecodes(t *testing.T) {
	t.Parallel()

	vaultID, accountID := uuid.New(), uuid.New()

	decoded, err := decodeHubFrame(inventoryRequestFrame(vaultID[:], accountID[:]))
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &pairing.BackupFrame{
		Class: pairing.BackupClassInventoryRequest, VaultID: ids.VaultID(vaultID), AccountID: ids.AccountID(accountID),
	}}, decoded)

	for name, wire := range map[string]*relayv1.HubFrame{
		"a zero vault":      inventoryRequestFrame(uuid.Nil[:], accountID[:]),
		"a zero account":    inventoryRequestFrame(vaultID[:], uuid.Nil[:]),
		"a short vault":     inventoryRequestFrame(vaultID[:15], accountID[:]),
		"a long account":    inventoryRequestFrame(vaultID[:], append(accountID[:], 0)),
		"no vault":          inventoryRequestFrame(nil, accountID[:]),
		"no account":        inventoryRequestFrame(vaultID[:], nil),
		"neither id at all": inventoryRequestFrame(nil, nil),
	} {
		decoded, err := decodeHubFrame(wire)
		requireRefusedBackup(t, decoded, err, name)
	}
}

// An inventory list travels as the contract's backup inventory: its vault,
// its account and every copy by seat and hash in the order listed, up to
// pairing.MaxInventoryEntries of them, an empty list included. A list the
// contract would refuse -- more copies than one list carries, a seat or a
// hash the contract does not admit, no vault or account, or none at all --
// is refused here rather than sent.
func TestAnInventoryListMapsToTheContract(t *testing.T) {
	t.Parallel()

	vaultID, accountID := ids.VaultID(uuid.New()), ids.AccountID(uuid.New())

	entries := make([]pairing.InventoryEntry, 0, pairing.MaxInventoryEntries+1)
	for index := range pairing.MaxInventoryEntries + 1 {
		entries = append(entries, pairing.InventoryEntry{
			Seat:       "urn:vks:seat:" + uuid.NewString(),
			BackupHash: "sha256:" + strings.Repeat(string("0123456789abcdef"[index%16]), 64),
		})
	}

	inventory := func(listed []pairing.InventoryEntry) pairing.SignerFrame {
		return pairing.SignerFrame{
			Kind:      pairing.SignerFrameBackupInventory,
			Inventory: &pairing.InventoryList{VaultID: vaultID, AccountID: accountID, Backups: listed},
		}
	}

	for _, listed := range [][]pairing.InventoryEntry{entries[:pairing.MaxInventoryEntries], nil} {
		wire, err := encodeSignerFrame(inventory(listed), testBackends())
		require.NoError(t, err)
		require.NoError(t, protovalidate.Validate(wire))

		got := wire.GetBackupInventory()
		require.Equal(t, vaultID.UUID().String(), uuid.UUID(got.GetVaultId()).String())
		require.Equal(t, accountID.UUID().String(), uuid.UUID(got.GetAccountId()).String())
		require.Len(t, got.GetBackups(), len(listed))

		for index, held := range got.GetBackups() {
			require.Equal(t, listed[index].Seat, held.GetSeat())
			require.Equal(t, listed[index].BackupHash, string(held.GetBackupHash()))
		}
	}

	badSeat := slices.Clone(entries[:1])
	badSeat[0].Seat = "urn:vks:seat:not-a-seat"
	badHash := slices.Clone(entries[:1])
	badHash[0].BackupHash = "sha256:short"

	noVault := inventory(nil)
	noVault.Inventory.VaultID = ids.VaultID{}
	noAccount := inventory(nil)
	noAccount.Inventory.AccountID = ids.AccountID{}

	for name, frame := range map[string]pairing.SignerFrame{
		"one copy more than a list carries": inventory(entries),
		"a malformed seat":                  inventory(badSeat),
		"a malformed hash":                  inventory(badHash),
		"no vault":                          noVault,
		"no account":                        noAccount,
		"no list":                           {Kind: pairing.SignerFrameBackupInventory},
	} {
		_, err := encodeSignerFrame(frame, testBackends())
		require.ErrorIs(t, err, pairing.ErrUnmappableFrame, "%s was encoded", name)
	}
}

// activationRequestFrame is a request of a self-test carrying challenge.
func activationRequestFrame(challenge []byte) *relayv1.HubFrame {
	attemptID, member := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetActivationRequest(relayv1.ActivationRequest_builder{
		AttemptId: attemptID[:], ChallengeCanonical: challenge, QuorumSignerIds: [][]byte{member[:]},
		AttemptDeadlineUnixMs: new(int64(900)),
	}.Build())

	return frame
}

// The challenge an activation request carries is bounded before anything
// decodes or hashes it: one byte past the bound is refused with its class
// and carries nothing inland, and the largest challenge the core validates
// fits.
func TestAnOversizedActivationChallengeIsUndecodable(t *testing.T) {
	t.Parallel()

	frame, err := decodeHubFrame(activationRequestFrame(
		bytes.Repeat([]byte{0x5a}, account.MaxActivationChallengeCanonicalBytes+1)))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "an oversized challenge must not end the process")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.Equal(t, pairing.ControlActivationRequest, frame.Control.Class)
	require.Empty(t, frame.Control.Canonical, "a refused challenge was carried inland")
	require.True(t, frame.Control.AttemptID.IsZero(), "a refused frame carried more than its class")
	require.Empty(t, frame.Control.QuorumSignerIDs, "a refused frame carried more than its class")

	largest := largestActivationChallenge(t).Canonical()
	require.LessOrEqual(t, len(largest), account.MaxActivationChallengeCanonicalBytes)

	control := decodedControl(t, activationRequestFrame(largest), pairing.ControlActivationRequest)
	require.Equal(t, largest, control.Canonical)
}

// largestActivationChallenge is the longest activation challenge the core
// validates: an uncompressed account key, the widest key epoch and a
// manifest hash of its full form.
func largestActivationChallenge(t *testing.T) *artifacts.ActivationChallenge {
	t.Helper()

	key, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	challenge := &artifacts.ActivationChallenge{
		Version: artifacts.ActivationChallengeVersion, AccountID: uuid.New(),
		AccountManifestHash: "sha256:" + strings.Repeat("f", 64), KeyEpoch: math.MaxUint64,
		AttemptID: uuid.New(), PublicKey: key.PubKey().SerializeUncompressed(),
		Nonce: bytes.Repeat([]byte{0x2b}, 32),
	}

	profile, known := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, known)
	require.NoError(t, challenge.Validate(profile))

	return challenge
}

// wireProof is a proof of a spent key epoch as the hub lists one: a signed
// certificate acceptance whose canonical bytes are canonical.
func wireProof(canonical []byte, tag byte) *relayv1.CertificateAcceptance {
	return relayv1.CertificateAcceptance_builder{Canonical: canonical, IdentitySignature: signature(tag)}.Build()
}

// wireProofs is count proofs, each with canonical bytes of its own.
func wireProofs(count int) []*relayv1.CertificateAcceptance {
	proofs := make([]*relayv1.CertificateAcceptance, 0, count)
	for i := range count {
		proofs = append(proofs, wireProof([]byte{'p', byte('a' + i)}, byte(i+1)))
	}

	return proofs
}

// The proofs of a spent key epoch a transfer's manifest lists reach the
// worker as the hub sent them, the largest proof the bound admits included;
// a manifest listing none carries none.
func TestAManifestCarriesItsProofs(t *testing.T) {
	t.Parallel()

	largest := filled(account.MaxAcceptanceBytes, 0x61)
	frame := accountManifestFrame([]byte("account-manifest"), 1)
	frame.GetAccountManifest().SetKeyEpoch(3)
	frame.GetAccountManifest().SetSpentEpochProofs([]*relayv1.CertificateAcceptance{
		wireProof([]byte("first proof"), 1), wireProof(largest, 2),
	})

	control := decodedControl(t, frame, pairing.ControlAccountManifest)
	require.Equal(t, uint64(3), control.KeyEpoch)
	require.Equal(t, []pairing.SignedArtifact{
		{Canonical: []byte("first proof"), IdentitySignature: signature(1)},
		{Canonical: largest, IdentitySignature: signature(2)},
	}, control.SpentEpochProofs)

	bare := decodedControl(t, accountManifestFrame([]byte("account-manifest"), 1), pairing.ControlAccountManifest)
	require.Empty(t, bare.SpentEpochProofs, "a manifest without proofs carried some")
}

// A manifest listing more proofs than a version has holders, or one proof
// past the bound of a signed acceptance, is refused at decode as a malformed
// field of its class, and so is a key generation listing any: the refusal
// keeps the account and attempt it names, and no proof travels inland.
func TestTooManyOrTooLargeProofsRefuseTheManifest(t *testing.T) {
	t.Parallel()

	generation := accountManifestFrame([]byte("account-manifest"), 0)
	generation.GetAccountManifest().SetKeyEpoch(0)

	for name, tc := range map[string]struct {
		frame  *relayv1.HubFrame
		proofs []*relayv1.CertificateAcceptance
	}{
		"six proofs": {accountManifestFrame([]byte("account-manifest"), 1), wireProofs(account.MaxSpentEpochProofs + 1)},
		"a proof past its bound": {
			accountManifestFrame([]byte("account-manifest"), 1),
			[]*relayv1.CertificateAcceptance{wireProof(overLong(account.MaxAcceptanceBytes, 0x61), 1)},
		},
		"a proof on a key generation": {generation, wireProofs(1)},
	} {
		frame := tc.frame
		frame.GetAccountManifest().SetSpentEpochProofs(tc.proofs)

		decoded, err := decodeHubFrame(frame)
		require.ErrorIs(t, err, pairing.ErrUndecodableFrame, name)
		require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, name)
		require.Equal(t, pairing.ControlAccountManifest, decoded.Control.Class, name)
		require.False(t, decoded.Control.AccountID.IsZero(), "%s: the refusal lost the account it names", name)
		require.False(t, decoded.Control.AttemptID.IsZero(), "%s: the refusal lost the attempt it names", name)
		require.Empty(t, decoded.Control.SpentEpochProofs, "%s: a refused proof was carried inland", name)
	}
}

// The proofs of a spent key epoch a restore request lists reach the
// transfers as the hub sent them; a request listing none carries none.
func TestARestoreRequestCarriesItsProofs(t *testing.T) {
	t.Parallel()

	id := newRestoreIDs()
	largest := filled(account.MaxAcceptanceBytes, 0x61)
	frame := restoreRequestFrame(id, []byte("manifest"), nil)
	frame.GetShareRestoreRequest().SetSpentEpochProofs([]*relayv1.CertificateAcceptance{
		wireProof([]byte("first proof"), 1), wireProof(largest, 2),
	})

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, []pairing.SignedArtifact{
		{Canonical: []byte("first proof"), IdentitySignature: signature(1)},
		{Canonical: largest, IdentitySignature: signature(2)},
	}, decoded.Backup.Request.SpentEpochProofs)

	bare, err := decodeHubFrame(restoreRequestFrame(id, []byte("manifest"), nil))
	require.NoError(t, err)
	require.Empty(t, bare.Backup.Request.SpentEpochProofs, "a request without proofs carried some")
}

// A restore request listing more proofs than a version has holders, or one
// proof past the bound of a signed acceptance, is refused at decode like
// any other malformed restore request: it carries nothing but its kind.
func TestTooManyOrTooLargeProofsRefuseTheRestoreRequest(t *testing.T) {
	t.Parallel()

	for name, proofs := range map[string][]*relayv1.CertificateAcceptance{
		"six proofs":             wireProofs(account.MaxSpentEpochProofs + 1),
		"a proof past its bound": {wireProof(overLong(account.MaxAcceptanceBytes, 0x61), 1)},
	} {
		frame := restoreRequestFrame(newRestoreIDs(), []byte("manifest"), nil)
		frame.GetShareRestoreRequest().SetSpentEpochProofs(proofs)

		decoded, err := decodeHubFrame(frame)
		requireRefusedBackup(t, decoded, err, name)
	}
}

// Only the session's settling of a reaction may send a frame's follower,
// and it splits the follower off before either frame is encoded: a frame
// that still carries one is the node's defect, refused here rather than
// sent without its follower.
func TestAFrameWithAFollowerIsNotEncoded(t *testing.T) {
	t.Parallel()

	refusal := &pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: &pairing.ProtocolError{Code: pairing.ErrorStaleAttempt, Message: "refused"},
	}

	_, err := encodeSignerFrame(*refusal, testBackends())
	require.NoError(t, err, "the follower alone is an ordinary frame")

	_, err = encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class:    pairing.ResponseCertificateAcceptance,
			Artifact: pairing.SignedArtifact{Canonical: []byte("acceptance"), IdentitySignature: signature(1)},
		},
		Follow: refusal,
	}, testBackends())
	require.ErrorIs(t, err, pairing.ErrUnmappableFrame)
}
