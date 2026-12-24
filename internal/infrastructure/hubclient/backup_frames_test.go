//nolint:testpackage // drives the unexported frame codecs (decodeHubFrame, encodeSignerFrame).
package hubclient

import (
	"bytes"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
)

// The three backup round frames a hub sends are read whole or not at all:
// every length is held to its bound before anything proportional to it is
// kept, and a frame that breaks one carries nothing inland but its kind.

// backupIDs are the identifiers one test's frames carry.
type backupIDs struct {
	account, round, vault uuid.UUID
	vaultHash, keySetHash string
}

func newBackupIDs() backupIDs {
	return backupIDs{
		account:    uuid.New(),
		round:      uuid.Must(uuid.NewV7()),
		vault:      uuid.New(),
		vaultHash:  "sha256:" + strings.Repeat("ab", 32),
		keySetHash: "sha256:" + strings.Repeat("cd", 32),
	}
}

func signature(tag byte) []byte { return bytes.Repeat([]byte{tag}, 64) }

func identityKey(tag byte) []byte { return bytes.Repeat([]byte{tag}, 32) }

func wireRecoveryKey(canonical []byte, tag byte) *relayv1.RecoveryKeyAnnouncement {
	return relayv1.RecoveryKeyAnnouncement_builder{Canonical: canonical, IdentitySignature: signature(tag)}.Build()
}

func wireShareBackup(canonical []byte, tag byte) *relayv1.ShareBackup {
	return relayv1.ShareBackup_builder{Canonical: canonical, IdentitySignature: signature(tag)}.Build()
}

func wireAttestation(canonical []byte, tag byte) *relayv1.SignedBackupAttestation {
	return relayv1.SignedBackupAttestation_builder{
		Canonical: canonical, IdentitySignature: signature(tag), IdentityPublicKey: identityKey(tag),
	}.Build()
}

func roundStartFrame(id backupIDs, keys []*relayv1.RecoveryKeyAnnouncement, certificate *relayv1.AccountCertificate,
) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetBackupRoundStart(relayv1.BackupRoundStart_builder{
		AccountId:           id.account[:],
		RoundId:             id.round[:],
		VaultHash:           []byte(id.vaultHash),
		RecoveryKeys:        keys,
		AccountCertificate:  certificate,
		RoundDeadlineUnixMs: new(int64(1_800_000_000_000)),
	}.Build())

	return frame
}

func shareBackupsFrame(id backupIDs, copies []*relayv1.ShareBackup) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetShareBackups(relayv1.ShareBackups_builder{
		AccountId: id.account[:], RoundId: id.round[:], VaultHash: []byte(id.vaultHash), Backups: copies,
	}.Build())

	return frame
}

func roundResultFrame(id backupIDs, attestations []*relayv1.SignedBackupAttestation) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetBackupRoundResult(relayv1.BackupRoundResult_builder{
		VaultId: id.vault[:], AccountId: id.account[:], RoundId: id.round[:],
		VaultHash: []byte(id.vaultHash), KeySetHash: []byte(id.keySetHash), Attestations: attestations,
	}.Build())

	return frame
}

func wireCertificate() *relayv1.AccountCertificate {
	return relayv1.AccountCertificate_builder{
		CertificateCanonical: []byte("certificate"),
		Acceptances: []*relayv1.CertificateAcceptance{
			relayv1.CertificateAcceptance_builder{
				Canonical:         []byte("acceptance"),
				IdentitySignature: signature(9),
			}.Build(),
		},
	}.Build()
}

func TestBackupFramesDecode(t *testing.T) {
	t.Parallel()

	id := newBackupIDs()

	t.Run("round start", func(t *testing.T) {
		t.Parallel()

		wire := roundStartFrame(id, []*relayv1.RecoveryKeyAnnouncement{
			wireRecoveryKey([]byte("key one"), 1), wireRecoveryKey([]byte("key two"), 2),
		}, wireCertificate())
		require.NoError(t, protovalidate.Validate(wire))

		decoded, err := decodeHubFrame(wire)
		require.NoError(t, err)
		require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &pairing.BackupFrame{
			Class:     pairing.BackupClassRoundStart,
			AccountID: ids.AccountID(id.account),
			RoundID:   ids.RoundID(id.round),
			VaultHash: id.vaultHash,
			RecoveryKeys: []pairing.SignedArtifact{
				{Canonical: []byte("key one"), IdentitySignature: signature(1)},
				{Canonical: []byte("key two"), IdentitySignature: signature(2)},
			},
			Certificate: &pairing.CertificateFrame{
				Canonical: []byte("certificate"),
				Acceptances: []pairing.SignedArtifact{
					{Canonical: []byte("acceptance"), IdentitySignature: signature(9)},
				},
			},
		}}, decoded)
	})

	t.Run("round start without a certificate", func(t *testing.T) {
		t.Parallel()

		wire := roundStartFrame(id, []*relayv1.RecoveryKeyAnnouncement{
			wireRecoveryKey([]byte("key one"), 1), wireRecoveryKey([]byte("key two"), 2),
		}, nil)
		require.NoError(t, protovalidate.Validate(wire))

		decoded, err := decodeHubFrame(wire)
		require.NoError(t, err)
		require.Nil(t, decoded.Backup.Certificate, "a start without a certificate carried one")
	})

	t.Run("share backups", func(t *testing.T) {
		t.Parallel()

		wire := shareBackupsFrame(id, []*relayv1.ShareBackup{
			wireShareBackup([]byte("copy one"), 3), wireShareBackup([]byte("copy two"), 4),
		})
		require.NoError(t, protovalidate.Validate(wire))

		decoded, err := decodeHubFrame(wire)
		require.NoError(t, err)
		require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &pairing.BackupFrame{
			Class:     pairing.BackupClassShareBackups,
			AccountID: ids.AccountID(id.account),
			RoundID:   ids.RoundID(id.round),
			VaultHash: id.vaultHash,
			Backups: []pairing.SignedArtifact{
				{Canonical: []byte("copy one"), IdentitySignature: signature(3)},
				{Canonical: []byte("copy two"), IdentitySignature: signature(4)},
			},
		}}, decoded)
	})

	t.Run("round result", func(t *testing.T) {
		t.Parallel()

		wire := roundResultFrame(id, []*relayv1.SignedBackupAttestation{
			wireAttestation([]byte("attestation one"), 5), wireAttestation([]byte("attestation two"), 6),
		})
		require.NoError(t, protovalidate.Validate(wire))

		decoded, err := decodeHubFrame(wire)
		require.NoError(t, err)
		require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup, Backup: &pairing.BackupFrame{
			Class:      pairing.BackupClassRoundResult,
			AccountID:  ids.AccountID(id.account),
			RoundID:    ids.RoundID(id.round),
			VaultHash:  id.vaultHash,
			VaultID:    ids.VaultID(id.vault),
			KeySetHash: id.keySetHash,
			Attestations: []pairing.SignedBackupAttestation{
				{
					Canonical:         []byte("attestation one"),
					IdentitySignature: signature(5),
					IdentityPublicKey: identityKey(5),
				},
				{
					Canonical:         []byte("attestation two"),
					IdentitySignature: signature(6),
					IdentityPublicKey: identityKey(6),
				},
			},
		}}, decoded)
	})
}

// requireRefusedBackup asserts a frame was refused with its kind and nothing
// else.
func requireRefusedBackup(t *testing.T, decoded pairing.HubFrame, err error, name string) {
	t.Helper()

	require.ErrorIs(t, err, pairing.ErrUndecodableFrame, "%s was not refused", name)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "%s reads as outside the contract", name)
	require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameBackup}, decoded, "%s carried something inland", name)
}

func TestBackupFrameBoundsAreCheckedBeforeDecoding(t *testing.T) {
	t.Parallel()

	keys := func(first *relayv1.RecoveryKeyAnnouncement) []*relayv1.RecoveryKeyAnnouncement {
		return []*relayv1.RecoveryKeyAnnouncement{first, wireRecoveryKey([]byte("key"), 2)}
	}

	attestations := func(first *relayv1.SignedBackupAttestation) []*relayv1.SignedBackupAttestation {
		return []*relayv1.SignedBackupAttestation{first, wireAttestation([]byte("attestation"), 2)}
	}

	nilAccount, nilRound, nilVault := newBackupIDs(), newBackupIDs(), newBackupIDs()
	nilAccount.account, nilRound.round, nilVault.vault = uuid.Nil, uuid.Nil, uuid.Nil

	id := newBackupIDs()
	shortSignature := wireRecoveryKey([]byte("key"), 1)
	shortSignature.SetIdentitySignature(signature(1)[:63])

	shortKey := wireAttestation([]byte("attestation"), 1)
	shortKey.SetIdentityPublicKey(identityKey(1)[:31])

	shortAttestationSignature := wireAttestation([]byte("attestation"), 1)
	shortAttestationSignature.SetIdentitySignature(signature(1)[:63])

	shortCopySignature := wireShareBackup([]byte("copy"), 1)
	shortCopySignature.SetIdentitySignature(signature(1)[:63])

	sixCopies := make([]*relayv1.ShareBackup, 0, 6)
	for index := range 6 {
		sixCopies = append(sixCopies, wireShareBackup([]byte("copy"), byte(index)))
	}

	emptyCertificate := wireCertificate()
	emptyCertificate.SetCertificateCanonical(nil)

	badAcceptance := wireCertificate()
	badAcceptance.GetAcceptances()[0].SetIdentitySignature(signature(1)[:63])

	cases := map[string]*relayv1.HubFrame{
		"a recovery key past its bound": roundStartFrame(id, keys(wireRecoveryKey(
			overLong(backup.MaxRecoveryKeyCanonicalBytes, 0x11), 1)), nil),
		"a recovery key signature of 63 bytes": roundStartFrame(id, keys(shortSignature), nil),
		"a certificate acceptance signature of 63 bytes": roundStartFrame(id, keys(wireRecoveryKey([]byte("k"), 1)),
			badAcceptance),
		"one recovery key": roundStartFrame(
			id,
			[]*relayv1.RecoveryKeyAnnouncement{wireRecoveryKey([]byte("k"), 1)},
			nil,
		),
		"a copy past its bound": shareBackupsFrame(id, []*relayv1.ShareBackup{
			wireShareBackup(overLong(backup.MaxShareBackupCanonicalBytes, 0x22), 1),
		}),
		"no copy":                              shareBackupsFrame(id, nil),
		"six copies":                           shareBackupsFrame(id, sixCopies),
		"a copy signature of 63 bytes":         shareBackupsFrame(id, []*relayv1.ShareBackup{shortCopySignature}),
		"an attestation signature of 63 bytes": roundResultFrame(id, attestations(shortAttestationSignature)),
		"an empty certificate canonical": roundStartFrame(id, keys(wireRecoveryKey([]byte("k"), 1)),
			emptyCertificate),
		"an attestation past its bound": roundResultFrame(id, attestations(wireAttestation(
			overLong(backup.MaxAttestationCanonicalBytes, 0x33), 1))),
		"an identity key of 31 bytes": roundResultFrame(id, attestations(shortKey)),
		"the nil account id of a start": roundStartFrame(
			nilAccount,
			keys(wireRecoveryKey([]byte("k"), 1)),
			nil,
		),
		"the nil round id of a start": roundStartFrame(nilRound, keys(wireRecoveryKey([]byte("k"), 1)), nil),
		"the nil account id of a copy list": shareBackupsFrame(
			nilAccount,
			[]*relayv1.ShareBackup{wireShareBackup([]byte("c"), 1)},
		),
		"the nil round id of a copy list": shareBackupsFrame(
			nilRound,
			[]*relayv1.ShareBackup{wireShareBackup([]byte("c"), 1)},
		),
		"the nil account id of a result": roundResultFrame(
			nilAccount,
			attestations(wireAttestation([]byte("a"), 1)),
		),
		"the nil round id of a result": roundResultFrame(
			nilRound,
			attestations(wireAttestation([]byte("a"), 1)),
		),
		"the nil vault id of a result": roundResultFrame(
			nilVault,
			attestations(wireAttestation([]byte("a"), 1)),
		),
		"an attestation with no canonical bytes": roundResultFrame(id, attestations(wireAttestation(nil, 1))),
	}

	for name, wire := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			decoded, err := decodeHubFrame(wire)
			requireRefusedBackup(t, decoded, err, name)
		})
	}

	// At the bounds every field decodes.
	atBounds := map[string]*relayv1.HubFrame{
		"round start": roundStartFrame(id, keys(wireRecoveryKey(
			bytes.Repeat([]byte{0x11}, backup.MaxRecoveryKeyCanonicalBytes), 1)), nil),
		"share backups": shareBackupsFrame(id, []*relayv1.ShareBackup{
			wireShareBackup(bytes.Repeat([]byte{0x22}, backup.MaxShareBackupCanonicalBytes), 1),
		}),
		"round result": roundResultFrame(id, attestations(wireAttestation(
			bytes.Repeat([]byte{0x33}, backup.MaxAttestationCanonicalBytes), 1))),
	}

	for name, wire := range atBounds {
		decoded, err := decodeHubFrame(wire)
		require.NoError(t, err, "%s at its bounds was refused", name)
		require.NotNil(t, decoded.Backup)
	}
}

// Read through Stream.Recv over the contract's own server: a backup frame
// breaking the contract's rules, whether or not the decoder could read it,
// carries nothing inland but its kind.
func TestABackupFrameOutsideTheContractCarriesNothingInland(t *testing.T) {
	t.Parallel()

	stream, relay := connectedStream(t)
	id := newBackupIDs()

	badHash := roundResultFrame(id, []*relayv1.SignedBackupAttestation{
		wireAttestation([]byte("a"), 1), wireAttestation([]byte("b"), 2),
	})
	badHash.GetBackupRoundResult().SetVaultHash([]byte("sha256:" + strings.Repeat("AB", 32)))

	noDeadline := roundStartFrame(id, []*relayv1.RecoveryKeyAnnouncement{
		wireRecoveryKey([]byte("k"), 1), wireRecoveryKey([]byte("l"), 2),
	}, nil)
	noDeadline.GetBackupRoundStart().ClearRoundDeadlineUnixMs()

	frames := map[string]*relayv1.HubFrame{
		"a result with an upper-case vault hash": badHash,
		"a start with no deadline":               noDeadline,
	}

	for _, name := range []protoreflect.Name{"backup_round_start", "share_backups", "backup_round_result"} {
		field := relaytest.HubFramePayload(t, name)
		frames["empty "+string(name)] = relaytest.EmptyPayload(t, field)
		frames["rule-breaking "+string(name)] = relaytest.RuleBreakingPayload(t, field)
	}

	for name, wire := range frames {
		require.Error(t, protovalidate.Validate(wire), "%s keeps the contract's rules", name)

		relay.Send(t, wire)

		decoded, err := stream.Recv()
		requireRefusedBackup(t, decoded, err, name)
	}
}

func TestTheThreeBackupSignerFramesEncode(t *testing.T) {
	t.Parallel()

	artifact := &pairing.SignedArtifact{Canonical: []byte("exact canonical bytes"), IdentitySignature: signature(7)}

	for _, tc := range []struct {
		kind pairing.SignerFrameKind
		read func(*relayv1.SignerFrame) wireArtifact
	}{
		{kind: pairing.SignerFrameRecoveryKeyAnnouncement, read: func(f *relayv1.SignerFrame) wireArtifact {
			return wireArtifact{
				f.GetRecoveryKeyAnnouncement().GetCanonical(), f.GetRecoveryKeyAnnouncement().GetIdentitySignature(),
			}
		}},
		{kind: pairing.SignerFrameShareBackup, read: func(f *relayv1.SignerFrame) wireArtifact {
			return wireArtifact{f.GetShareBackup().GetCanonical(), f.GetShareBackup().GetIdentitySignature()}
		}},
		{kind: pairing.SignerFrameBackupAttestation, read: func(f *relayv1.SignerFrame) wireArtifact {
			return wireArtifact{f.GetBackupAttestation().GetCanonical(), f.GetBackupAttestation().GetIdentitySignature()}
		}},
	} {
		kind, read := tc.kind, tc.read
		wire, err := encodeSignerFrame(pairing.SignerFrame{Kind: kind, Artifact: artifact}, testBackends())
		require.NoError(t, err, "%s", kind)
		require.NoError(t, protovalidate.Validate(wire), "%s breaks the contract", kind)

		got := read(wire)
		require.Equal(t, artifact.Canonical, got.Canonical, "%s did not carry its bytes", kind)
		require.Equal(t, artifact.IdentitySignature, got.Signature, "%s did not carry its signature", kind)

		// Round trip through the wire encoding the stream writes.
		raw, err := proto.Marshal(wire)
		require.NoError(t, err)

		back := &relayv1.SignerFrame{}
		require.NoError(t, proto.Unmarshal(raw, back))
		require.Equal(t, got, read(back), "%s changed on the wire", kind)

		_, err = encodeSignerFrame(pairing.SignerFrame{Kind: kind}, testBackends())
		require.ErrorIs(t, err, pairing.ErrUnmappableFrame, "%s with no artifact was encoded", kind)
	}
}
