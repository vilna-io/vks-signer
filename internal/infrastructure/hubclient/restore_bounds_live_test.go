//nolint:testpackage // decodes rendered restore frames with the unexported decodeHubFrame.
package hubclient

import (
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// The bounds a restore frame is decoded within admit every genuine one of
// the largest vault a node holds: five holders, any two of which sign, so
// the certificate carries every activation test and acceptance, the copy is
// encrypted to five recovery keys and the bundle carries a part of each of
// the other four seats. A request and a bundle made by real nodes for it --
// the copy and the announcements as they stored them, the parts as their
// own issuers answered them -- are rendered onto the wire and decoded
// without a refusal, every artifact whole. Each issuer's own answer, its part
// with the copy beside it, passes the outbound mapping and the contract's
// rules too: a refusal there would end the session.
func TestTheLargestGenuineRestoreFramesDecode(t *testing.T) {
	t.Parallel()

	world := transfertest.NewWorldOf(t, accessrule.MaxParticipants, backuptest.AnyTwo, transfertest.LayoutTwo)
	lost := world.Parties[len(world.Parties)-1]
	seat := world.SeatOf(t, lost)
	issuers := world.Parties[:len(world.Parties)-1]
	world.Replace(t, lost)

	var backupHash string
	require.NoError(t, issuers[0].Database.Owner.QueryRow(t.Context(),
		"SELECT backup_hash FROM backup_copies WHERE account_id = $1 AND seat = $2 ORDER BY round_id DESC LIMIT 1",
		world.Account.ID.UUID(), seat).Scan(&backupHash))

	manifest := world.Manifest(1)
	request := pairing.RestoreRequest{
		AccountID: world.Account.ID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		Manifest: manifest.Canonical(), Seat: seat, BackupHash: backupHash,
		DeadlineUnixMs: time.Now().Add(10 * time.Minute).UnixMilli(), IncludeBackup: true,
		Certificate: transfertest.CertificateFrame(world.Account.Certificate),
	}

	decodedRequest := decodedRestoreFrame(t, relaytest.ShareRestoreRequestFrame(request))
	require.Equal(t, &request, decodedRequest.Request)

	parts := make([]pairing.SignedArtifact, 0, len(issuers))

	var copied pairing.SignedArtifact

	for _, issuer := range issuers {
		outcome, err := world.Transfers(t, issuer).Issue(t.Context(), request, world.Directory())
		require.NoError(t, err)
		require.NotNil(t, outcome.Part, "party %s answered no part", issuer.ID)
		require.NotNil(t, outcome.Backup, "party %s attached no copy", issuer.ID)

		requireOutboundPart(t, outcome.Part.Canonical, outcome.Part.IdentitySignature,
			outcome.Backup.Canonical, outcome.Backup.IdentitySignature)

		parts = append(parts, pairing.SignedArtifact{
			Canonical: outcome.Part.Canonical, IdentitySignature: outcome.Part.IdentitySignature,
		})
		copied = pairing.SignedArtifact{
			Canonical:         outcome.Backup.Canonical,
			IdentitySignature: outcome.Backup.IdentitySignature,
		}
	}

	keys := make([]pairing.SignedArtifact, 0, len(world.Parties))

	for _, party := range world.Parties[:accessrule.MaxParticipants] {
		key, found, err := postgres.NewRecoveryKeyRepo(party.Owner).Newest(t.Context(), world.VaultID())
		require.NoError(t, err)
		require.True(t, found)

		keys = append(keys, pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		})
	}

	bundle := pairing.RestoreBundle{
		AccountID: world.Account.ID, AttemptID: request.AttemptID, Manifest: request.Manifest,
		Certificate: *request.Certificate, Backup: copied, Parts: parts, RecoveryKeys: keys,
		DeadlineUnixMs: request.DeadlineUnixMs,
	}

	decodedBundle := decodedRestoreFrame(t, relaytest.ShareRestoreBundleFrame(bundle))
	require.Equal(t, &bundle, decodedBundle.Bundle)
}

// decodedRestoreFrame decodes a restore frame that keeps the contract's
// rules, requiring no refusal.
func decodedRestoreFrame(t *testing.T, wire *relayv1.HubFrame) *pairing.BackupFrame {
	t.Helper()

	require.NoError(t, protovalidate.Validate(wire))

	decoded, err := decodeHubFrame(wire)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameBackup, decoded.Kind)
	require.NotNil(t, decoded.Backup)

	return decoded.Backup
}

// requireOutboundPart renders the node's share_restore_part frame for a part
// and the copy beside it, as the backup plane answers a request, and
// requires the outbound mapping to take it whole: it validates against the
// contract and carries the bytes as they were stored.
func requireOutboundPart(t *testing.T, part, partSignature, copied, copySignature []byte) {
	t.Helper()

	frame := pairing.SignerFrame{
		Kind:     pairing.SignerFrameShareRestorePart,
		Artifact: &pairing.SignedArtifact{Canonical: part, IdentitySignature: partSignature},
		Attached: &pairing.SignedArtifact{Canonical: copied, IdentitySignature: copySignature},
	}

	wire, err := encodeSignerFrame(frame, nil)
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(wire))

	sent := wire.GetShareRestorePart()
	require.Equal(t, part, sent.GetCanonical())
	require.Equal(t, partSignature, sent.GetIdentitySignature())
	require.Equal(t, copied, sent.GetBackup().GetCanonical())
	require.Equal(t, copySignature, sent.GetBackup().GetIdentitySignature())
}
