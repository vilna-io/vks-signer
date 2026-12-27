package transfertest

import (
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// restoreDeadline is how long the restore of a seat is given.
const restoreDeadline = 10 * time.Minute

// Restoration is a seat of the world's account that a newcomer restored as
// its new holder, in a try at key epoch 1 unless RestoreSeatAt names
// another: the newcomer, the holders that keep their seats, the seat, the
// try's manifest and its attempt.
type Restoration struct {
	New       *Party
	Kept      []*Party
	Seat      string
	Manifest  artifacts.AccountManifest
	AttemptID ids.AttemptID
}

// RestoreSeat replaces lost with a newcomer and runs an honest restore of
// lost's seat for it: the newcomer keeps the account's certificate as
// history and admits the try through the manifest door, every kept holder
// issues its part from its own store, and the newcomer restores the share
// from the copy the first kept holder holds. The kept holders admit no try.
func (w *World) RestoreSeat(t *testing.T, lost *Party) Restoration {
	t.Helper()

	return w.RestoreSeatAt(t, lost, 1)
}

// RestoreSeatAt is RestoreSeat in a try at keyEpoch.
func (w *World) RestoreSeatAt(t *testing.T, lost *Party, keyEpoch uint64) Restoration {
	t.Helper()

	holders := w.Holders()
	kept := make([]*Party, 0, len(holders))

	for _, holder := range holders {
		if holder.ID != lost.ID {
			kept = append(kept, holder)
		}
	}

	seat := w.SeatOf(t, lost)
	newcomer := w.Replace(t, lost)

	recorded, err := w.Histories(t, newcomer).
		Record(t.Context(), w.Account.ID, *CertificateFrame(w.Account.Certificate))
	require.NoError(t, err)
	require.Equal(t, transfer.RecordedStored, recorded)

	manifest := w.Manifest(keyEpoch)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	admitted, err := w.Transfers(t, newcomer).AdmitManifest(t.Context(), w.Admission(manifest, attemptID))
	require.NoError(t, err)
	require.Nil(t, admitted.KeyAttestation, "the newcomer answered its try's manifest")
	require.Nil(t, admitted.Refusal, "the newcomer refused its try's manifest")
	require.Empty(t, admitted.Silent, "the newcomer did not admit its try's manifest")

	r := Restoration{New: newcomer, Kept: kept, Seat: seat, Manifest: manifest, AttemptID: attemptID}

	outcome, err := w.Transfers(t, newcomer).Restore(t.Context(), w.Bundle(t, r))
	require.NoError(t, err)
	require.NotNil(t, outcome.Attestation, "the newcomer answered no restore attestation")

	attestation, err := artifacts.DecodeShareRestoreAttestation(outcome.Attestation.Canonical)
	require.NoError(t, err)
	require.Empty(t, attestation.Refusal, "the newcomer refused the restore")

	return r
}

// Bundle is the bundle an honest hub assembles for the restore of r's seat
// in r's try: every kept holder issues its part from its own store through
// its request door, and the copy is the newest one of the seat the first
// kept holder holds, with the recovery keys of the holders the round ran
// among.
func (w *World) Bundle(t *testing.T, r Restoration) pairing.RestoreBundle {
	t.Helper()

	request := pairing.RestoreRequest{
		AccountID: w.Account.ID, AttemptID: r.AttemptID, Manifest: r.Manifest.Canonical(), Seat: r.Seat,
		BackupHash: w.copyHash(t, r.Kept[0], r.Seat), DeadlineUnixMs: time.Now().Add(restoreDeadline).UnixMilli(),
		IncludeBackup: false, Certificate: nil, SpentEpochProofs: nil,
	}

	parts := make([]pairing.SignedArtifact, 0, len(r.Kept))

	for _, issuer := range r.Kept {
		outcome, err := w.Transfers(t, issuer).Issue(t.Context(), request, w.Directory())
		require.NoError(t, err)
		require.NotNil(t, outcome.Part, "party %s answered no part", issuer.ID)
		parts = append(parts, pairing.SignedArtifact{
			Canonical: outcome.Part.Canonical, IdentitySignature: outcome.Part.IdentitySignature,
		})
	}

	copied := storedCopy(t, r.Kept[0], request.BackupHash)

	// The round's recovery keys: those of the holders it ran among, the
	// parties seated in the version the copy was made under.
	holders := w.roundHolders(t, copied)
	keys := make([]pairing.SignedArtifact, 0, len(holders))

	for _, holder := range holders {
		key, found, err := postgres.NewRecoveryKeyRepo(holder.Owner).Newest(t.Context(), w.VaultID())
		require.NoError(t, err)
		require.True(t, found)

		keys = append(keys, pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		})
	}

	return pairing.RestoreBundle{
		AccountID: w.Account.ID, AttemptID: r.AttemptID, Manifest: request.Manifest,
		Certificate: *CertificateFrame(w.Account.Certificate),
		Backup:      copied, Parts: parts, RecoveryKeys: keys, DeadlineUnixMs: request.DeadlineUnixMs,
	}
}

// roundHolders are the parties seated in the version of the vault's
// lineage that copied was made under, in the order of their signer ids.
func (w *World) roundHolders(t *testing.T, copied pairing.SignedArtifact) []*Party {
	t.Helper()

	decoded, err := artifacts.DecodeShareBackup(copied.Canonical)
	require.NoError(t, err)

	index := slices.IndexFunc(w.lineage, func(entry artifacts.LineageEntry) bool {
		return entry.Manifest.Hash() == decoded.VaultHash
	})
	require.GreaterOrEqual(t, index, 0, "the copy names no version of the vault's lineage")

	version := w.lineage[index].Manifest
	holders := make([]*Party, 0, len(version.Participants))

	for _, party := range w.Parties {
		if _, seated := version.SeatOf(party.ID.UUID()); seated {
			holders = append(holders, party)
		}
	}

	slices.SortFunc(holders, compareParties)

	return holders
}

// Admission is what the manifest door hands the transfer service for the
// manifest of a try under attemptID, from the world's certified key epoch.
func (w *World) Admission(manifest artifacts.AccountManifest, attemptID ids.AttemptID) transferservice.Admission {
	return transferservice.Admission{
		AccountID: w.Account.ID, AttemptID: attemptID, Manifest: manifest.Canonical(),
		BaseKeyEpoch: null.From(w.Account.Certificate.KeyEpoch), Certificate: nil, Proofs: nil,
	}
}

// copyHash is the hash of the newest copy of seat of the world's account
// party holds.
func (w *World) copyHash(t *testing.T, party *Party, seat string) string {
	t.Helper()

	var hash string
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
		SELECT backup_hash FROM backup_copies WHERE account_id = $1 AND seat = $2
		ORDER BY round_id DESC LIMIT 1`, w.Account.ID.UUID(), seat).Scan(&hash))

	return hash
}

// storedCopy is party's stored copy with backupHash as a frame carries it.
func storedCopy(t *testing.T, party *Party, backupHash string) pairing.SignedArtifact {
	t.Helper()

	var stored pairing.SignedArtifact
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT canonical, identity_signature FROM backup_copies WHERE backup_hash = $1", backupHash).
		Scan(&stored.Canonical, &stored.IdentitySignature))

	return stored
}
