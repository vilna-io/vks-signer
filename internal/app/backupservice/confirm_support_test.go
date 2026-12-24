package backupservice_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// ── a round's result ─────────────────────────────────────────────────────

// attestedWith starts a round and has the node verify and attest the copies
// of parties, its own published copy for itself, and returns the round as
// the node stored it.
func (w *world) attestedWith(t *testing.T, parties ...backuptest.Party) backup.Round {
	t.Helper()

	round := w.started(t)
	copies := make([]pairing.SignedArtifact, 0, len(parties))

	for _, party := range parties {
		if party.ID == w.self.ID {
			copies = append(copies, ownCopy(t, round))

			continue
		}

		copies = append(copies, w.copyOf(t, party, round))
	}

	outcome := w.verify(t, copiesFrame(round, copies...))
	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)

	stored, found := w.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateAttested, stored.State)

	return stored
}

// listOf is the list of copies the node attested in round.
func listOf(t *testing.T, round backup.Round) []artifacts.BackupRef {
	t.Helper()

	require.NotNil(t, round.Attestation)

	attestation, err := artifacts.DecodeBackupAttestation(round.Attestation.Canonical)
	require.NoError(t, err)

	return attestation.Backups
}

// attestationBy is party's signed attestation of round listing refs, with
// change applied before it is signed, paired with party's identity key.
func (w *world) attestationBy(
	t *testing.T, party backuptest.Party, round backup.Round, refs []artifacts.BackupRef,
	change func(*artifacts.BackupAttestation),
) pairing.SignedBackupAttestation {
	t.Helper()

	value := artifacts.BackupAttestation{
		Version: 0, VaultID: w.vaultID.UUID(), AccountID: round.AccountID.UUID(), VaultHash: round.VaultHash,
		KeySetHash: round.KeySet.Hash(), RoundID: round.RoundID.UUID(), SignerID: party.ID.UUID(),
		Backups: refs, CreatedAtUnixMs: w.clock.now().UnixMilli(), IdentitySignature: nil,
	}

	if change != nil {
		change(&value)
	}

	signed, err := party.Custodian.SignBackupAttestation(t.Context(), value)
	require.NoError(t, err)

	return pairing.SignedBackupAttestation{
		Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature,
		IdentityPublicKey: bytes.Clone(party.Identity.IdentityPublicKey),
	}
}

// ownAttestation is the node's own stored attestation of round as a result
// carries it.
func (w *world) ownAttestation(t *testing.T, round backup.Round) pairing.SignedBackupAttestation {
	t.Helper()

	require.NotNil(t, round.Attestation)

	return pairing.SignedBackupAttestation{
		Canonical: round.Attestation.Canonical, IdentitySignature: round.Attestation.IdentitySignature,
		IdentityPublicKey: bytes.Clone(w.self.Identity.IdentityPublicKey),
	}
}

// honestResult is the result of round in which every one of holders attests
// the list the node attested: the node's own stored attestation for
// itself, and each other holder's own signed attestation.
func (w *world) honestResult(t *testing.T, round backup.Round, holders []backuptest.Party) pairing.BackupFrame {
	t.Helper()

	refs := listOf(t, round)
	attestations := make([]pairing.SignedBackupAttestation, 0, len(holders))

	for _, holder := range holders {
		if holder.ID == w.self.ID {
			attestations = append(attestations, w.ownAttestation(t, round))

			continue
		}

		attestations = append(attestations, w.attestationBy(t, holder, round, refs, nil))
	}

	return resultFrame(round, attestations...)
}

// resultFrame is the frame that relays the result of round.
func resultFrame(round backup.Round, attestations ...pairing.SignedBackupAttestation) pairing.BackupFrame {
	return pairing.BackupFrame{
		Class: pairing.BackupClassRoundResult, AccountID: round.AccountID, RoundID: round.RoundID,
		VaultHash: round.VaultHash, VaultID: round.VaultID, KeySetHash: round.KeySet.Hash(),
		RecoveryKeys: nil, Certificate: nil, Backups: nil, Attestations: attestations,
	}
}

// result runs Confirm with the service composed with options, at the
// world's clock.
func (w *world) result(t *testing.T, frame pairing.BackupFrame, options ...roundsOption) backup.Outcome {
	t.Helper()

	outcome, err := w.rounds(t, w.clock.now, options...).Confirm(t.Context(), frame)
	require.NoError(t, err)

	return outcome
}

// confirmedHonestly has every holder of the world's current version attest
// round, runs the result and checks that the node confirmed it.
func (w *world) confirmedHonestly(t *testing.T, round backup.Round) {
	t.Helper()

	w.requireConfirmed(t, w.result(t, w.honestResult(t, round, w.members)), round)
}

// requireConfirmed checks that the node answered nothing and stored round
// confirmed, with the result it was handed.
func (w *world) requireConfirmed(t *testing.T, outcome backup.Outcome, round backup.Round) {
	t.Helper()

	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)
	require.Empty(t, outcome.Reason)
	require.Nil(t, outcome.Answer)

	stored, found := w.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateConfirmed, stored.State)
	require.NotEmpty(t, stored.Result)
	require.True(t, stored.ConfirmedAt.Valid)
}

// requireStillAttested checks that round is stored attested, with no
// result.
func (w *world) requireStillAttested(t *testing.T, round backup.Round) {
	t.Helper()

	stored, found := w.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateAttested, stored.State)
	require.Empty(t, stored.Result)
}

// copyHashes is the hash of every copy the node holds of round, by seat.
func (w *world) copyHashes(t *testing.T, round backup.Round) map[string]string {
	t.Helper()

	hashes := map[string]string{}
	for _, held := range w.copiesOf(t, round) {
		hashes[held.Seat] = held.BackupHash
	}

	return hashes
}

// copiesSnapshot is the seat and hash of every copy the node holds of each
// of rounds, by round.
func (w *world) copiesSnapshot(t *testing.T, rounds []backup.Round) map[ids.RoundID]map[string]string {
	t.Helper()

	snapshot := make(map[ids.RoundID]map[string]string, len(rounds))
	for _, round := range rounds {
		snapshot[round.RoundID] = w.copyHashes(t, round)
	}

	return snapshot
}

// confirmationPayload is the payload the node's confirmation event of round
// carries: the hash of its own attestation as a stored signed artifact.
func confirmationPayload(round backup.Round) string {
	return artifact.Hash(artifact.Signed{
		Canonical: round.Attestation.Canonical, IdentitySignature: round.Attestation.IdentitySignature,
	}.Encode())
}

// ── doubles ──────────────────────────────────────────────────────────────

// failingResults fails the deletion of older copies with fail, after the
// round was moved to confirmed in the same unit.
type failingResults struct {
	backupservice.ResultStore

	fail error
}

func (s failingResults) DeleteOlderCopies(
	context.Context, ids.AccountID, ids.RoundID, []string,
) (int64, error) {
	return 0, s.fail
}

// failingAuditor fails every append with fail.
type failingAuditor struct {
	fail error
}

func (a failingAuditor) Append(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return nil, a.fail
}

// beforeUnit runs before ahead of the first unit the service opens, once
// its consistent reads are done.
type beforeUnit struct {
	backupservice.Manager

	before func()
	ran    bool
}

func (m *beforeUnit) DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error {
	if !m.ran {
		m.ran = true
		m.before()
	}

	return m.Manager.DoOutermost(ctx, fn)
}
