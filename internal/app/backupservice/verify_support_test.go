package backupservice_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// ── a round's copies ─────────────────────────────────────────────────────

// started runs an honest start of a new round and returns the round the
// node stored.
func (w *world) started(t *testing.T) backup.Round {
	t.Helper()

	frame := w.frame(t)

	outcome := w.start(t, frame)
	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)

	round, found := w.storedRound(t, w.account.ID, frame.RoundID)
	require.True(t, found)

	return round
}

// copyMaking is how copyWith makes a holder's copy: for seat (its own seat
// in the world's version when empty), from share (the holder's
// share of the world's account when nil), encrypted under the label of
// labelSeat (its own seat when empty), with change applied to the copy
// before it is signed.
type copyMaking struct {
	// seat, when set, is the seat the copy names, held or not.
	seat      string
	share     mpc.Material
	labelSeat string
	change    func(*artifacts.ShareBackup)
}

// copyOf is party's honest copy of its share for round, made and signed by
// party itself under the world's current version.
func (w *world) copyOf(t *testing.T, party backuptest.Party, round backup.Round) pairing.SignedArtifact {
	t.Helper()

	return w.copyWith(t, party, round, copyMaking{seat: "", share: nil, labelSeat: "", change: nil})
}

// copyWith is party's copy for round made as making says, signed by party.
func (w *world) copyWith(
	t *testing.T, party backuptest.Party, round backup.Round, making copyMaking,
) pairing.SignedArtifact {
	t.Helper()

	seat := making.seat
	if seat == "" {
		var seated bool

		seat, seated = w.current.SeatOf(party.ID.UUID())
		require.True(t, seated, "the party holds no seat in the world's version")
	}

	share := making.share
	if share == nil {
		share = w.account.Shares[party.ID]
	}

	labelSeat := making.labelSeat
	if labelSeat == "" {
		labelSeat = seat
	}

	setHash := round.KeySet.Hash()

	label, err := artifacts.BackupLabel(w.vaultID.UUID(), w.account.ID.UUID(), labelSeat, round.VaultHash, setHash)
	require.NoError(t, err)

	encrypted, err := party.Backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: w.current, KeySet: round.KeySet}, Label: label,
	}, share)
	require.NoError(t, err)

	value := artifacts.ShareBackup{
		Version: 0, VaultID: w.vaultID.UUID(), AccountID: w.account.ID.UUID(), Seat: seat,
		SignerID: party.ID.UUID(), VaultHash: round.VaultHash, KeySetHash: setHash, RoundID: round.RoundID.UUID(),
		OwnPublicShare: encrypted.OwnPublicShare, PublicShare: encrypted.PublicShare,
		Ciphertext: encrypted.Ciphertext, CreatedAtUnixMs: w.clock.now().UnixMilli(), IdentitySignature: nil,
	}

	if making.change != nil {
		making.change(&value)
	}

	signed, err := party.Custodian.SignShareBackup(t.Context(), value)
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// ownCopy is the node's own copy of round, as it published it.
func ownCopy(t *testing.T, round backup.Round) pairing.SignedArtifact {
	t.Helper()

	require.NotNil(t, round.OwnCopy)

	return pairing.SignedArtifact{
		Canonical: round.OwnCopy.Canonical, IdentitySignature: round.OwnCopy.IdentitySignature,
	}
}

// badSignature is signed with one byte of its signature changed.
func badSignature(signed pairing.SignedArtifact) pairing.SignedArtifact {
	signature := bytes.Clone(signed.IdentitySignature)
	signature[0] ^= 0x01

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signature}
}

// otherAccount is a second account certified on the vault's first version,
// whose shares are other shares of the same holders.
func (w *world) otherAccount(t *testing.T) backuptest.Account {
	t.Helper()

	holders := make([]backuptest.Party, 0, len(w.first.Participants))

	for _, participant := range w.first.Participants {
		index := slices.IndexFunc(w.all, func(p backuptest.Party) bool { return p.ID.UUID() == participant.SignerID })
		require.GreaterOrEqual(t, index, 0)

		holders = append(holders, w.all[index])
	}

	return backuptest.CertifiedAccount(t, holders, w.first, chains())
}

// copiesFrame is the frame that relays copies of round.
func copiesFrame(round backup.Round, copies ...pairing.SignedArtifact) pairing.BackupFrame {
	return pairing.BackupFrame{
		Class: pairing.BackupClassShareBackups, AccountID: round.AccountID, RoundID: round.RoundID,
		VaultHash: round.VaultHash, VaultID: ids.VaultID{}, KeySetHash: "",
		RecoveryKeys: nil, Certificate: nil, Backups: copies, Attestations: nil,
	}
}

// verify runs Verify with the service composed with options, at the world's
// clock.
func (w *world) verify(t *testing.T, frame pairing.BackupFrame, options ...roundsOption) backup.Outcome {
	t.Helper()

	outcome, err := w.rounds(t, w.clock.now, options...).Verify(t.Context(), frame)
	require.NoError(t, err)

	return outcome
}

// requireAttested checks that the node answered its attestation of round
// and that it lists exactly seats, each with the hash of the copy the
// frame carried for it.
func (w *world) requireAttested(
	t *testing.T, outcome backup.Outcome, round backup.Round, listed map[string]pairing.SignedArtifact,
) *artifacts.BackupAttestation {
	t.Helper()

	require.False(t, outcome.Refused, "refused: %s", outcome.Reason)
	require.Empty(t, outcome.Reason)
	require.NotNil(t, outcome.Answer)

	attestation, err := artifacts.DecodeBackupAttestation(outcome.Answer.Canonical)
	require.NoError(t, err)

	attestation.IdentitySignature = outcome.Answer.IdentitySignature
	require.NoError(t, attestation.Verify(w.self.Identity.IdentityPublicKey))

	require.Equal(t, w.vaultID.UUID(), attestation.VaultID)
	require.Equal(t, w.account.ID.UUID(), attestation.AccountID)
	require.Equal(t, round.VaultHash, attestation.VaultHash)
	require.Equal(t, round.KeySet.Hash(), attestation.KeySetHash)
	require.Equal(t, round.RoundID.UUID(), attestation.RoundID)
	require.Equal(t, w.self.ID.UUID(), attestation.SignerID)
	require.Equal(t, w.clock.now().UnixMilli(), attestation.CreatedAtUnixMs)

	want := make([]artifacts.BackupRef, 0, len(listed))

	for _, signed := range listed {
		copied, decodeErr := artifacts.DecodeShareBackup(signed.Canonical)
		require.NoError(t, decodeErr)

		want = append(want, artifacts.BackupRef{Seat: copied.Seat, BackupHash: copied.Hash()})
	}

	slices.SortFunc(want, func(a, b artifacts.BackupRef) int { return strings.Compare(a.Seat, b.Seat) })
	require.Equal(t, want, attestation.Backups)

	stored, found := w.storedRound(t, round.AccountID, round.RoundID)
	require.True(t, found)
	require.Equal(t, backup.RoundStateAttested, stored.State)
	require.Equal(t, outcome.Answer, stored.Attestation)

	copies := w.copiesOf(t, round)
	require.Len(t, copies, len(listed))

	for _, held := range copies {
		signed, listedSeat := listed[held.Seat]
		require.True(t, listedSeat, "a copy of an unlisted seat is stored")
		require.Equal(t, signed.Canonical, held.Artifact.Canonical)
		require.Equal(t, signed.IdentitySignature, held.Artifact.IdentitySignature)
	}

	return attestation
}

// seatOf is party's seat in the world's current version.
func (w *world) seatOf(t *testing.T, party backuptest.Party) string {
	t.Helper()

	seat, seated := w.current.SeatOf(party.ID.UUID())
	require.True(t, seated)

	return seat
}

// leaving is the version after the world's first one that gives the node's
// seat to D, accepted by A and C.
func (w *world) leaving(t *testing.T) artifacts.LineageEntry {
	t.Helper()

	alice, carol, dave := w.all[0], w.all[2], w.all[3]

	return backuptest.Successor(t, w.first, []backuptest.Party{alice, carol}, dave, w.self.ID)
}

// ── what the node's database holds ───────────────────────────────────────

func (nd *node) copiesOf(t *testing.T, round backup.Round) []backup.Copy {
	t.Helper()

	var copies []backup.Copy

	nd.read(t, func(ctx context.Context) {
		var err error

		copies, err = postgres.NewBackupRepo(nd.owner).Copies(ctx, round.AccountID, round.RoundID)
		require.NoError(t, err)
	})

	return copies
}

func (nd *node) pinsOf(t *testing.T, accountID ids.AccountID) []backup.Pin {
	t.Helper()

	var pins []backup.Pin

	nd.read(t, func(ctx context.Context) {
		var err error

		pins, err = postgres.NewBackupRepo(nd.owner).Pins(ctx, accountID)
		require.NoError(t, err)
	})

	return pins
}

// pinnedSeats is the seats of the account the node pinned, ascending.
func (nd *node) pinnedSeats(t *testing.T, accountID ids.AccountID) []string {
	t.Helper()

	pins := nd.pinsOf(t, accountID)

	seats := make([]string, 0, len(pins))
	for _, pin := range pins {
		seats = append(seats, pin.Seat)
	}

	slices.Sort(seats)

	return seats
}

// copyRows is how many copies and pins the node holds.
func (nd *node) copyRows(t *testing.T) [2]int {
	t.Helper()

	return [2]int{
		nd.count(t, "SELECT count(*) FROM backup_copies"),
		nd.count(t, "SELECT count(*) FROM backup_pins"),
	}
}

// ── doubles ──────────────────────────────────────────────────────────────

// verifyLibrary counts the library's checks of copies and of the node's own
// share, and keeps every share it was handed. verify, when set, runs in
// place of each check of a copy, with the library's own check to call;
// ownShare, when set, runs ahead of each read of the node's own public
// share, and failOwn is returned in place of it.
type verifyLibrary struct {
	backupservice.Library

	mu       sync.Mutex
	verified int
	owned    []*secret.Buf
	verify   func(ctx context.Context, req mpc.VerifyShareRequest, next func(context.Context) error) error
	ownShare func()
	failOwn  error
}

func (l *verifyLibrary) VerifyShare(ctx context.Context, req mpc.VerifyShareRequest) error {
	l.mu.Lock()
	l.verified++
	l.mu.Unlock()

	next := func(ctx context.Context) error { return l.Library.VerifyShare(ctx, req) }

	if l.verify != nil {
		return l.verify(ctx, req, next)
	}

	return next(ctx)
}

func (l *verifyLibrary) OwnPublicShare(ctx context.Context, material mpc.Material) ([]byte, error) {
	l.mu.Lock()
	l.owned = append(l.owned, material)
	l.mu.Unlock()

	if l.ownShare != nil {
		l.ownShare()
	}

	if l.failOwn != nil {
		return nil, l.failOwn
	}

	return l.Library.OwnPublicShare(ctx, material)
}

func (l *verifyLibrary) verifications() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.verified
}

func (l *verifyLibrary) ownShares() []*secret.Buf {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.owned)
}

func (l *verifyLibrary) calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.verified + len(l.owned)
}

// attestationSigner counts the attestations signed through it; before runs
// ahead of each.
type attestationSigner struct {
	backupservice.Signer

	signed atomic.Int32
	before func()
}

func (s *attestationSigner) SignBackupAttestation(
	ctx context.Context, value artifacts.BackupAttestation,
) (artifact.Signed, error) {
	s.signed.Add(1)

	if s.before != nil {
		s.before()
	}

	return s.Signer.SignBackupAttestation(ctx, value)
}

// failingCopies fails the recording of an attestation with fail.
type failingCopies struct {
	backupservice.CopyStore

	fail error
}

func (s failingCopies) RecordAttestation(
	_ context.Context, _ ids.AccountID, _ ids.RoundID, _ backup.Signed, _ []backup.Copy, _ time.Time,
) error {
	return s.fail
}

// heldNoIssue answers that the node holds none of its recovery key issues.
type heldNoIssue struct {
	backupservice.KeyStore
}

func (heldNoIssue) HeldOwn(context.Context, ids.VaultID) ([]uint64, error) { return nil, nil }
