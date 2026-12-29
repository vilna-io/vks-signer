package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// accountRounds is one account of one vault the node backs up, with the
// helpers that store its rounds the way the signer process does.
type accountRounds struct {
	store   *backupStore
	vault   *vault.Vault
	account ids.AccountID
	signers map[string]ids.SignerID
}

// fixtureSeats are the seats of every round of a fixture, in the order of
// their bytes ("Z" sorts before "a" as bytes).
func fixtureSeats() []string { return []string{"Z-seat", "a-seat", "b-seat"} }

func (s *backupStore) backupAccount(t *testing.T, owner *vault.Vault) *accountRounds {
	t.Helper()

	fixture := &accountRounds{
		store: s, vault: owner, account: ids.AccountID(uuid.Must(uuid.NewV7())),
		signers: make(map[string]ids.SignerID, len(fixtureSeats())),
	}
	for _, seat := range fixtureSeats() {
		fixture.signers[seat] = ids.NewSignerID()
	}

	s.asWorker(t, owner.VaultID, func(ctx context.Context) error {
		return s.backups.PutAccount(ctx, backup.AccountRounds{
			AccountID: fixture.account, VaultID: owner.VaultID, GreatestRoundID: roundAt(1),
		}, s.now)
	})

	return fixture
}

// roundAt is a UUIDv7-shaped round id whose order as bytes is n's.
func roundAt(n byte) ids.RoundID {
	return ids.RoundID(uuid.MustParse(fmt.Sprintf("0190a0b1-0000-7000-8000-0000000000%02x", n)))
}

func (f *accountRounds) keySet(vaultHash string) artifacts.RecoveryKeySet {
	set := artifacts.RecoveryKeySet{VaultID: f.vault.VaultID.UUID(), VaultHash: vaultHash}
	for index, seat := range fixtureSeats() {
		set.Entries = append(set.Entries, artifacts.RecoveryKeySetEntry{
			Seat: seat, SignerID: f.signers[seat].UUID(), Issue: uint64(index + 1),
			PublicKey: fixedBytes(byte(0x10+index), 65),
		})
	}

	return set
}

// started is a round the node starts under vaultHash, with its own copy.
func (f *accountRounds) started(roundID ids.RoundID, vaultHash string) backup.Round {
	return backup.Round{
		AccountID: f.account, RoundID: roundID, VaultID: f.vault.VaultID, VaultHash: vaultHash,
		KeySet: f.keySet(vaultHash), CertificateHash: hashOf("certificate " + f.account.String()),
		State:     backup.RoundStateStarted,
		OwnCopy:   &backup.Signed{Canonical: fixedBytes(0xc0, 300), IdentitySignature: fixedBytes(0xc1, 64)},
		StartedAt: f.store.now,
	}
}

func (f *accountRounds) copyOf(roundID ids.RoundID, seat string) backup.Copy {
	return backup.Copy{
		AccountID: f.account, RoundID: roundID, Seat: seat, SignerID: f.signers[seat],
		BackupHash: hashOf("copy " + roundID.String() + " " + seat), OwnPublicShare: fixedBytes(0x02, 33),
		Artifact: backup.Signed{Canonical: fixedBytes(0xb0, 500), IdentitySignature: fixedBytes(0xb1, 64)},
	}
}

func attestationOf(roundID ids.RoundID) backup.Signed {
	return backup.Signed{Canonical: []byte("attestation " + roundID.String()), IdentitySignature: fixedBytes(0xa1, 64)}
}

func resultOf(roundID ids.RoundID) []backup.SignedAttestation {
	return []backup.SignedAttestation{
		{Canonical: []byte("one " + roundID.String()), IdentitySignature: fixedBytes(0xe1, 64),
			IdentityPublicKey: fixedBytes(0xe2, 32)},
		{Canonical: []byte("two " + roundID.String()), IdentitySignature: fixedBytes(0xe3, 64),
			IdentityPublicKey: fixedBytes(0xe4, 32)},
	}
}

func (f *accountRounds) do(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	f.store.asWorker(t, f.vault.VaultID, fn)
}

func (f *accountRounds) try(t *testing.T, fn func(ctx context.Context) error) error {
	t.Helper()

	return f.store.tryWorker(t, f.vault.VaultID, fn)
}

func (f *accountRounds) start(t *testing.T, roundID ids.RoundID, vaultHash string) backup.Round {
	t.Helper()

	round := f.started(roundID, vaultHash)
	f.do(t, func(ctx context.Context) error { return f.store.backups.InsertRound(ctx, round) })

	return round
}

func (f *accountRounds) attest(t *testing.T, roundID ids.RoundID, seats ...string) {
	t.Helper()

	copies := make([]backup.Copy, 0, len(seats))
	for _, seat := range seats {
		copies = append(copies, f.copyOf(roundID, seat))
	}

	f.do(t, func(ctx context.Context) error {
		return f.store.backups.RecordAttestation(ctx, f.account, roundID, attestationOf(roundID), copies,
			f.store.now.Add(time.Minute))
	})
}

func (f *accountRounds) confirm(t *testing.T, roundID ids.RoundID) {
	t.Helper()

	f.do(t, func(ctx context.Context) error {
		return f.store.backups.Confirm(ctx, f.account, roundID, resultOf(roundID), f.store.now.Add(time.Hour))
	})
}

// attested starts a round and attests the given seats' copies.
func (f *accountRounds) attested(t *testing.T, roundID ids.RoundID, vaultHash string, seats ...string) {
	t.Helper()

	f.start(t, roundID, vaultHash)
	f.attest(t, roundID, seats...)
}

func (f *accountRounds) pin(t *testing.T, seat string) {
	t.Helper()

	f.do(t, func(ctx context.Context) error {
		pinned, err := f.store.backups.InsertPin(ctx, backup.Pin{
			AccountID: f.account, Seat: seat, OwnPublicShare: fixedBytes(0x03, 33), PinnedAt: f.store.now,
		})
		require.True(t, pinned)

		return err
	})
}

func (f *accountRounds) round(t *testing.T, roundID ids.RoundID) (backup.Round, bool) {
	t.Helper()

	var (
		round backup.Round
		found bool
	)

	f.do(t, func(ctx context.Context) error {
		var err error
		round, found, err = f.store.backups.Round(ctx, f.account, roundID)

		return err
	})

	return round, found
}

func (f *accountRounds) seatsOf(t *testing.T, roundID ids.RoundID) []string {
	t.Helper()

	copies, err := f.store.backups.Copies(t.Context(), f.account, roundID)
	require.NoError(t, err)

	seats := make([]string, 0, len(copies))
	for _, value := range copies {
		seats = append(seats, value.Seat)
	}

	return seats
}

// A round moves started, attested, confirmed and is read back as stored at
// each step: its key set (in the order of the seats' bytes), certificate,
// own copy, attestation, copies and result.
func TestBackupRoundsRoundTrip(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	_, found := fixture.round(t, roundAt(2))
	require.False(t, found)

	want := fixture.start(t, roundAt(2), hash)

	got, found := fixture.round(t, roundAt(2))
	require.True(t, found)
	require.Equal(t, want, got)
	require.Equal(t, want.KeySet.Hash(), got.Target().KeySetHash)

	fixture.attest(t, roundAt(2), "a-seat", "Z-seat")
	want.State = backup.RoundStateAttested
	want.Attestation = new(attestationOf(roundAt(2)))
	want.AttestedAt = null.From(store.now.Add(time.Minute))

	got, _ = fixture.round(t, roundAt(2))
	require.Equal(t, want, got)

	copies, err := store.backups.Copies(t.Context(), fixture.account, roundAt(2))
	require.NoError(t, err)

	first := fixture.copyOf(roundAt(2), "Z-seat")
	first.StoredAt = store.now.Add(time.Minute)
	second := fixture.copyOf(roundAt(2), "a-seat")
	second.StoredAt = store.now.Add(time.Minute)
	require.Equal(t, []backup.Copy{first, second}, copies, "by seat bytes, stored at the attestation")

	fixture.confirm(t, roundAt(2))
	want.State = backup.RoundStateConfirmed
	want.Result = resultOf(roundAt(2))
	want.ConfirmedAt = null.From(store.now.Add(time.Hour))

	got, _ = fixture.round(t, roundAt(2))
	require.Equal(t, want, got)

	account := backup.AccountRounds{
		AccountID: fixture.account, VaultID: fixture.vault.VaultID, GreatestRoundID: roundAt(2),
		ConfirmedRoundID: null.From(roundAt(2)), ConfirmedTarget: null.From(got.Target().Key()),
	}
	fixture.do(t, func(ctx context.Context) error { return store.backups.PutAccount(ctx, account, store.now) })

	stored, found, err := store.backups.Account(t.Context(), fixture.account)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account, stored)

	_, found, err = store.backups.Account(t.Context(), ids.AccountID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.False(t, found)
}

// A holder without the account keeps the certificate file with the round; a
// round that is not started is never inserted.
func TestARoundIsInsertedStartedWithItsCertificateFile(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	withFile := fixture.started(roundAt(3), hash)
	withFile.CertificateFile = []byte("certificate file")
	withFile.OwnCopy = nil
	fixture.do(t, func(ctx context.Context) error { return store.backups.InsertRound(ctx, withFile) })

	got, found := fixture.round(t, roundAt(3))
	require.True(t, found)
	require.Equal(t, withFile, got)

	attested := fixture.started(roundAt(4), hash)
	attested.State = backup.RoundStateAttested
	attested.Attestation = new(attestationOf(roundAt(4)))
	err := fixture.try(t, func(ctx context.Context) error { return store.backups.InsertRound(ctx, attested) })
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Equal(t, 1, store.countRows(t, `SELECT count(*) FROM backup_rounds WHERE account_id = $1`,
		fixture.account.UUID()))
}

// A round only moves forward, one state at a time, and each move happens
// once: a move from any other state answers ErrRoundNotInState and changes
// nothing, the copies of a refused attestation included.
func TestARoundMovesOnlyForward(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")
	attest := func(roundID ids.RoundID) error {
		return fixture.try(t, func(ctx context.Context) error {
			return store.backups.RecordAttestation(ctx, fixture.account, roundID, attestationOf(roundID),
				[]backup.Copy{fixture.copyOf(roundID, "b-seat")}, store.now)
		})
	}
	confirm := func(roundID ids.RoundID) error {
		return fixture.try(t, func(ctx context.Context) error {
			return store.backups.Confirm(ctx, fixture.account, roundID, resultOf(roundID), store.now)
		})
	}

	require.ErrorIs(t, attest(roundAt(9)), postgres.ErrRoundNotInState, "no such round")
	require.ErrorIs(t, confirm(roundAt(9)), postgres.ErrRoundNotInState, "no such round")

	fixture.start(t, roundAt(2), hash)
	require.ErrorIs(t, confirm(roundAt(2)), postgres.ErrRoundNotInState, "a started round is not confirmed")

	started, _ := fixture.round(t, roundAt(2))
	require.Equal(t, backup.RoundStateStarted, started.State)

	fixture.attest(t, roundAt(2), "a-seat")
	require.ErrorIs(t, attest(roundAt(2)), postgres.ErrRoundNotInState, "an attested round is not attested again")

	// The refusal is swallowed and the unit commits, so a copy written before
	// the move was refused would stay.
	fixture.do(t, func(ctx context.Context) error {
		err := store.backups.RecordAttestation(ctx, fixture.account, roundAt(2), attestationOf(roundAt(2)),
			[]backup.Copy{fixture.copyOf(roundAt(2), "b-seat")}, store.now)
		require.ErrorIs(t, err, postgres.ErrRoundNotInState)

		return nil
	})
	require.Equal(t, []string{"a-seat"}, fixture.seatsOf(t, roundAt(2)), "the refused copies are not stored")

	fixture.confirm(t, roundAt(2))
	require.ErrorIs(t, attest(roundAt(2)), postgres.ErrRoundNotInState, "a confirmed round is not attested")
	require.ErrorIs(t, confirm(roundAt(2)), postgres.ErrRoundNotInState, "a confirmed round is not confirmed again")

	confirmed, _ := fixture.round(t, roundAt(2))
	require.Equal(t, backup.RoundStateConfirmed, confirmed.State)
	require.Equal(t, resultOf(roundAt(2)), confirmed.Result)
	require.Equal(t, null.From(store.now.Add(time.Hour)), confirmed.ConfirmedAt, "the first confirmation stays")
}

// An account has at most one started round; DeleteStarted removes it with
// its key set and leaves the attested rounds.
func TestDeleteStartedRemovesOnlyTheStartedRound(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, "a-seat")
	fixture.start(t, roundAt(3), hash)

	err := fixture.try(t, func(ctx context.Context) error {
		return store.backups.InsertRound(ctx, fixture.started(roundAt(4), hash))
	})
	require.ErrorIs(t, err, errorz.StorageFailure, "a second started round is refused")

	var deleted int64

	fixture.do(t, func(ctx context.Context) error {
		var deleteErr error
		deleted, deleteErr = store.backups.DeleteStarted(ctx, fixture.account)

		return deleteErr
	})
	require.Equal(t, int64(1), deleted)

	_, found := fixture.round(t, roundAt(3))
	require.False(t, found)
	_, found = fixture.round(t, roundAt(2))
	require.True(t, found)
	require.Equal(t, len(fixtureSeats()),
		store.countRows(t, `SELECT count(*) FROM backup_round_keys WHERE account_id = $1`, fixture.account.UUID()),
		"only the attested round's key set is left")
}

// The bound on unconfirmed rounds counts every stored attested round of one
// version and one certificate, older or newer than a confirmed one: neither
// a started nor a confirmed round, nor one of another version or of another
// certificate.
func TestCountUnconfirmedCountsTheAttestedRoundsOfAVersionAndACertificate(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	current := hashOf("version one")
	previous := hashOf("version zero")
	certificate := fixture.started(roundAt(1), current).CertificateHash
	left := hashOf("left certificate " + fixture.account.String())

	fixture.attested(t, roundAt(1), current, "a-seat")
	fixture.attested(t, roundAt(2), current, "a-seat")
	fixture.confirm(t, roundAt(2))
	fixture.attested(t, roundAt(3), current, "a-seat")
	fixture.attested(t, roundAt(4), previous, "a-seat")
	fixture.attestedUnder(t, roundAt(5), current, left, "a-seat")
	fixture.attested(t, roundAt(6), current, "a-seat")
	fixture.attested(t, roundAt(7), current, "a-seat")
	fixture.start(t, roundAt(8), current)

	counted, err := store.backups.CountUnconfirmed(t.Context(), fixture.account, current, certificate)
	require.NoError(t, err)
	require.Equal(t, int64(4), counted, "rounds 1, 3, 6 and 7")

	counted, err = store.backups.CountUnconfirmed(t.Context(), fixture.account, current, left)
	require.NoError(t, err)
	require.Equal(t, int64(1), counted, "round 5")
}

// attestedUnder starts a round under certificateHash and attests the given
// seats' copies.
func (f *accountRounds) attestedUnder(
	t *testing.T, roundID ids.RoundID, vaultHash, certificateHash string, seats ...string,
) {
	t.Helper()

	round := f.started(roundID, vaultHash)
	round.CertificateHash = certificateHash
	f.do(t, func(ctx context.Context) error { return f.store.backups.InsertRound(ctx, round) })
	f.attest(t, roundID, seats...)
}

func (f *accountRounds) deleteOlder(t *testing.T, roundID ids.RoundID, seats ...string) int64 {
	t.Helper()

	var deleted int64

	f.do(t, func(ctx context.Context) error {
		var err error
		deleted, err = f.store.backups.DeleteOlderCopies(ctx, f.account, roundID, seats)

		return err
	})

	return deleted
}

// A confirmation deletes the copies of the listed seats in older rounds
// only, older as bytes: a later round, another seat and the confirmed
// round itself keep theirs.
func TestDeleteOlderCopiesTouchesOnlyListedSeatsOfOlderRounds(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	// Stored out of their order: the later round first.
	fixture.attested(t, roundAt(0xf0), hash, fixtureSeats()...)
	fixture.attested(t, roundAt(0x0f), hash, fixtureSeats()...)
	fixture.attested(t, roundAt(0x20), hash, fixtureSeats()...)
	fixture.confirm(t, roundAt(0x20))

	require.Equal(t, int64(2), fixture.deleteOlder(t, roundAt(0x20), "Z-seat", "a-seat"))

	require.Equal(t, []string{"b-seat"}, fixture.seatsOf(t, roundAt(0x0f)))
	require.Equal(t, fixtureSeats(), fixture.seatsOf(t, roundAt(0x20)))
	require.Equal(t, fixtureSeats(), fixture.seatsOf(t, roundAt(0xf0)))

	other := store.backupAccount(t, fixture.vault)
	other.attested(t, roundAt(0x01), hash, "a-seat")
	fixture.deleteOlder(t, roundAt(0xf0), "a-seat")
	require.Equal(t, []string{"a-seat"}, other.seatsOf(t, roundAt(0x01)), "another account keeps its copies")
}

// An older copy goes only on the node's own confirmation of a newer round
// that holds a copy of the same seat: a round that is only attested, a round
// not stored, and a listed seat the confirmed round holds no copy of delete
// nothing.
func TestDeleteOlderCopiesNeedsAConfirmedRoundHoldingTheSeat(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, fixtureSeats()...)
	fixture.attested(t, roundAt(3), hash, fixtureSeats()...)
	fixture.attested(t, roundAt(4), hash, "a-seat")

	require.Equal(t, int64(0), fixture.deleteOlder(t, roundAt(3), fixtureSeats()...), "an attested round")
	require.Equal(t, int64(0), fixture.deleteOlder(t, roundAt(9), fixtureSeats()...), "a round not stored")
	require.Equal(t, fixtureSeats(), fixture.seatsOf(t, roundAt(2)))

	fixture.confirm(t, roundAt(4))
	require.Equal(t, int64(2), fixture.deleteOlder(t, roundAt(4), "a-seat", "b-seat"))
	require.Equal(t, []string{"Z-seat", "b-seat"}, fixture.seatsOf(t, roundAt(2)),
		"the seat the confirmed round holds no copy of keeps its older copy")
	require.Equal(t, []string{"Z-seat", "b-seat"}, fixture.seatsOf(t, roundAt(3)))
}

// Rounds holding no copy go, except the started round, the round kept and
// the newest the account's record names as confirmed.
func TestDeleteEmptyRoundsKeepsTheStartedAndTheNewestConfirmed(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, "a-seat")
	fixture.confirm(t, roundAt(2))
	fixture.attested(t, roundAt(3), hash, "a-seat")
	fixture.confirm(t, roundAt(3))
	fixture.attested(t, roundAt(4), hash, "a-seat", "b-seat")
	fixture.attested(t, roundAt(5), hash, "a-seat")
	fixture.confirm(t, roundAt(5))
	fixture.start(t, roundAt(6), hash)

	fixture.do(t, func(ctx context.Context) error {
		err := store.backups.PutAccount(ctx, backup.AccountRounds{
			AccountID: fixture.account, VaultID: fixture.vault.VaultID, GreatestRoundID: roundAt(6),
			ConfirmedRoundID: null.From(roundAt(3)), ConfirmedTarget: null.From("target"),
		}, store.now)
		if err != nil {
			return err
		}

		_, err = store.backups.DeleteOlderCopies(ctx, fixture.account, roundAt(5), []string{"a-seat"})

		return err
	})

	// The round kept holds no copy either, so only keep spares it.
	_, err := store.owner.Exec(t.Context(),
		`DELETE FROM backup_copies WHERE account_id = $1 AND round_id = $2`,
		fixture.account.UUID(), roundAt(5).UUID())
	require.NoError(t, err)

	var deleted int64

	fixture.do(t, func(ctx context.Context) error {
		var deleteErr error
		deleted, deleteErr = store.backups.DeleteEmptyRounds(ctx, fixture.account, roundAt(5))

		return deleteErr
	})
	require.Equal(t, int64(1), deleted, "only the round 2 holds no copy and is not protected")

	_, found := fixture.round(t, roundAt(2))
	require.False(t, found)

	for _, kept := range []ids.RoundID{roundAt(3), roundAt(4), roundAt(5), roundAt(6)} {
		_, found = fixture.round(t, kept)
		require.True(t, found, "round %s is kept", kept)
	}

	require.Equal(t, []string{"b-seat"}, fixture.seatsOf(t, roundAt(4)))
}

// A key entry rewritten after its round was stored changes the set the
// round names: the round no longer loads, for the worker nor the API.
func TestARoundWhoseKeySetWasAlteredDoesNotLoad(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, "a-seat")
	fixture.confirm(t, roundAt(2))

	_, err := store.owner.Exec(t.Context(),
		`UPDATE backup_round_keys SET public_key = $1 WHERE account_id = $2 AND seat = 'b-seat'`,
		fixedBytes(0x66, 65), fixture.account.UUID())
	require.NoError(t, err)

	err = fixture.try(t, func(ctx context.Context) error {
		_, _, roundErr := store.backups.Round(ctx, fixture.account, roundAt(2))

		return roundErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)

	err = store.apiUnit.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		_, roundsErr := store.apiBackups.ConfirmedRounds(ctx, fixture.vault.VaultID)

		return roundsErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)
}

// A pin is written once per account and seat: the first share stays.
func TestAPinIsKeptAsFirstWritten(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))

	fixture.pin(t, "a-seat")

	fixture.do(t, func(ctx context.Context) error {
		pinned, err := store.backups.InsertPin(ctx, backup.Pin{
			AccountID: fixture.account, Seat: "a-seat", OwnPublicShare: fixedBytes(0x09, 33), PinnedAt: store.now,
		})
		require.False(t, pinned)

		return err
	})

	pins, err := store.backups.Pins(t.Context(), fixture.account)
	require.NoError(t, err)
	require.Equal(t, []backup.Pin{{
		AccountID: fixture.account, Seat: "a-seat", OwnPublicShare: fixedBytes(0x03, 33), PinnedAt: store.now,
	}}, pins)
}

// An account stays in its vault, and a row that breaks a byte bound is
// refused as a storage failure with nothing written.
func TestBackupRowsKeepTheirBounds(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	other := store.acceptedVault(t)

	err := store.tryWorker(t, other.VaultID, func(ctx context.Context) error {
		return store.backups.PutAccount(ctx, backup.AccountRounds{
			AccountID: fixture.account, VaultID: other.VaultID, GreatestRoundID: roundAt(9),
		}, store.now)
	})
	require.ErrorIs(t, err, postgres.ErrAccountInAnotherVault)

	stored, _, err := store.backups.Account(t.Context(), fixture.account)
	require.NoError(t, err)
	require.Equal(t, fixture.vault.VaultID, stored.VaultID)
	require.Equal(t, roundAt(1), stored.GreatestRoundID)

	oversized := fixture.started(roundAt(2), hashOf("version one"))
	oversized.OwnCopy.Canonical = fixedBytes(0xc0, backup.MaxShareBackupCanonicalBytes+1)
	err = fixture.try(t, func(ctx context.Context) error { return store.backups.InsertRound(ctx, oversized) })
	require.ErrorIs(t, err, errorz.StorageFailure)

	postgresError, ok := errorsAsPg(err)
	require.True(t, ok)
	require.Equal(t, "backup_rounds_own_copy_canonical_check", postgresError.ConstraintName)
	require.Equal(t, 0, store.countRows(t, `SELECT count(*) FROM backup_rounds WHERE account_id = $1`,
		fixture.account.UUID()))
}

// The API reads the restorability facts: the held issues of a vault, its
// own included, and its confirmed rounds with their key sets, held seats,
// certificate hashes and certificate files. It cannot read a copy.
func TestTheAPIRoleReadsRestorabilityFacts(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	self := ids.NewSignerID()
	peer := ids.NewSignerID()

	require.True(t, store.insertKey(t, ownKey(accepted.VaultID, 1, store.now)))
	require.True(t, store.insertKey(t, ownKey(accepted.VaultID, 2, store.now)))

	seen := seenKey(accepted.VaultID, peer, 3, store.now)
	seen.HeldIssues = []uint64{2, 3}
	store.putSeen(t, seen)

	held := store.backupAccount(t, accepted)
	notHeld := store.backupAccount(t, accepted)
	hash := hashOf("version one")

	held.attested(t, roundAt(2), hash, "a-seat", "Z-seat")
	held.confirm(t, roundAt(2))
	held.attested(t, roundAt(3), hash, "a-seat")

	withFile := notHeld.started(roundAt(4), hash)
	withFile.CertificateFile = []byte("certificate file")
	notHeld.do(t, func(ctx context.Context) error { return store.backups.InsertRound(ctx, withFile) })
	notHeld.attest(t, roundAt(4), "b-seat")
	notHeld.confirm(t, roundAt(4))

	var (
		issues    backup.HeldIssues
		confirmed []backup.ConfirmedRound
	)

	require.NoError(t, store.apiUnit.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var err error

		issues, err = store.apiKeys.HeldIssues(ctx, accepted.VaultID, self)
		if err != nil {
			return err
		}

		confirmed, err = store.apiBackups.ConfirmedRounds(ctx, accepted.VaultID)

		return err
	}))

	require.Equal(t, backup.HeldIssues{self: {1, 2}, peer: {2, 3}}, issues)

	want := []backup.ConfirmedRound{
		{
			AccountID: held.account, RoundID: roundAt(2), VaultHash: hash, Keys: held.keySet(hash).Entries,
			Seats: []string{"Z-seat", "a-seat"}, CertificateHash: hashOf("certificate " + held.account.String()),
			CertificateFile: nil,
		},
		{
			AccountID: notHeld.account, RoundID: roundAt(4), VaultHash: hash, Keys: notHeld.keySet(hash).Entries,
			Seats: []string{"b-seat"}, CertificateHash: hashOf("certificate " + notHeld.account.String()),
			CertificateFile: []byte("certificate file"),
		},
	}
	if want[0].AccountID.Compare(want[1].AccountID) > 0 {
		want[0], want[1] = want[1], want[0]
	}

	require.Equal(t, want, confirmed)

	_, err := store.apiBackups.Copies(t.Context(), held.account, roundAt(2))
	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "a copy is not the API's to read: %v", err)
	require.Equal(t, insufficientPrivilegeCode, postgresError.Code)

	keyless := store.acceptedVault(t)

	var none backup.HeldIssues

	require.NoError(t, store.apiUnit.DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var readErr error
		none, readErr = store.apiKeys.HeldIssues(ctx, keyless.VaultID, self)

		return readErr
	}))
	require.Empty(t, none, "a vault without keys holds no issues")
}

const insufficientPrivilegeCode = "42501"

func errorsAsPg(err error) (*pgconn.PgError, bool) {
	return errors.AsType[*pgconn.PgError](err)
}

// The account record never moves back: a lower greatest round id leaves the
// stored one, and the newest confirmed round with its target moves only to a
// greater round id.
func TestAnAccountRecordNeverMovesBack(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	put := func(greatest ids.RoundID, confirmed null.Null[ids.RoundID], target null.Null[string]) backup.AccountRounds {
		fixture.do(t, func(ctx context.Context) error {
			return store.backups.PutAccount(ctx, backup.AccountRounds{
				AccountID: fixture.account, VaultID: fixture.vault.VaultID, GreatestRoundID: greatest,
				ConfirmedRoundID: confirmed, ConfirmedTarget: target,
			}, store.now)
		})

		stored, found, err := store.backups.Account(t.Context(), fixture.account)
		require.NoError(t, err)
		require.True(t, found)

		return stored
	}
	none, noTarget := null.Null[ids.RoundID]{}, null.Null[string]{}

	stored := put(roundAt(5), null.From(roundAt(4)), null.From("target four"))
	require.Equal(t, roundAt(5), stored.GreatestRoundID)
	require.Equal(t, null.From(roundAt(4)), stored.ConfirmedRoundID)

	stored = put(roundAt(3), null.From(roundAt(2)), null.From("target two"))
	require.Equal(t, roundAt(5), stored.GreatestRoundID, "a lower greatest round id leaves the stored one")
	require.Equal(t, null.From(roundAt(4)), stored.ConfirmedRoundID, "a lower confirmed round leaves the stored one")
	require.Equal(t, null.From("target four"), stored.ConfirmedTarget, "and its target")

	stored = put(roundAt(6), none, noTarget)
	require.Equal(t, roundAt(6), stored.GreatestRoundID)
	require.Equal(t, null.From(roundAt(4)), stored.ConfirmedRoundID, "no confirmed round clears nothing")
	require.Equal(t, null.From("target four"), stored.ConfirmedTarget)

	stored = put(roundAt(6), null.From(roundAt(6)), null.From("target six"))
	require.Equal(t, null.From(roundAt(6)), stored.ConfirmedRoundID)
	require.Equal(t, null.From("target six"), stored.ConfirmedTarget)
}

// A round is stored only under the vault the account's backup record names:
// a round of another vault, or of an account with no record, writes nothing.
func TestARoundIsStoredOnlyUnderTheAccountsVault(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	other := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	foreign := other.started(roundAt(2), hash)
	foreign.AccountID = fixture.account
	err := store.tryWorker(t, other.vault.VaultID, func(ctx context.Context) error {
		return store.backups.InsertRound(ctx, foreign)
	})
	require.ErrorIs(t, err, postgres.ErrAccountInAnotherVault)

	unknown := fixture.started(roundAt(3), hash)
	unknown.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
	err = fixture.try(t, func(ctx context.Context) error { return store.backups.InsertRound(ctx, unknown) })
	require.ErrorIs(t, err, postgres.ErrAccountInAnotherVault)

	accounts := uuidArray(fixture.account.UUID(), other.account.UUID(), unknown.AccountID.UUID())
	require.Equal(t, 0,
		store.countRows(t, `SELECT count(*) FROM backup_rounds WHERE account_id = ANY($1::uuid[])`, accounts))
	require.Equal(t, 0,
		store.countRows(t, `SELECT count(*) FROM backup_round_keys WHERE account_id = ANY($1::uuid[])`, accounts))
}

// A copy is found for a restore by its account, seat and backup hash, with
// the vault, version and key set of the round it was stored under, and only
// so: another seat, another hash or another account finds nothing. Whether
// the node holds a copy of a seat at all is answered for any round.
func TestACopyIsFoundForARestoreByItsSeatAndHash(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	other := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, "a-seat", "b-seat")
	other.attested(t, roundAt(3), hash, "a-seat")

	stored := fixture.copyOf(roundAt(2), "a-seat")
	set := fixture.keySet(hash)

	fixture.do(t, func(ctx context.Context) error {
		found, ok, err := store.backups.CopyForRestore(ctx, fixture.account, "a-seat", stored.BackupHash)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, stored.Artifact.Canonical, found.Copy.Canonical)
		require.Equal(t, stored.Artifact.IdentitySignature, found.Copy.IdentitySignature)
		require.Equal(t, roundAt(2), found.RoundID)
		require.Equal(t, fixture.vault.VaultID, found.VaultID)
		require.Equal(t, hash, found.VaultHash)
		require.Equal(t, set.Hash(), found.KeySetHash)
		require.Len(t, found.Keys, len(fixtureSeats()))

		for index, entry := range found.Keys {
			require.Equal(t, set.Entries[index].Seat, entry.Seat)
			require.Equal(t, ids.SignerID(set.Entries[index].SignerID), entry.SignerID)
			require.Equal(t, set.Entries[index].Issue, entry.Issue)
		}

		for _, missing := range []struct {
			account    ids.AccountID
			seat, hash string
		}{
			{fixture.account, "b-seat", stored.BackupHash},
			{fixture.account, "a-seat", hashOf("no such copy")},
			{other.account, "a-seat", stored.BackupHash},
		} {
			_, ok, err = store.backups.CopyForRestore(ctx, missing.account, missing.seat, missing.hash)
			require.NoError(t, err)
			require.False(t, ok)
		}

		held, err := store.backups.HasCopyOfSeat(ctx, fixture.account, "b-seat")
		require.NoError(t, err)
		require.True(t, held)

		held, err = store.backups.HasCopyOfSeat(ctx, fixture.account, "Z-seat")
		require.NoError(t, err)
		require.False(t, held)

		return nil
	})
}

// A copy whose round's stored key set no longer has the round's hash is not
// read for a restore.
func TestACopyWhoseKeySetWasAlteredIsNotReadForARestore(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	fixture.attested(t, roundAt(2), hashOf("version one"), "a-seat")

	_, err := store.owner.Exec(t.Context(),
		`UPDATE backup_round_keys SET issue = 9 WHERE account_id = $1 AND seat = 'b-seat'`, fixture.account.UUID())
	require.NoError(t, err)

	err = fixture.try(t, func(ctx context.Context) error {
		_, _, readErr := store.backups.CopyForRestore(ctx, fixture.account, "a-seat",
			fixture.copyOf(roundAt(2), "a-seat").BackupHash)

		return readErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)
}

// The inventory read lists the copies the node holds of one account, each by
// seat and backup hash, ordered by seat and then round, and only when the
// account's backup record names the vault asked for: another account of the
// vault, the account under another vault, and an account the node does not
// know are each an empty list.
func TestTheInventoryReadListsOneAccountOfOneVault(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	owner := store.acceptedVault(t)
	fixture := store.backupAccount(t, owner)
	sibling := store.backupAccount(t, owner)
	foreign := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.attested(t, roundAt(2), hash, "b-seat", "a-seat")
	fixture.attested(t, roundAt(3), hash, "a-seat")
	sibling.attested(t, roundAt(2), hash, "a-seat")
	foreign.attested(t, roundAt(2), hash, "Z-seat")

	listed := func(vaultID ids.VaultID, accountID ids.AccountID) []pairing.InventoryEntry {
		t.Helper()

		entries, err := store.backups.CopiesForInventory(t.Context(), vaultID, accountID)
		require.NoError(t, err)

		return entries
	}

	require.Equal(t, []pairing.InventoryEntry{
		{Seat: "a-seat", BackupHash: fixture.copyOf(roundAt(2), "a-seat").BackupHash},
		{Seat: "a-seat", BackupHash: fixture.copyOf(roundAt(3), "a-seat").BackupHash},
		{Seat: "b-seat", BackupHash: fixture.copyOf(roundAt(2), "b-seat").BackupHash},
	}, listed(owner.VaultID, fixture.account))

	require.Empty(t, listed(foreign.vault.VaultID, fixture.account), "an account was listed under another vault")
	require.Empty(t, listed(owner.VaultID, foreign.account), "another vault's account was listed under this one")
	require.Empty(t, listed(owner.VaultID, ids.AccountID(uuid.Must(uuid.NewV7()))), "an unknown account was listed")
	require.Len(t, listed(owner.VaultID, sibling.account), 1)
}

// The inventory read stops one row past what one list carries, so the
// caller can tell a full list from one that would be cut short without
// reading every copy.
func TestTheInventoryReadStopsOnePastTheList(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))

	seats := make([]string, 0, pairing.MaxInventoryEntries+10)
	for index := range cap(seats) {
		seats = append(seats, fmt.Sprintf("seat-%04d", index))
	}

	fixture.attested(t, roundAt(2), hashOf("version one"), seats...)

	entries, err := store.backups.CopiesForInventory(t.Context(), fixture.vault.VaultID, fixture.account)
	require.NoError(t, err)
	require.Len(t, entries, pairing.MaxInventoryEntries+1)
}

// attestWith attests the round with one copy of each seat, each carrying
// the own public share filled with the seat's byte.
func (f *accountRounds) attestWith(t *testing.T, roundID ids.RoundID, shares map[string]byte) {
	t.Helper()

	copies := make([]backup.Copy, 0, len(shares))
	for _, seat := range fixtureSeats() {
		fill, listed := shares[seat]
		if !listed {
			continue
		}

		stored := f.copyOf(roundID, seat)
		stored.OwnPublicShare = fixedBytes(fill, 33)
		copies = append(copies, stored)
	}

	f.do(t, func(ctx context.Context) error {
		return f.store.backups.RecordAttestation(ctx, f.account, roundID, attestationOf(roundID), copies,
			f.store.now.Add(time.Minute))
	})
}

// The seat shares are every own public share the node stores for a seat of
// the account, in the copies of every round and in the seat's pin, each
// once; another account's copies are not read, and a seat the node stores
// nothing for has no entry.
func TestSeatSharesReadEveryCopyAndPinOfTheAccount(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	fixture := store.backupAccount(t, store.acceptedVault(t))
	other := store.backupAccount(t, store.acceptedVault(t))
	hash := hashOf("version one")

	fixture.start(t, roundAt(2), hash)
	fixture.attestWith(t, roundAt(2), map[string]byte{"a-seat": 0x02, "b-seat": 0x02})
	fixture.start(t, roundAt(3), hash)
	fixture.attestWith(t, roundAt(3), map[string]byte{"a-seat": 0x04, "b-seat": 0x02})
	fixture.pin(t, "a-seat")
	fixture.pin(t, "Z-seat")
	other.start(t, roundAt(4), hash)
	other.attestWith(t, roundAt(4), map[string]byte{"a-seat": 0x05})

	shares, err := store.backups.SeatShares(t.Context(), fixture.account)
	require.NoError(t, err)
	require.Equal(t, map[string][][]byte{
		"Z-seat": {fixedBytes(0x03, 33)},
		"a-seat": {fixedBytes(0x02, 33), fixedBytes(0x03, 33), fixedBytes(0x04, 33)},
		"b-seat": {fixedBytes(0x02, 33)},
	}, shares)

	shares, err = store.backups.SeatShares(t.Context(), ids.AccountID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.Empty(t, shares)
}
