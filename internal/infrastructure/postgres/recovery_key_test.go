package postgres_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// backupStore is a migrated database with the recovery key and backup
// repositories of both runtime roles, beside the vault repositories that
// make the vaults they refer to.
type backupStore struct {
	*versionStore

	keys       *postgres.RecoveryKeyRepo
	apiKeys    *postgres.RecoveryKeyRepo
	backups    *postgres.BackupRepo
	apiBackups *postgres.BackupRepo
}

func newBackupStore(t *testing.T, testDB *testDatabase) *backupStore {
	t.Helper()

	store := newVersionStore(t, testDB)

	return &backupStore{
		versionStore: store,
		keys:         postgres.NewRecoveryKeyRepo(store.worker), apiKeys: postgres.NewRecoveryKeyRepo(store.api),
		backups: postgres.NewBackupRepo(store.worker), apiBackups: postgres.NewBackupRepo(store.api),
	}
}

// tryWorker runs fn in one signer-process unit after locking the vault and
// returns what the unit returned.
func (s *backupStore) tryWorker(t *testing.T, vaultID ids.VaultID, fn func(ctx context.Context) error) error {
	t.Helper()

	return s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := s.vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		return fn(ctx)
	})
}

// joinedVault is a vault the node joined through a final later version its
// managers accepted.
func (s *backupStore) joinedVault(t *testing.T) *vault.Vault {
	t.Helper()

	joining := s.joiningVault(t, s.now)
	final := s.proposal(t, joining.VaultID, joining.VaultHash, 1, vault.VersionStatusFinal, s.now)
	s.managerDecides(t, final, vault.InvitationStateAccepted)

	s.asWorker(t, joining.VaultID, func(ctx context.Context) error {
		joined, err := s.vaults.JoinChain(ctx, joining.VaultID, 1, s.now)
		require.Equal(t, int64(1), joined)

		return err
	})

	return s.reload(t, joining.VaultID)
}

// decidedVault is a first-version invitation its managers decided.
func (s *backupStore) decidedVault(t *testing.T, state vault.State) *vault.Vault {
	t.Helper()

	value := s.invitedVault(t)
	value.State = state
	value.DecidedAt = null.From(s.now)
	value.Acceptance = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: []byte("manager " + string(state)),
		ArtifactHash: hashOf("manager " + string(state) + " " + value.VaultHash), DecidedAt: s.now,
	}
	value.UpdatedAt = s.now

	s.asAPI(t, value.VaultID, func(ctx context.Context) error {
		affected, err := s.apiVaults.UpdateDecision(ctx, value)
		require.Equal(t, int64(1), affected)

		return err
	})

	return s.reload(t, value.VaultID)
}

// fixedBytes is n bytes of one value: the stored byte strings are opaque to
// the repositories, and only their length is checked.
func fixedBytes(value byte, n int) []byte {
	return bytes.Repeat([]byte{value}, n)
}

func ownKey(vaultID ids.VaultID, issue uint64, createdAt time.Time) backup.OwnKey {
	marker := byte(issue)

	return backup.OwnKey{
		VaultID: vaultID, Issue: issue, PublicKey: fixedBytes(marker, 65),
		Sealed: secret.Sealed{
			KDFVersion: 1, WrappedDEK: fixedBytes(0xd1, 40), DEKNonce: fixedBytes(0xd2, 12),
			Nonce: fixedBytes(0xd3, 12), Ciphertext: fixedBytes(0xd4, 48),
		},
		Announcement: backup.Signed{Canonical: fixedBytes(marker, 120), IdentitySignature: fixedBytes(0x5a, 64)},
		CreatedAt:    createdAt,
	}
}

func seenKey(vaultID ids.VaultID, signerID ids.SignerID, issue uint64, raisedAt time.Time) backup.SeenKey {
	marker := byte(0x80 + issue)

	return backup.SeenKey{
		VaultID: vaultID, SignerID: signerID, Issue: issue, PublicKey: fixedBytes(marker, 65),
		HeldIssues:   []uint64{issue},
		Announcement: backup.Signed{Canonical: fixedBytes(marker, 100), IdentitySignature: fixedBytes(0x5b, 64)},
		RaisedAt:     raisedAt,
	}
}

func (s *backupStore) insertKey(t *testing.T, key backup.OwnKey) bool {
	t.Helper()

	var inserted bool

	s.asWorker(t, key.VaultID, func(ctx context.Context) error {
		var err error
		inserted, err = s.keys.Insert(ctx, key)

		return err
	})

	return inserted
}

func (s *backupStore) putSeen(t *testing.T, seen backup.SeenKey) {
	t.Helper()

	s.asWorker(t, seen.VaultID, func(ctx context.Context) error { return s.keys.PutSeen(ctx, seen, s.now) })
}

// The node's own keys round-trip, the sealed key included; a second key of
// an issue is not stored over the first; Newest is the highest issue and
// HeldOwn every issue ascending.
func TestRecoveryKeysRoundTrip(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabase(t))
	accepted := store.acceptedVault(t)

	_, found, err := store.keys.Newest(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.False(t, found)

	first := ownKey(accepted.VaultID, 1, store.now)
	require.True(t, store.insertKey(t, first))

	again := ownKey(accepted.VaultID, 1, store.now.Add(time.Minute))
	again.PublicKey = fixedBytes(0x77, 65)
	require.False(t, store.insertKey(t, again), "an issue is stored once")

	second := ownKey(accepted.VaultID, 2, store.now.Add(time.Hour))
	require.True(t, store.insertKey(t, second))

	newest, found, err := store.keys.Newest(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, second, newest)

	held, err := store.keys.HeldOwn(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.Equal(t, []uint64{1, 2}, held)

	reused := ownKey(accepted.VaultID, 3, store.now)
	reused.PublicKey = first.PublicKey
	require.Error(t, store.tryWorker(t, accepted.VaultID, func(ctx context.Context) error {
		_, insertErr := store.keys.Insert(ctx, reused)

		return insertErr
	}), "a public key is not announced under a second issue")

	withKey, err := store.keys.VaultsWithKey(t.Context())
	require.NoError(t, err)
	require.Equal(t, []ids.VaultID{accepted.VaultID}, withKey)
}

// VaultsWithKey reads every vault with a key, across the pages it reads
// them in, once each and ascending by id.
func TestVaultsWithKeyListsEveryVaultOnce(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabase(t))

	const vaults = 300

	want := make([]ids.VaultID, 0, vaults)

	for range vaults {
		vaultID := store.invitedVault(t).VaultID

		// Two issues each, written directly: the listing must name a vault once.
		for _, number := range []int64{1, 2} {
			key := ownKey(vaultID, uint64(number), store.now)
			_, err := store.owner.Exec(t.Context(), `
				INSERT INTO recovery_keys (vault_id, issue, public_key, sealed_private_key,
				                           announcement_canonical, announcement_signature, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				vaultID.UUID(), number, key.PublicKey, key.Sealed.Encode(),
				key.Announcement.Canonical, key.Announcement.IdentitySignature, store.now)
			require.NoError(t, err)
		}

		want = append(want, vaultID)
	}

	got, err := store.keys.VaultsWithKey(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, got, "UUIDv7 ids are made ascending")
}

// The vaults due a key are those the node holds a seat in through a final
// version: an accepted first version or a joined later one. An invitation,
// a rejected or expired one, an undecided joining vault, a seat given up, a
// vault restored from a backup and a vault with a key are passed over. A page
// lists the vaults after the given id in the order of their ids, the zero id
// starting from the first, and the limit bounds it.
func TestVaultsWithoutKeySkipsRestoredReplacedAndUndecided(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabase(t))

	due := []ids.VaultID{
		store.acceptedVault(t).VaultID, store.joinedVault(t).VaultID,
		store.acceptedVault(t).VaultID, store.joinedVault(t).VaultID,
	}
	slices.SortFunc(due, ids.VaultID.Compare)

	store.invitedVault(t)
	store.decidedVault(t, vault.StateRejected)
	expired := repositoryTestVault(uuid.Must(uuid.NewV7()))
	insertVaultInState(t, store.testDB, store.vaults, expired, vault.StateExpired)
	store.joiningVault(t, store.now)

	replaced := store.acceptedVault(t)
	store.asWorker(t, replaced.VaultID, func(ctx context.Context) error {
		_, err := store.vaults.SetMembership(ctx, replaced.VaultID, vault.MembershipReplaced, store.now)

		return err
	})

	restored := store.acceptedVault(t)
	store.asWorker(t, restored.VaultID, func(ctx context.Context) error {
		_, err := store.vaults.SetRestoredFromBackup(ctx, restored.VaultID, true, store.now)

		return err
	})

	keyed := store.acceptedVault(t)
	require.True(t, store.insertKey(t, ownKey(keyed.VaultID, 1, store.now)))

	all, err := store.keys.VaultsWithoutKey(t.Context(), ids.VaultID{}, 10)
	require.NoError(t, err)
	require.Equal(t, due, all, "the zero id starts from the first vault, ascending by id")

	first, err := store.keys.VaultsWithoutKey(t.Context(), ids.VaultID{}, 1)
	require.NoError(t, err)
	require.Equal(t, due[:1], first, "the limit bounds the page")

	after, err := store.keys.VaultsWithoutKey(t.Context(), due[1], 10)
	require.NoError(t, err)
	require.Equal(t, due[2:], after, "a page starts after the given vault")

	past, err := store.keys.VaultsWithoutKey(t.Context(), due[3], 10)
	require.NoError(t, err)
	require.Empty(t, past)
}

// Seen holds one row per vault and signer: a newer announcement replaces it
// in place, and another signer or vault has its own.
func TestPutSeenKeepsOneRowPerVaultAndSigner(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	other := store.acceptedVault(t)
	signer := ids.NewSignerID()
	peer := ids.NewSignerID()

	store.putSeen(t, seenKey(accepted.VaultID, signer, 1, store.now))

	raised := seenKey(accepted.VaultID, signer, 2, store.now.Add(13*time.Hour))
	raised.HeldIssues = []uint64{1, 2}
	store.putSeen(t, raised)

	store.putSeen(t, seenKey(accepted.VaultID, peer, 1, store.now))
	store.putSeen(t, seenKey(other.VaultID, signer, 1, store.now))

	seen, err := store.keys.Seen(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.Len(t, seen, 2)

	bySigner := map[ids.SignerID]backup.SeenKey{seen[0].SignerID: seen[0], seen[1].SignerID: seen[1]}
	require.Equal(t, raised, bySigner[signer], "the newer announcement replaced the row")
	require.Equal(t, uint64(1), bySigner[peer].Issue)

	require.Equal(t, 3, store.countRows(t, `SELECT count(*) FROM recovery_keys_seen WHERE vault_id = ANY($1::uuid[])`,
		uuidArray(accepted.VaultID.UUID(), other.VaultID.UUID())))
}

// A conflict is recorded once per vault and signer, and a pin mismatch once
// per account and seat; neither is recorded for a row that does not exist.
func TestMarkConflictAndPinMismatchAnswerOnce(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	signer := ids.NewSignerID()

	mark := func(signerID ids.SignerID, at time.Time) bool {
		var marked bool

		store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
			var err error
			marked, err = store.keys.MarkConflict(ctx, accepted.VaultID, signerID, at)

			return err
		})

		return marked
	}

	require.False(t, mark(signer, store.now), "nothing seen from the signer")

	store.putSeen(t, seenKey(accepted.VaultID, signer, 1, store.now))
	require.True(t, mark(signer, store.now.Add(time.Minute)))
	require.False(t, mark(signer, store.now.Add(time.Hour)), "recorded once")

	seen, err := store.keys.Seen(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.Equal(t, null.From(store.now.Add(time.Minute)), seen[0].ConflictRecordedAt)

	fixture := store.backupAccount(t, accepted)
	pinMismatch := func(seat string, at time.Time) bool {
		var marked bool

		store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
			var markErr error
			marked, markErr = store.backups.MarkPinMismatch(ctx, fixture.account, seat, at)

			return markErr
		})

		return marked
	}

	require.False(t, pinMismatch("seat-1", store.now), "the seat is not pinned")

	fixture.pin(t, "seat-1")
	require.True(t, pinMismatch("seat-1", store.now.Add(time.Minute)))
	require.False(t, pinMismatch("seat-1", store.now.Add(time.Hour)), "recorded once")

	pins, err := store.backups.Pins(t.Context(), fixture.account)
	require.NoError(t, err)
	require.Len(t, pins, 1)
	require.Equal(t, null.From(store.now.Add(time.Minute)), pins[0].MismatchRecordedAt)
}

// A recorded conflict is never cleared by a later announcement, and an
// announcement of a lower issue than the one recorded writes nothing.
func TestPutSeenKeepsTheConflictAndRefusesALowerIssue(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	signer := ids.NewSignerID()

	store.putSeen(t, seenKey(accepted.VaultID, signer, 2, store.now))
	store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
		_, err := store.keys.MarkConflict(ctx, accepted.VaultID, signer, store.now.Add(time.Minute))

		return err
	})

	raised := seenKey(accepted.VaultID, signer, 3, store.now.Add(13*time.Hour))
	store.putSeen(t, raised)

	err := store.tryWorker(t, accepted.VaultID, func(ctx context.Context) error {
		return store.keys.PutSeen(ctx, seenKey(accepted.VaultID, signer, 1, store.now), store.now)
	})
	require.ErrorIs(t, err, postgres.ErrLowerIssue)

	seen, err := store.keys.Seen(t.Context(), accepted.VaultID)
	require.NoError(t, err)
	require.Len(t, seen, 1)
	require.Equal(t, uint64(3), seen[0].Issue, "the lower issue wrote nothing")
	require.Equal(t, raised.PublicKey, seen[0].PublicKey)
	require.Equal(t, null.From(store.now.Add(time.Minute)), seen[0].ConflictRecordedAt, "the conflict stays")
}

// Nothing is recorded for a vault the node is still joining: no key, no
// announcement and no backup account, so the eviction of an undecided
// joining vault still deletes it.
func TestNothingIsRecordedForAJoiningVault(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabase(t))
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	target := store.joiningVault(t, minute(-1))
	for index := 1; index < vault.MaxUndecidedJoining; index++ {
		store.joiningVault(t, minute(index))
	}

	writes := map[string]func(ctx context.Context) error{
		"recovery key": func(ctx context.Context) error {
			_, err := store.keys.Insert(ctx, ownKey(target.VaultID, 1, store.now))

			return err
		},
		"seen announcement": func(ctx context.Context) error {
			return store.keys.PutSeen(ctx, seenKey(target.VaultID, ids.NewSignerID(), 1, store.now), store.now)
		},
		"backup account": func(ctx context.Context) error {
			return store.backups.PutAccount(ctx, backup.AccountRounds{
				AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), VaultID: target.VaultID,
				GreatestRoundID: roundAt(1),
			}, store.now)
		},
	}
	for name, write := range writes {
		// The refusal is swallowed and the unit commits: nothing was written.
		store.asWorker(t, target.VaultID, func(ctx context.Context) error {
			require.ErrorIs(t, write(ctx), postgres.ErrVaultJoining, name)

			return nil
		})
	}

	for _, table := range []string{"recovery_keys", "recovery_keys_seen", "backup_accounts"} {
		// The test runs on a copy of its own, so nothing anywhere in the table
		// is the claim: no write of any vault went through.
		require.Equal(t, 0, store.countRows(t, `SELECT count(*) FROM `+table), table)
	}

	require.True(t, store.roomForJoining(t))
	require.False(t, store.vaultPresent(t, target.VaultID), "the oldest undecided joining vault is evicted")
}

// A row that was read and does not decode is told apart from a read that
// failed: Newest answers ErrUndecodableKey for a recovery key row and
// LoadMemory ErrUndecodableMemory for a row of the vault's memory, while a
// read whose context was cancelled is neither.
func TestAnUndecodableRowIsToldApartFromAFailedRead(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	accepted := store.acceptedVault(t)
	require.True(t, store.insertKey(t, ownKey(accepted.VaultID, 1, store.now)))

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	_, _, err := store.keys.Newest(cancelled, accepted.VaultID)
	require.Error(t, err)
	require.NotErrorIs(t, err, postgres.ErrUndecodableKey)

	_, err = store.owner.Exec(t.Context(),
		"UPDATE recovery_keys SET sealed_private_key = '\\x01'::bytea WHERE vault_id = $1", accepted.VaultID.UUID())
	require.NoError(t, err)

	_, _, err = store.keys.Newest(t.Context(), accepted.VaultID)
	require.ErrorIs(t, err, postgres.ErrUndecodableKey)

	store.asWorker(t, accepted.VaultID, func(ctx context.Context) error {
		return store.versions.AddKnown(ctx, accepted.VaultID, []vault.KnownParticipant{{
			SignerID:              ids.SignerID(accepted.Manifest.Participants[0].SignerID),
			IdentityFingerprint:   identity.Fingerprint(hashOf("an identity key")),
			EncryptionFingerprint: identity.Fingerprint(hashOf("an encryption key")),
			Seat:                  "", Origin: vault.KnownOriginChain, SourceVaultHash: accepted.VaultHash,
			PreviousVaultHash: "",
		}}, store.now)
	})

	_, err = store.owner.Exec(t.Context(),
		"UPDATE vault_known_participants SET identity_fingerprint = 'sha256:' || repeat('z', 64) WHERE vault_id = $1",
		accepted.VaultID.UUID())
	require.NoError(t, err)

	err = store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, loadErr := store.versions.LoadMemory(ctx, accepted.VaultID)

		return loadErr
	})
	require.ErrorIs(t, err, postgres.ErrUndecodableMemory)
}

// The node's own key of a vault is read by its issue, the sealed key
// included; another issue or another vault finds nothing.
func TestAnOwnKeyIsReadByItsIssue(t *testing.T) {
	t.Parallel()

	store := newBackupStore(t, newTestDatabaseOnShared(t))
	first := store.acceptedVault(t)
	second := store.acceptedVault(t)
	key := ownKey(first.VaultID, 1, store.now)
	require.True(t, store.insertKey(t, key))
	require.True(t, store.insertKey(t, ownKey(first.VaultID, 2, store.now)))

	found, ok, err := store.keys.OwnByIssue(t.Context(), first.VaultID, 1)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, key.Issue, found.Issue)
	require.Equal(t, key.PublicKey, found.PublicKey)
	require.Equal(t, key.Sealed, found.Sealed)

	_, ok, err = store.keys.OwnByIssue(t.Context(), first.VaultID, 3)
	require.NoError(t, err)
	require.False(t, ok)

	_, ok, err = store.keys.OwnByIssue(t.Context(), second.VaultID, 1)
	require.NoError(t, err)
	require.False(t, ok)
}
