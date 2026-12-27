package postgres_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// unitBound is one repository method that locks a row or a key, or writes a
// row that has to commit with the caller's unit.
type unitBound struct {
	name string
	call func(ctx context.Context)
}

// A method that locks, or whose write must commit with its caller, runs inside
// a unit or does not run: outside one, a row lock is released by the statement
// that took it and a write commits alone, and a fallback to the pool would hide
// both. Calling one on a bare context is a defect of the caller, so it panics
// instead of returning an error a caller might handle. The database is never
// reached: the pool points at a port that refuses every connection.
func TestRepos_UnitBoundMethodsPanicOutsideAUnit(t *testing.T) {
	t.Parallel()

	pool, err := pgxpool.New(t.Context(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	handle := postgres.NewHandle(pool)
	accounts := postgres.NewAccountRepo(handle)
	epochs := postgres.NewEpochRepo(handle)
	materials := postgres.NewMaterialRepo(handle)
	attempts := postgres.NewCeremonyAttemptRepo(handle)
	audits := postgres.NewAuditEventRepo(handle)
	users := postgres.NewAuthRepo(handle)
	pairings := postgres.NewHubPairingRepo(handle)
	settings := postgres.NewSettingsRepo(handle)
	transactions := postgres.NewTransactionRepo(handle)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)

	parent := repositoryTestVault(uuid.Must(uuid.NewV7()))
	subject, firstEpoch := repositoryTestAccount(parent)
	material := repositoryTestMaterial(subject, 1, []byte("sealed"), 0x01)
	attempt := repositoryTestAttempt(uuid.Must(uuid.NewV7()), subject, []byte("request"))
	intent := repositoryTestTransaction(uuid.Must(uuid.NewV7()), subject.AccountID, []byte("intent"))
	accountID := subject.AccountID
	attemptID := attempt.AttemptID
	now := time.Now().UTC()

	cases := slices.Concat([]unitBound{
		{"AccountRepo.Create", func(ctx context.Context) { _, _, _ = accounts.Create(ctx, subject, firstEpoch) }},
		{
			"AccountRepo.GetLockByAccountID",
			func(ctx context.Context) { _, _, _ = accounts.GetLockByAccountID(ctx, accountID) },
		},
		{"AccountRepo.UpdateProjection", func(ctx context.Context) { _, _ = accounts.UpdateProjection(ctx, subject) }},
		{
			"AccountRepo.GetNoKeyLock",
			func(ctx context.Context) { _, _, _ = accounts.GetNoKeyLock(ctx, accountID) },
		},
		{"AccountRepo.InsertActive", func(ctx context.Context) { _, _ = accounts.InsertActive(ctx, subject) }},
		{"AccountRepo.Switch", func(ctx context.Context) {
			_, _ = accounts.Switch(ctx, subject, 0, account.StateActive)
		}},
		{"EpochRepo.GetLockByAccountIDAndKeyEpoch", func(ctx context.Context) {
			_, _, _ = epochs.GetLockByAccountIDAndKeyEpoch(ctx, accountID, 1)
		}},
		{"EpochRepo.UpdateState", func(ctx context.Context) { _, _ = epochs.UpdateState(ctx, firstEpoch) }},
		{"EpochRepo.Close", func(ctx context.Context) { _, _ = epochs.Close(ctx, accountID, "reason", now) }},
		{"EpochRepo.QuarantineWithQuarantinedMaterial", func(ctx context.Context) {
			_, _ = epochs.QuarantineWithQuarantinedMaterial(ctx, now)
		}},
		{"MaterialRepo.GetLockByAccountIDAndKeyEpoch", func(ctx context.Context) {
			_, _, _ = materials.GetLockByAccountIDAndKeyEpoch(ctx, accountID, 1)
		}},
		{"MaterialRepo.UpdateState", func(ctx context.Context) { _, _ = materials.UpdateState(ctx, material) }},
		{"MaterialRepo.Abandon", func(ctx context.Context) { _, _ = materials.Abandon(ctx, accountID, now) }},
		{"MaterialRepo.QuarantinePending", func(ctx context.Context) { _, _ = materials.QuarantinePending(ctx, now) }},
		{"CeremonyAttemptRepo.GetLockByAttemptID", func(ctx context.Context) {
			_, _, _ = attempts.GetLockByAttemptID(ctx, attemptID)
		}},
		{
			"CeremonyAttemptRepo.UpdateOutcome",
			func(ctx context.Context) { _, _ = attempts.UpdateOutcome(ctx, attempt) },
		},
		{"CeremonyAttemptRepo.MarkNonTerminalNativeStateLost", func(ctx context.Context) {
			_, _ = attempts.MarkNonTerminalNativeStateLost(ctx, now)
		}},
		{"AuditEventRepo.LockChain", func(ctx context.Context) { _ = audits.LockChain(ctx) }},
		{"AuthRepo.LockSettings", func(ctx context.Context) { _, _ = users.LockSettings(ctx, true) }},
		{"AuthRepo.LockUsers", func(ctx context.Context) { _, _ = users.LockUsers(ctx, nil) }},
		{"AuthRepo.LockSession", func(ctx context.Context) { _, _, _ = users.LockSession(ctx, auth.SessionID{}) }},
		{"AuthRepo.InsertUser", func(ctx context.Context) { _ = users.InsertUser(ctx, auth.User{}) }},
		{"AuthRepo.UpdateUser", func(ctx context.Context) { _ = users.UpdateUser(ctx, auth.User{}) }},
		{"AuthRepo.InsertSession", func(ctx context.Context) { _ = users.InsertSession(ctx, auth.Session{}) }},
		{
			"AuthRepo.TouchSession",
			func(ctx context.Context) { _ = users.TouchSession(ctx, auth.SessionID{}, 1, now, now) },
		},
		{"AuthRepo.DeleteSession", func(ctx context.Context) { _ = users.DeleteSession(ctx, auth.SessionID{}) }},
		{"AuthRepo.DeleteUserSessions", func(ctx context.Context) { _ = users.DeleteUserSessions(ctx, auth.UserID{}) }},
		{"AuthRepo.DeleteUserTOTP", func(ctx context.Context) { _ = users.DeleteUserTOTP(ctx, auth.UserID{}) }},
		{"AuthRepo.DeleteAllSessions", func(ctx context.Context) { _ = users.DeleteAllSessions(ctx) }},
		{"AuthRepo.DeleteAllTOTP", func(ctx context.Context) { _ = users.DeleteAllTOTP(ctx) }},
		{"AuthRepo.ReplaceDraft", func(ctx context.Context) { _ = users.ReplaceDraft(ctx, auth.TOTP{}) }},
		{"AuthRepo.PutActiveTOTP", func(ctx context.Context) { _ = users.PutActiveTOTP(ctx, auth.TOTP{}) }},
		{
			"AuthRepo.AdvanceTOTPStep",
			func(ctx context.Context) { _ = users.AdvanceTOTPStep(ctx, auth.GenerationID{}, 1) },
		},
		{"AuthRepo.UpdateSettings", func(ctx context.Context) { _ = users.UpdateSettings(ctx, auth.Settings{}) }},
		{"AuthRepo.CleanupExpired", func(ctx context.Context) { _ = users.CleanupExpired(ctx, now, 1) }},
		{"HubPairingRepo.LockHubPairing", func(ctx context.Context) { _ = pairings.LockHubPairing(ctx) }},
		{"HubPairingRepo.GetLockBySingleton", func(ctx context.Context) { _, _, _ = pairings.GetLockBySingleton(ctx) }},
		{"HubPairingRepo.AdvanceSessionGeneration", func(ctx context.Context) {
			_, _ = pairings.AdvanceSessionGeneration(ctx, now)
		}},
		{"SettingsRepo.GetLockBySingleton", func(ctx context.Context) { _, _, _ = settings.GetLockBySingleton(ctx) }},
		{"TransactionRepo.GetLockByIntentID", func(ctx context.Context) {
			_, _, _ = transactions.GetLockByIntentID(ctx, ids.IntentID(uuid.Nil))
		}},
		{
			"TransactionRepo.UpdateDecision",
			func(ctx context.Context) { _, _ = transactions.UpdateDecision(ctx, intent) },
		},
		{"TransactionRepo.UpdateSigningAttempt", func(ctx context.Context) {
			_, _ = transactions.UpdateSigningAttempt(ctx, intent, attemptID)
		}},
		{
			"TransactionRepo.UpdateResult",
			func(ctx context.Context) { _, _ = transactions.UpdateResult(ctx, intent, attemptID) },
		},
		{"TransactionRepo.UpdateParticipation", func(ctx context.Context) {
			_, _ = transactions.UpdateParticipation(ctx, intent, attemptID)
		}},
		{"TransactionRepo.FailOfOtherEpochs", func(ctx context.Context) {
			_, _ = transactions.FailOfOtherEpochs(ctx, accountID, 1, "code", now)
		}},
		{"TransactionRepo.FailSigningOfOtherEpochs", func(ctx context.Context) {
			_, _ = transactions.FailSigningOfOtherEpochs(ctx, accountID, 1, "code", now)
		}},
		{"TransactionRepo.FailSigningLeftBehind", func(ctx context.Context) {
			_, _ = transactions.FailSigningLeftBehind(ctx, "code", now)
		}},
		{
			"VaultRepo.GetLockByVaultID",
			func(ctx context.Context) { _, _, _ = vaults.GetLockByVaultID(ctx, parent.VaultID) },
		},
		{"VaultRepo.UpdateDecision", func(ctx context.Context) { _, _ = vaults.UpdateDecision(ctx, parent) }},
	}, versionUnitBound(vaults, versions, parent, now), backupUnitBound(handle, parent.VaultID, now),
		transferUnitBound(handle, now))

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			require.Panics(t, func() { testCase.call(t.Context()) },
				"a unit-bound method ran without an open unit")
		})
	}
}

// versionUnitBound lists the vault version methods that write or read across
// tables: each one runs inside the caller's unit, after the vault lock.
func versionUnitBound(
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	parent *vault.Vault,
	now time.Time,
) []unitBound {
	vaultID := parent.VaultID
	hash := parent.VaultHash
	version := vault.Version{VaultID: vaultID, VaultHash: hash}
	invitation := vault.Invitation{VaultID: vaultID, VaultHash: hash}
	none := null.Null[vault.WithdrawalCause]{}

	return []unitBound{
		{"VaultVersionRepo.LoadMemory", func(ctx context.Context) { _, _ = versions.LoadMemory(ctx, vaultID) }},
		{"VaultVersionRepo.InsertVersion", func(ctx context.Context) { _ = versions.InsertVersion(ctx, version) }},
		{"VaultVersionRepo.SetVersionStatus", func(ctx context.Context) {
			_, _ = versions.SetVersionStatus(ctx, vaultID, hash, vault.VersionStatusPending, none, nil, now)
		}},
		{"VaultVersionRepo.MakeRoomOnPredecessor", func(ctx context.Context) {
			_, _ = versions.MakeRoomOnPredecessor(ctx, vaultID, hash)
		}},
		{"VaultVersionRepo.MakeRoomForOwnRejection", func(ctx context.Context) {
			_, _ = versions.MakeRoomForOwnRejection(ctx, vaultID, hash, now)
		}},
		{"VaultVersionRepo.MakeRoomForNewcomerRejection", func(ctx context.Context) {
			_, _ = versions.MakeRoomForNewcomerRejection(ctx, vaultID, now)
		}},
		{"VaultVersionRepo.DropProposal", func(ctx context.Context) {
			_, _ = versions.DropProposal(ctx, vaultID, hash)
		}},
		{"VaultVersionRepo.UpsertProvisional", func(ctx context.Context) {
			_ = versions.UpsertProvisional(ctx, vaultID, nil, hash, now)
		}},
		{"VaultVersionRepo.PruneProvisional", func(ctx context.Context) {
			_, _ = versions.PruneProvisional(ctx, vaultID)
		}},
		{"VaultVersionRepo.InsertInvitation", func(ctx context.Context) {
			_ = versions.InsertInvitation(ctx, invitation)
		}},
		{"VaultVersionRepo.SetManagerDecision", func(ctx context.Context) {
			_, _ = versions.SetManagerDecision(ctx, invitation)
		}},
		{"VaultVersionRepo.SetRevocation", func(ctx context.Context) {
			_, _ = versions.SetRevocation(ctx, invitation)
		}},
		{"VaultVersionRepo.SetNodeRejection", func(ctx context.Context) {
			_, _ = versions.SetNodeRejection(ctx, invitation)
		}},
		{"VaultVersionRepo.MarkExpired", func(ctx context.Context) {
			_, _ = versions.MarkExpired(ctx, vaultID, hash, now)
		}},
		{"VaultVersionRepo.RecordExpiryNotice", func(ctx context.Context) {
			_, _ = versions.RecordExpiryNotice(ctx, vaultID, hash, vault.ExpiryNotice{})
		}},
		{"VaultVersionRepo.ExpireUnsignable", func(ctx context.Context) {
			_, _ = versions.ExpireUnsignable(ctx, now, 1)
		}},
		{"VaultVersionRepo.AddKnown", func(ctx context.Context) { _ = versions.AddKnown(ctx, vaultID, nil, now) }},
		{"VaultVersionRepo.AddRemoved", func(ctx context.Context) { _ = versions.AddRemoved(ctx, vaultID, nil, now) }},
		{"VaultVersionRepo.InsertConflict", func(ctx context.Context) {
			_, _ = versions.InsertConflict(ctx, vaultID, vault.Conflict{})
		}},
		{"VaultVersionRepo.InsertRemovalRecord", func(ctx context.Context) {
			_, _ = versions.InsertRemovalRecord(ctx, vaultID, vault.RemovalRecord{})
		}},
		{"VaultVersionRepo.DeleteRemovalRecord", func(ctx context.Context) {
			_, _ = versions.DeleteRemovalRecord(ctx, vaultID, hash)
		}},
		{"VaultVersionRepo.InsertHashOnly", func(ctx context.Context) {
			_ = versions.InsertHashOnly(ctx, vaultID, vault.HashOnly{}, nil, now)
		}},
		{"VaultVersionRepo.SetHashOnlySequence", func(ctx context.Context) {
			_, _ = versions.SetHashOnlySequence(ctx, vaultID, hash, 1)
		}},
		{"VaultVersionRepo.DeleteHashOnly", func(ctx context.Context) {
			_, _ = versions.DeleteHashOnly(ctx, vaultID, hash)
		}},
		{"VaultVersionRepo.DeleteHashOnlyAtDepth", func(ctx context.Context) {
			_, _ = versions.DeleteHashOnlyAtDepth(ctx, vaultID, 1, hash)
		}},
		{"VaultVersionRepo.HoldLineage", func(ctx context.Context) {
			_ = versions.HoldLineage(ctx, vaultID, nil, now)
		}},
		{"VaultVersionRepo.DropHeldLineage", func(ctx context.Context) {
			_, _ = versions.DropHeldLineage(ctx, vaultID)
		}},
		{"VaultRepo.AdvanceFinal", func(ctx context.Context) { _, _ = vaults.AdvanceFinal(ctx, vaultID, 1, now) }},
		{"VaultRepo.JoinChain", func(ctx context.Context) { _, _ = vaults.JoinChain(ctx, vaultID, 1, now) }},
		{"VaultRepo.InsertJoining", func(ctx context.Context) { _, _ = vaults.InsertJoining(ctx, parent) }},
		{"VaultRepo.MakeRoomForJoining", func(ctx context.Context) { _, _ = vaults.MakeRoomForJoining(ctx) }},
		{"VaultRepo.ReplaceJoiningRoot", func(ctx context.Context) {
			_, _ = vaults.ReplaceJoiningRoot(ctx, vaultID, artifacts.LineageEntry{Manifest: parent.Manifest}, now)
		}},
		{"VaultRepo.SetRootEntry", func(ctx context.Context) {
			_ = vaults.SetRootEntry(ctx, vaultID, artifacts.LineageEntry{Manifest: parent.Manifest}, now)
		}},
		{"VaultRepo.SetMembership", func(ctx context.Context) {
			_, _ = vaults.SetMembership(ctx, vaultID, vault.MembershipReplaced, now)
		}},
		{"VaultRepo.SetRestoredFromBackup", func(ctx context.Context) {
			_, _ = vaults.SetRestoredFromBackup(ctx, vaultID, true, now)
		}},
	}
}

// backupUnitBound lists the recovery key and backup methods that write, or
// read across tables: each one runs inside the caller's unit.
func backupUnitBound(handle postgres.Handle, vaultID ids.VaultID, now time.Time) []unitBound {
	keys := postgres.NewRecoveryKeyRepo(handle)
	backups := postgres.NewBackupRepo(handle)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	roundID := ids.RoundID(uuid.Must(uuid.NewV7()))
	signerID := ids.NewSignerID()

	return []unitBound{
		{"RecoveryKeyRepo.Insert", func(ctx context.Context) { _, _ = keys.Insert(ctx, backup.OwnKey{}) }},
		{"RecoveryKeyRepo.PutSeen", func(ctx context.Context) { _ = keys.PutSeen(ctx, backup.SeenKey{}, now) }},
		{"RecoveryKeyRepo.MarkConflict", func(ctx context.Context) {
			_, _ = keys.MarkConflict(ctx, vaultID, signerID, now)
		}},
		{"RecoveryKeyRepo.HeldIssues", func(ctx context.Context) { _, _ = keys.HeldIssues(ctx, vaultID, signerID) }},
		{"BackupRepo.PutAccount", func(ctx context.Context) {
			_ = backups.PutAccount(ctx, backup.AccountRounds{}, now)
		}},
		{"BackupRepo.Round", func(ctx context.Context) { _, _, _ = backups.Round(ctx, accountID, roundID) }},
		{"BackupRepo.InsertRound", func(ctx context.Context) { _ = backups.InsertRound(ctx, backup.Round{}) }},
		{"BackupRepo.DeleteStarted", func(ctx context.Context) { _, _ = backups.DeleteStarted(ctx, accountID) }},
		{"BackupRepo.RecordAttestation", func(ctx context.Context) {
			_ = backups.RecordAttestation(ctx, accountID, roundID, backup.Signed{}, nil, now)
		}},
		{"BackupRepo.InsertPin", func(ctx context.Context) { _, _ = backups.InsertPin(ctx, backup.Pin{}) }},
		{"BackupRepo.MarkPinMismatch", func(ctx context.Context) {
			_, _ = backups.MarkPinMismatch(ctx, accountID, "seat-1", now)
		}},
		{"BackupRepo.Confirm", func(ctx context.Context) { _ = backups.Confirm(ctx, accountID, roundID, nil, now) }},
		{"BackupRepo.DeleteOlderCopies", func(ctx context.Context) {
			_, _ = backups.DeleteOlderCopies(ctx, accountID, roundID, nil)
		}},
		{"BackupRepo.DeleteEmptyRounds", func(ctx context.Context) {
			_, _ = backups.DeleteEmptyRounds(ctx, accountID, roundID)
		}},
		{"BackupRepo.ConfirmedRounds", func(ctx context.Context) { _, _ = backups.ConfirmedRounds(ctx, vaultID) }},
	}
}

// transferUnitBound lists the transfer methods that lock a try or write one,
// its answers or a restored share, and the lock and the raise of an
// acceptance row: each one runs inside the caller's unit.
func transferUnitBound(handle postgres.Handle, now time.Time) []unitBound {
	tries := postgres.NewTransferRepo(handle)
	acceptances := postgres.NewAcceptanceRepo(handle)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	return []unitBound{
		{"TransferRepo.LockAccountTry", func(ctx context.Context) { _, _, _ = tries.LockAccountTry(ctx, accountID) }},
		{"TransferRepo.PutTry", func(ctx context.Context) { _, _ = tries.PutTry(ctx, transfer.Try{}) }},
		{"TransferRepo.DeleteTry", func(ctx context.Context) { _ = tries.DeleteTry(ctx, accountID, 1) }},
		{"TransferRepo.DeleteAborted", func(ctx context.Context) {
			_, _ = tries.DeleteAborted(ctx, attemptID, accountID, "")
		}},
		{"TransferRepo.Attest", func(ctx context.Context) {
			_, _ = tries.Attest(ctx, accountID, 1, attemptID, transfer.Signed{}, now)
		}},
		{"TransferRepo.PutAnswer", func(ctx context.Context) { _, _ = tries.PutAnswer(ctx, transfer.Answer{}) }},
		{"TransferRepo.LockRestored", func(ctx context.Context) { _, _, _ = tries.LockRestored(ctx, accountID) }},
		{"TransferRepo.Detach", func(ctx context.Context) { _, _ = tries.Detach(ctx, accountID, attemptID) }},
		{"TransferRepo.Consume", func(ctx context.Context) { _, _ = tries.Consume(ctx, accountID, "") }},
		{"AcceptanceRepo.GetLock", func(ctx context.Context) { _, _, _ = acceptances.GetLock(ctx, accountID) }},
		{"AcceptanceRepo.Raise", func(ctx context.Context) {
			_, _ = acceptances.Raise(ctx, account.Acceptance{AccountID: accountID})
		}},
	}
}
