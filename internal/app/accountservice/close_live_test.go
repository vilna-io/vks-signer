package accountservice_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func closeLiveService(live *liveCeremonies) *accountservice.Lifecycle {
	manager := live.manager

	return accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:   manager,
		Accounts:  postgres.NewAccountRepo(live.handle),
		Materials: postgres.NewKeyShareRepo(live.handle),
		Epochs:    postgres.NewEpochRepo(live.handle),
		Auditor:   auditservice.NewChain(postgres.NewAuditEventRepo(live.handle), live.identity),
		Now:       liveNow,
	})
}

func TestCloseRetiresProvisioningAccount(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	service := closeLiveService(live)
	reason := account.ReasonAccountClosed

	closed, err := service.Close(t.Context(), seeded.accountID, seeded.manifest.Hash())
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureRetired, closed.Outcome)
	require.Equal(t, account.StateFailed, closed.Account.State)
	require.Equal(t, reason, closed.Account.FailureCode.Val)

	stored, _, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateFailed, stored.State)
	require.Equal(t, reason, stored.FailureCode.Val)

	epoch, _, err := postgres.NewEpochRepo(live.handle).GetByAccountIDAndKeyEpoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateFailed, epoch.State)
	require.Equal(t, reason, epoch.FailureCode.Val)

	event, _, err := postgres.NewAuditEventRepo(live.handle).GetLatestBySignerID(
		t.Context(), live.identity.metadata.SignerID)
	require.NoError(t, err)
	require.Equal(t, audit.EventTypeAccountClosed, event.EventType)
	require.Equal(t, seeded.manifest.Hash(), event.EventPayloadHash)
}

// A provisioning account of a key generation keeps its share pending after
// the node signed its acceptance of the first certificate, while no final
// made it active. Its closure retires the account and erases the share; the
// certificate row with the node's acceptance stays.
func TestCloseErasesThePendingShareAfterTheAcceptance(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)

	accepted, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
	require.NoError(t, err)

	_, found, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.True(t, found, "the pending share was not held before the closure")

	_, err = closeLiveService(live).Close(t.Context(), seeded.accountID, seeded.manifest.Hash())
	require.NoError(t, err)

	stored, found, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.StateFailed, stored.State)

	_, found, err = live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.False(t, found, "the closure kept the pending share")

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.Equal(t, accepted.CertificateHash, rows.certificate.CertificateHash)
	require.Equal(t, accepted.Acceptance, rows.certificate.Acceptance, "the closure changed the acceptance")
	require.Nil(t, rows.certificate.File)
}

func TestCloseWithLiveAttemptRetiresAccountAndLeavesAttemptToItsDoor(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	attemptID := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	_, err := closeLiveService(live).Close(
		t.Context(), seeded.accountID, seeded.manifest.Hash())
	require.NoError(t, err)

	stored, _, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateFailed, stored.State)

	attempt, _, err := live.ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, attempt.State)
	require.False(t, attempt.ErrorCode.Valid)
}

func TestCloseRefusalsCommitTrustedAuditEvidence(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		manifestHash  string
		refusalReason string
		activate      bool
	}{
		"another canonical manifest": {
			manifestHash:  "sha256:" + repeatedDigit('0'),
			refusalReason: "another manifest",
		},
		"malformed manifest": {
			manifestHash:  "sha256:garbage",
			refusalReason: "manifest hash is malformed",
		},
		"empty manifest": {
			manifestHash:  "",
			refusalReason: "manifest hash is malformed",
		},
		"uppercase manifest": {
			manifestHash:  "sha256:" + repeatedDigit('A'),
			refusalReason: "manifest hash is malformed",
		},
		"active account": {
			refusalReason: "state active",
			activate:      true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newLiveCeremonies(t)
			seeded := live.seedAccount(t)

			if test.activate {
				live.seedMaterial(t, seeded)
				certification := live.certification(seeded, []byte("the certificate bytes"))
				_, err := live.ceremonies.Accept(t.Context(), certification)
				require.NoError(t, err)
				require.NoError(t, live.ceremonies.Activate(t.Context(), accountservice.Activation{
					AccountID:       seeded.accountID,
					KeyEpoch:        0,
					CertificateHash: certification.CertificateHash,
					PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
					Address:         "0x00112233445566778899aabbccddeeff00112233",
				}))
				test.manifestHash = seeded.manifest.Hash()
			}

			_, err := closeLiveService(live).Close(
				t.Context(), seeded.accountID, test.manifestHash)
			require.ErrorIs(t, err, errorz.AccountStateInvalid)
			require.ErrorContains(t, err, test.refusalReason)

			stored, _, readErr := postgres.NewAccountRepo(live.handle).GetByAccountID(
				t.Context(), seeded.accountID)
			require.NoError(t, readErr)
			if test.activate {
				require.Equal(t, account.StateActive, stored.State)
			} else {
				require.Equal(t, account.StateProvisioning, stored.State)
			}

			event, _, readErr := postgres.NewAuditEventRepo(live.handle).GetLatestBySignerID(
				t.Context(), live.identity.metadata.SignerID)
			require.NoError(t, readErr)
			require.Equal(t, audit.EventTypeAccountCloseRefused, event.EventType)
			require.Equal(t, account.PrefixedHash(stored.AccountManifestHash), event.EventPayloadHash)
			require.NotEqual(t, artifact.Hash([]byte(test.manifestHash)), event.EventPayloadHash)
		})
	}
}

func TestRepeatedEquivalentCloseRefusalsAppendOneAuditEvent(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	service := closeLiveService(live)
	auditor := postgres.NewAuditEventRepo(live.handle)

	before, err := auditor.Count(t.Context())
	require.NoError(t, err)

	_, err = service.Close(
		t.Context(), seeded.accountID, "sha256:"+repeatedDigit('0'))
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	_, err = service.Close(
		t.Context(), seeded.accountID, "sha256:"+repeatedDigit('1'))
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	after, err := auditor.Count(t.Context())
	require.NoError(t, err)
	require.Equal(t, before+1, after,
		"hub-controlled hash variations amplified one unchanged refusal")
}

// movedInAccount is the stored state of an account a closure must not touch:
// the account row, and each of its epochs with the share stored under it.
type movedInAccount struct {
	account *account.Account
	epochs  []*account.Epoch
	shares  []*account.Material
}

// A closure of an account this signer is becoming a holder of through a
// change of access -- a provisioning row above key epoch zero, with a pending
// share at its key epoch and an accepted one below it -- is refused
// check_failed, and leaves the account row, its shares and its epochs as
// they were.
func TestClosingAnAccountBeingMovedInIsCheckFailed(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	live.seedVault(t, vaultID)

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	manifest := liveManifest(accountID)
	before := live.seedMovedIn(t, vaultID, accountID)

	_, err := closeLiveService(live).Close(t.Context(), accountID, manifest.Hash())
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	after := live.readMovedIn(t, accountID)
	require.Equal(t, before.account, after.account, "the refused closure changed the account row")
	require.Equal(t, before.epochs, after.epochs, "the refused closure changed an epoch row")
	// Counted as ints: the shares themselves are never an assertion's
	// argument.
	held, kept := len(before.shares), len(after.shares)
	require.Equal(t, held, kept, "the refused closure changed the number of shares")

	for index, share := range after.shares {
		was := before.shares[index]
		require.Equal(t, was.State, share.State, "the refused closure moved the share at key epoch %d", share.KeyEpoch)
		require.True(t, bytes.Equal(was.SealedBytes, share.SealedBytes),
			"the refused closure changed the sealed bytes at key epoch %d", share.KeyEpoch)
	}
}

// seedMovedIn stores an account of the vault at key epoch 2 in state
// provisioning: an accepted state at key epoch 1, its epoch self-tested, its
// share stored and its certificate accepted; and the pending state at key
// epoch 2, its share stored. It returns what it stored, as read back.
func (l *liveCeremonies) seedMovedIn(t *testing.T, vaultID ids.VaultID, accountID ids.AccountID) movedInAccount {
	t.Helper()

	now := liveNow()

	record, err := account.NewAccount(vaultID, liveManifest(accountID), now)
	require.NoError(t, err)

	record.KeyEpoch = 2

	pending, err := account.NewEpoch(accountID, 2, now)
	require.NoError(t, err)

	pending.State = account.EpochStateMaterialPending

	accepted, err := account.NewEpoch(accountID, 1, now)
	require.NoError(t, err)

	accepted.State = account.EpochStateSelfTested

	certificateBytes := []byte("the accepted certificate at key epoch 1")
	acceptanceBytes := []byte("this signer's acceptance of it")

	err = l.manager.Do(t.Context(), func(ctx context.Context) error {
		created, _, createErr := postgres.NewAccountRepo(l.handle).Create(ctx, record, pending)
		require.NoError(t, createErr)
		require.True(t, created)

		inserted, insertErr := postgres.NewEpochRepo(l.handle).Insert(ctx, accepted)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		for _, keyEpoch := range []int64{1, 2} {
			sealed := bytes.Repeat([]byte{byte(keyEpoch)}, 48)

			share, shareErr := account.NewMaterial(account.MaterialParams{
				AccountID: accountID, KeyEpoch: keyEpoch, PublicKey: []byte{0x02, byte(keyEpoch)},
				Suite: record.Suite, OwnPublicShare: []byte{0x02, 0x01}, SealedBytes: sealed,
				SealedHash: artifact.Hash(sealed),
			}, now)
			require.NoError(t, shareErr)

			if keyEpoch == 1 {
				share.State = account.MaterialStateAccepted
			}

			inserted, insertErr = postgres.NewKeyShareRepo(l.handle).Insert(ctx, share)
			require.NoError(t, insertErr)
			require.True(t, inserted)
		}

		inserted, insertErr = postgres.NewCertificateRepo(l.handle).PutAcceptance(ctx, &account.CertificateRow{
			AccountID: accountID, KeyEpoch: 1, VaultID: vaultID, VaultHash: record.Manifest.VaultHash,
			CertificateHash: artifact.Hash(certificateBytes),
			Acceptance:      &account.SignedBytes{Bytes: acceptanceBytes, Hash: artifact.Hash(acceptanceBytes)},
			AcceptedAt:      now,
		})
		require.NoError(t, insertErr)
		require.True(t, inserted)

		return nil
	})
	require.NoError(t, err)

	return l.readMovedIn(t, accountID)
}

// readMovedIn reads the account row, its epochs and its shares at key epochs
// 1 and 2.
func (l *liveCeremonies) readMovedIn(t *testing.T, accountID ids.AccountID) movedInAccount {
	t.Helper()

	var read movedInAccount

	shares := postgres.NewKeyShareRepo(l.handle)

	err := l.manager.Do(t.Context(), func(ctx context.Context) error {
		stored, found, getErr := postgres.NewAccountRepo(l.handle).GetByAccountID(ctx, accountID)
		require.NoError(t, getErr)
		require.True(t, found)

		read.account = stored

		epochs, listErr := postgres.NewEpochRepo(l.handle).ListByAccountID(ctx, accountID)
		require.NoError(t, listErr)

		read.epochs = epochs

		for _, keyEpoch := range []int64{1, 2} {
			share, held, shareErr := shares.Get(ctx, accountID, keyEpoch)
			require.NoError(t, shareErr)
			require.True(t, held, "no share at key epoch %d", keyEpoch)

			read.shares = append(read.shares, share)
		}

		return nil
	})
	require.NoError(t, err)

	return read
}
