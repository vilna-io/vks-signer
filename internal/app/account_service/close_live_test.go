package account_service_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func closeLiveService(live *liveCeremonies) *accountservice.Service {
	manager := live.manager

	return accountservice.New(accountservice.Dependencies{
		Manager:   manager,
		Accounts:  postgres.NewAccountRepo(live.handle),
		Materials: postgres.NewMaterialRepo(live.handle),
		Epochs:    postgres.NewEpochRepo(live.handle),
		Auditor: auditservice.New(
			manager,
			postgres.NewAuditEventRepo(live.handle),
			live.identity,
			auditservice.NewRespMapper(),
		),
		Now: liveNow,
	})
}

func TestCloseRetiresProvisioningAccount(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	service := closeLiveService(live)
	reason := "aborted"

	closed, err := service.Close(t.Context(), seeded.accountID, seeded.manifest.Hash(), reason)
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureRetired, closed.Outcome)
	require.Equal(t, account.StateFailed, closed.Account.State)
	require.Equal(t, reason, *closed.Account.FailureCode)

	stored, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateFailed, stored.State)
	require.Equal(t, reason, *stored.FailureCode)

	epoch, err := postgres.NewEpochRepo(live.handle).GetByAccountIDAndKeyEpoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateFailed, epoch.State)
	require.Equal(t, reason, *epoch.FailureCode)

	event, err := postgres.NewAuditEventRepo(live.handle).GetLatestBySignerID(
		t.Context(), live.identity.metadata.SignerID)
	require.NoError(t, err)
	require.Equal(t, string(audit.EventAccountClosed), event.EventType)
	require.Equal(t, seeded.manifest.Hash(), event.EventPayloadHash)
}

func TestCloseAbandonsPendingShare(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	material, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Nil(t, material, "a provisioning account unexpectedly held active material")

	live.seedMaterial(t, seeded)
	_, err = closeLiveService(live).Close(
		t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
	require.NoError(t, err)

	material, err = live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateAbandoned, material.State)
}

func TestCloseWithLiveAttemptRetiresAccountAndLeavesAttemptToItsDoor(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	attemptID := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	_, err := closeLiveService(live).Close(
		t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
	require.NoError(t, err)

	stored, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateFailed, stored.State)

	attempt, err := live.ceremonies.Attempt(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, attempt.State)
	require.Nil(t, attempt.ErrorCode)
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
				t.Context(), seeded.accountID, test.manifestHash, "aborted")
			require.ErrorIs(t, err, errorz.AccountStateInvalid)
			require.ErrorContains(t, err, test.refusalReason)

			stored, readErr := postgres.NewAccountRepo(live.handle).GetByAccountID(
				t.Context(), seeded.accountID)
			require.NoError(t, readErr)
			if test.activate {
				require.Equal(t, account.StateActive, stored.State)
			} else {
				require.Equal(t, account.StateProvisioning, stored.State)
			}

			event, readErr := postgres.NewAuditEventRepo(live.handle).GetLatestBySignerID(
				t.Context(), live.identity.metadata.SignerID)
			require.NoError(t, readErr)
			require.Equal(t, string(audit.EventAccountCloseRefused), event.EventType)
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
		t.Context(), seeded.accountID, "sha256:"+repeatedDigit('0'), "first valid reason")
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	_, err = service.Close(
		t.Context(), seeded.accountID, "sha256:"+repeatedDigit('1'), "another valid reason")
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	after, err := auditor.Count(t.Context())
	require.NoError(t, err)
	require.Equal(t, before+1, after,
		"hub-controlled reason and hash variations amplified one unchanged refusal")
}
