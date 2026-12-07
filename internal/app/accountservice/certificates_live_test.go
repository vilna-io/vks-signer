package accountservice_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// A certificate is accepted ONCE. The second announcement of the same one
// answers with the acceptance that was committed, not a fresh signature over
// the same claim, and the chain records one acceptance.
func TestAcceptingOneCertificateTwiceSignsItOnce(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate bytes"))
	before := live.auditEvents(t)

	first, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	second, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	require.Equal(t, first.AcceptanceBytes, second.AcceptanceBytes,
		"the same certificate was answered with two different acceptances")
	require.Equal(t, first.AcceptanceHash, second.AcceptanceHash)
	require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())
	require.Equal(t, before+1, live.auditEvents(t), "a re-announced certificate grew the audit chain")
}

func TestAcceptingCertificateAfterCloseRefusesNewAndStoredAcceptances(t *testing.T) {
	t.Parallel()

	t.Run("new certificate", func(t *testing.T) {
		t.Parallel()

		live := newLiveCeremonies(t)
		seeded := live.seedAccount(t)
		certification := live.certification(seeded, []byte("the delayed certificate"))
		_, err := closeLiveService(live).Close(
			t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
		require.NoError(t, err)

		_, err = live.ceremonies.Accept(t.Context(), certification)
		require.ErrorIs(t, err, errorz.AccountStateInvalid)
		require.Zero(t, live.identity.acceptanceSignatures.Load())

		stored, _, readErr := live.ceremonies.Certificate(t.Context(), seeded.accountID, 0)
		require.NoError(t, readErr)
		require.Nil(t, stored)
	})

	t.Run("stored certificate convergence", func(t *testing.T) {
		t.Parallel()

		live := newLiveCeremonies(t)
		seeded := live.seedAccount(t)
		certification := live.certification(seeded, []byte("the stored certificate"))
		accepted, err := live.ceremonies.Accept(t.Context(), certification)
		require.NoError(t, err)
		require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())

		_, err = closeLiveService(live).Close(
			t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
		require.NoError(t, err)

		_, err = live.ceremonies.Accept(t.Context(), certification)
		require.ErrorIs(t, err, errorz.AccountStateInvalid)
		require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())

		stored, _, readErr := live.ceremonies.Certificate(t.Context(), seeded.accountID, 0)
		require.NoError(t, readErr)
		require.Equal(t, accepted.AcceptanceBytes, stored.AcceptanceBytes)
	})
}

// A second, DIFFERENT certificate for one epoch is refused and the stored one
// is left exactly as it was: the table is append-only by (account, epoch).
func TestASecondDifferentCertificateForOneEpochIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	stored, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the first certificate")))
	require.NoError(t, err)

	_, err = live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("another certificate")))
	require.ErrorIs(t, err, account.ErrCertificateConflict)

	after, _, err := live.ceremonies.Certificate(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, stored.CertificateBytes, after.CertificateBytes,
		"a refused certificate overwrote the stored one")
	require.Equal(t, stored.AcceptanceBytes, after.AcceptanceBytes)
}

// Activation is the whole transition in one transaction, and it is
// idempotent: the share becomes ACTIVE, the epoch becomes ACTIVE and the
// projection gains the key and address the certificate carries.
func TestActivatingACertifiedAccountPublishesItOnce(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)

	certification := live.certification(seeded, []byte("the certificate bytes"))
	_, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	activation := accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: certification.CertificateHash,
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	}

	require.NoError(t, live.ceremonies.Activate(t.Context(), activation))
	require.NoError(t, live.ceremonies.Activate(t.Context(), activation))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateActive, material.State)

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateActive, epoch.State)

	stored, _, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateActive, stored.State)
	require.Equal(t, activation.Address, stored.Address.Val)
	require.Equal(t, certification.CertificateHash, stored.ActiveCertificateHash.Val)
}

// A share whose public key is not the certificate's is never activated: the
// certificate is a statement about a key, and activating another share under
// it would make the projection a lie.
func TestActivationRefusesAShareCarryingAnotherPublicKey(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)

	certification := live.certification(seeded, []byte("the certificate bytes"))
	_, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	err = live.ceremonies.Activate(t.Context(), accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: certification.CertificateHash,
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x09}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	})
	require.ErrorIs(t, err, account.ErrMaterialUnusable)

	stored, _, err := postgres.NewAccountRepo(live.handle).GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateProvisioning, stored.State, "a refused activation published the account")
}

func TestPublishActivationRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)
	_, err := closeLiveService(live).Close(
		t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
	require.NoError(t, err)

	err = live.ceremonies.Activate(t.Context(), accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: "sha256:" + repeatedDigit('c'),
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	})
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateAbandoned, material.State)
}

func TestPublishClearsFailureCode(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)
	accounts := postgres.NewAccountRepo(live.handle)
	certification := live.certification(seeded, []byte("the certificate bytes"))
	_, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	err = live.manager.Do(t.Context(), func(ctx context.Context) error {
		locked, _, lockErr := accounts.GetLockByAccountID(ctx, seeded.accountID)
		if lockErr != nil {
			return lockErr
		}
		stale := "stale_failure"
		locked.FailureCode = null.From(stale)

		_, updateErr := accounts.UpdateProjection(ctx, locked)

		return updateErr
	})
	require.NoError(t, err)

	err = live.ceremonies.Activate(t.Context(), accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: certification.CertificateHash,
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	})
	require.NoError(t, err)

	stored, _, err := accounts.GetByAccountID(t.Context(), seeded.accountID)
	require.NoError(t, err)
	require.Equal(t, account.StateActive, stored.State)
	require.False(t, stored.FailureCode.Valid, "activation retained a stale failure code")
}
