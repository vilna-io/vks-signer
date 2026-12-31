package accountservice_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// One acceptance stores one certificate row: the certificate under the vault
// version the account stands in, with the acceptance the node answers on it
// and no file.
func TestAnAcceptanceStoresItsCertificateRow(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	accepted, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.NotNil(t, rows.certificate)
	require.NotNil(t, rows.certificate.Acceptance, "the acceptance stored no acceptance")
	require.Equal(t, accepted.Acceptance.Bytes, rows.certificate.Acceptance.Bytes)
	require.Equal(t, artifact.Hash(rows.certificate.Acceptance.Bytes), rows.certificate.Acceptance.Hash)
	require.Equal(t, certification.CertificateHash, rows.certificate.CertificateHash)
	require.Equal(t, seeded.vaultID, rows.certificate.VaultID)
	require.Equal(t, seeded.manifest.VaultHash, rows.certificate.VaultHash)
	require.Nil(t, rows.certificate.File, "an acceptance stored a certificate file")
	require.Nil(t, rows.certificate.Stored)

	require.Equal(t, 1, live.acceptedEvents(t, rows.certificate.Acceptance.Hash))
}

// Every case that signs nothing (a repeat, another certificate of the epoch,
// a closed or an unknown account) is answered without a signature, with its
// own error, and leaves both tables as they were. Another certificate of the
// epoch is refused before any lock: it is answered while another unit holds
// the vault row and the account row.
func TestAnAcceptanceThatSignsNothingWritesNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// arrange stores what the case starts from and names the
		// certification it accepts.
		arrange func(t *testing.T, live *liveCeremonies) (seededAccount, accountservice.Certification)
		wantErr error
		// heldRows runs the acceptance while another unit holds the
		// account's vault row and account row.
		heldRows bool
	}{
		{
			name: "the same certificate again",
			arrange: func(t *testing.T, live *liveCeremonies) (seededAccount, accountservice.Certification) {
				t.Helper()

				seeded := live.seedAccount(t)
				certification := live.certification(seeded, []byte("the certificate"))
				_, err := live.ceremonies.Accept(t.Context(), certification)
				require.NoError(t, err)

				return seeded, certification
			},
		},
		{
			name: "another certificate of the epoch",
			arrange: func(t *testing.T, live *liveCeremonies) (seededAccount, accountservice.Certification) {
				t.Helper()

				seeded := live.seedAccount(t)
				_, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
				require.NoError(t, err)

				return seeded, live.certification(seeded, []byte("another certificate"))
			},
			wantErr:  errorz.AccountCertificateConflict,
			heldRows: true,
		},
		{
			name: "a closed account with a stored acceptance",
			arrange: func(t *testing.T, live *liveCeremonies) (seededAccount, accountservice.Certification) {
				t.Helper()

				seeded := live.seedAccount(t)
				certification := live.certification(seeded, []byte("the certificate"))
				_, err := live.ceremonies.Accept(t.Context(), certification)
				require.NoError(t, err)

				_, err = closeLiveService(live).Close(
					t.Context(), seeded.accountID, seeded.manifest.Hash())
				require.NoError(t, err)

				return seeded, certification
			},
			wantErr: errorz.AccountStateInvalid,
		},
		{
			name: "an unknown account",
			arrange: func(t *testing.T, live *liveCeremonies) (seededAccount, accountservice.Certification) {
				t.Helper()

				unknown := ids.AccountID(uuid.Must(uuid.NewV7()))
				seeded := seededAccount{accountID: unknown, manifest: liveManifest(unknown)}

				return seeded, live.certification(seeded, []byte("the certificate"))
			},
			wantErr: errorz.AccountNotFound,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live := newLiveCeremonies(t)
			seeded, certification := tc.arrange(t, live)
			before := live.storedRows(t, seeded)
			signatures := live.identity.acceptanceSignatures.Load()

			ctx := t.Context()

			if tc.heldRows {
				release := live.holdRows(t, seeded.vaultID, &seeded.accountID)
				defer release()

				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)

				defer cancel()
			}

			accepted, err := live.ceremonies.Accept(ctx, certification)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
				require.Equal(t, before.certificate.Acceptance.Bytes, accepted.Acceptance.Bytes)
			}

			require.Equal(t, signatures, live.identity.acceptanceSignatures.Load())
			require.Equal(t, before, live.storedRows(t, seeded))
		})
	}
}

// The hub repeats the account's current certificate after the node signed a
// later key epoch: the stored certificate row answers it, byte for byte,
// whatever the floor, and nothing is signed, written or recorded.
func TestAStoredCertificateBelowTheFloorIsAnsweredAgain(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	stored, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	live.raise(t, seeded, 3)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)
	signatures := live.identity.acceptanceSignatures.Load()

	again, err := live.ceremonies.Accept(t.Context(), certification)

	require.NoError(t, err)
	require.Equal(t, stored.Acceptance.Bytes, again.Acceptance.Bytes)
	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load())
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t), "a repeat below the floor grew the audit chain")
}

// Below the floor the node signs nothing: an epoch without a certificate row
// is refused by the floor rule, and another certificate of an epoch with one
// is the conflict of that row. Both are refused before any lock: they are
// answered while another unit holds the vault row and the account row.
func TestAnAcceptanceBelowTheFloorIsNotSigned(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	_, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
	require.NoError(t, err)

	live.raise(t, seeded, 3)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)
	signatures := live.identity.acceptanceSignatures.Load()

	below := live.certification(seeded, []byte("a certificate below the floor"))
	below.KeyEpoch = 2

	release := live.holdRows(t, seeded.vaultID, &seeded.accountID)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	_, err = live.ceremonies.Accept(ctx, below)
	require.ErrorIs(t, err, errorz.AccountCertificateConflict)
	require.ErrorIs(t, err, account.ErrCertificateConflict)

	_, err = live.ceremonies.Accept(ctx, live.certification(seeded, []byte("another certificate")))
	require.ErrorIs(t, err, errorz.AccountCertificateConflict)
	require.ErrorIs(t, err, account.ErrCertificateConflict)

	release()

	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load(), "an acceptance below the floor was signed")
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t))
}

// refusingAuditor refuses every append with the storage failure of an audit
// chain that cannot store its event.
type refusingAuditor struct {
	accountservice.AuditAppender
}

func (refusingAuditor) Append(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return nil, errors.Join(errorz.StorageFailure, errors.New("the audit chain refused the event"))
}

// The certificate row and the audit event are stored in one unit: when the
// append fails after the certificate row was inserted, neither is stored,
// and the next acceptance of the same certificate signs again and stores
// both.
func TestAFailedAcceptanceStoresNothingAndTheNextOneStores(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(params *accountservice.CeremoniesParams)
	}{
		{
			name: "the audit event is not appended",
			change: func(params *accountservice.CeremoniesParams) {
				params.Auditor = refusingAuditor{AuditAppender: params.Auditor}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			live := newLiveCeremonies(t)
			seeded := live.seedAccount(t)
			certification := live.certification(seeded, []byte("the certificate"))
			events := live.auditEvents(t)

			_, err := live.ceremoniesWith(tc.change).Accept(t.Context(), certification)
			require.ErrorIs(t, err, errorz.StorageFailure)

			rows := live.storedRows(t, seeded)
			require.Zero(t, rows.certificates, "a failed acceptance stored its certificate row")
			require.Nil(t, rows.certificate, "a failed acceptance stored its certificate row")
			require.Equal(t, events, live.auditEvents(t), "a failed acceptance recorded an event")
			require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())

			accepted, err := live.ceremonies.Accept(t.Context(), certification)
			require.NoError(t, err)
			require.Equal(t, int64(2), live.identity.acceptanceSignatures.Load(), "the next acceptance did not sign")

			rows = live.storedRows(t, seeded)
			require.Equal(t, 1, rows.certificates)
			require.NotNil(t, rows.certificate.Acceptance)
			require.Equal(t, accepted.Acceptance.Bytes, rows.certificate.Acceptance.Bytes)
			require.Equal(t, accepted.Acceptance.Hash, rows.certificate.Acceptance.Hash)
			require.Equal(t, 1, live.acceptedEvents(t, rows.certificate.Acceptance.Hash))
		})
	}
}

// raise stores the node's acceptance of a later certificate of the account
// at keyEpoch, which raises its floor there, leaving its other certificate
// rows as they are.
func (l *liveCeremonies) raise(t *testing.T, seeded seededAccount, keyEpoch int64) {
	t.Helper()

	acceptance := []byte("an acceptance at a later key epoch")
	certificate := []byte("a certificate of a later key epoch")

	var raised bool

	err := l.manager.Do(t.Context(), func(ctx context.Context) error {
		var err error
		raised, err = postgres.NewCertificateRepo(l.handle).PutAcceptance(ctx, &account.CertificateRow{
			AccountID:       seeded.accountID,
			KeyEpoch:        keyEpoch,
			VaultID:         seeded.vaultID,
			VaultHash:       seeded.manifest.VaultHash,
			CertificateHash: artifact.Hash(certificate),
			Acceptance:      &account.SignedBytes{Bytes: acceptance, Hash: artifact.Hash(acceptance)},
			AcceptedAt:      liveNow(),
		})

		return err
	})
	require.NoError(t, err)
	require.True(t, raised, "the floor was not raised")
}

// acceptedEvents counts the certificate_accepted events over an acceptance.
func (l *liveCeremonies) acceptedEvents(t *testing.T, acceptanceHash string) int {
	t.Helper()

	var count int

	err := l.database.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM audit_events WHERE event_type = $1 AND event_payload_hash = $2",
		audit.EventTypeCertificateAccepted.String(), acceptanceHash,
	).Scan(&count)
	require.NoError(t, err)

	return count
}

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

	require.Equal(t, first.Acceptance.Bytes, second.Acceptance.Bytes,
		"the same certificate was answered with two different acceptances")
	require.Equal(t, first.Acceptance.Hash, second.Acceptance.Hash)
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
			t.Context(), seeded.accountID, seeded.manifest.Hash())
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
			t.Context(), seeded.accountID, seeded.manifest.Hash())
		require.NoError(t, err)

		_, err = live.ceremonies.Accept(t.Context(), certification)
		require.ErrorIs(t, err, errorz.AccountStateInvalid)
		require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())

		stored, _, readErr := live.ceremonies.Certificate(t.Context(), seeded.accountID, 0)
		require.NoError(t, readErr)
		require.Equal(t, accepted.Acceptance.Bytes, stored.Acceptance.Bytes)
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
	require.Equal(t, stored.CertificateHash, after.CertificateHash,
		"a refused certificate overwrote the stored one")
	require.Equal(t, stored.Acceptance.Bytes, after.Acceptance.Bytes)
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
		t.Context(), seeded.accountID, seeded.manifest.Hash())
	require.NoError(t, err)

	err = live.ceremonies.Activate(t.Context(), accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: "sha256:" + repeatedDigit('c'),
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	})
	require.ErrorIs(t, err, errorz.AccountStateInvalid)

	_, found, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.False(t, found, "the closure kept the pending share")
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
