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

// One acceptance stores the certificate row and the account's acceptance row
// in one unit, and they say the same: the mark is the certificate's epoch,
// over the certificate and the acceptance the node answers.
func TestAnAcceptanceStoresItsCertificateAndItsRowTogether(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	accepted, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
	require.NoError(t, err)

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.NotNil(t, rows.certificate)
	require.NotNil(t, rows.acceptance, "the acceptance stored no acceptance row")
	require.Equal(t, accepted.AcceptanceBytes, rows.certificate.AcceptanceBytes)

	require.EqualValues(t, rows.certificate.KeyEpoch, rows.acceptance.KeyEpoch)
	require.Equal(t, rows.certificate.CertificateHash, rows.acceptance.CertificateHash)
	require.Equal(t, rows.certificate.AcceptanceBytes, rows.acceptance.Bytes)
	require.Equal(t, rows.certificate.AcceptanceHash, rows.acceptance.Hash)
	require.Equal(t, seeded.vaultID, rows.acceptance.VaultID)

	require.Equal(t, 1, live.acceptedEvents(t, rows.acceptance.Hash))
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
					t.Context(), seeded.accountID, seeded.manifest.Hash(), "aborted")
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
				require.Equal(t, before.certificate.AcceptanceBytes, accepted.AcceptanceBytes)
			}

			require.Equal(t, signatures, live.identity.acceptanceSignatures.Load())
			require.Equal(t, before, live.storedRows(t, seeded))
		})
	}
}

// The hub repeats the account's current certificate after the node signed a
// later key epoch: the stored certificate row answers it, byte for byte,
// whatever the mark, and nothing is signed, written or recorded.
func TestAStoredCertificateBelowTheMarkIsAnsweredAgain(t *testing.T) {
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
	require.Equal(t, stored.AcceptanceBytes, again.AcceptanceBytes)
	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load())
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t), "a repeat below the mark grew the audit chain")
}

// Below the mark the node signs nothing: an epoch without a certificate row
// is refused by the mark rule, and another certificate of an epoch with one
// is the conflict of that row. Both are refused before any lock: they are
// answered while another unit holds the vault row and the account row.
func TestAnAcceptanceBelowTheMarkIsNotSigned(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	_, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
	require.NoError(t, err)

	live.raise(t, seeded, 3)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)
	signatures := live.identity.acceptanceSignatures.Load()

	below := live.certification(seeded, []byte("a certificate below the mark"))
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

	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load(), "an acceptance below the mark was signed")
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t))
}

// A certificate row with no acceptance row is a state no writer leaves: it
// is a fault of the node's own storage, answered without signing or writing.
func TestACertificateRowWithoutItsAcceptanceRowIsAFault(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))
	acceptance := []byte("an acceptance stored without its row")

	inserted, err := postgres.NewCertificateRepo(live.handle).Insert(t.Context(), &account.Certificate{
		AccountID:        seeded.accountID,
		KeyEpoch:         certification.KeyEpoch,
		CertificateBytes: certification.CertificateBytes,
		CertificateHash:  certification.CertificateHash,
		AcceptanceBytes:  acceptance,
		AcceptanceHash:   artifact.Hash(acceptance),
		CreatedAt:        liveNow(),
		UpdatedAt:        liveNow(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)

	_, err = live.ceremonies.Accept(t.Context(), certification)

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Zero(t, live.identity.acceptanceSignatures.Load())
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t))
}

// unraisedAcceptances raises no row: the storing unit finds the account's
// acceptance row not raised after it inserted the certificate row.
type unraisedAcceptances struct {
	accountservice.Acceptances
}

func (unraisedAcceptances) Raise(context.Context, account.Acceptance) (bool, error) {
	return false, nil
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

// The certificate row, the acceptance row and the audit event are stored in
// one unit: when the raise or the append fails after the certificate row was
// inserted, none of the three is stored, and the next acceptance of the same
// certificate signs again and stores them.
func TestAFailedAcceptanceStoresNothingAndTheNextOneStores(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(params *accountservice.CeremoniesParams)
	}{
		{
			name: "the acceptance row is not raised",
			change: func(params *accountservice.CeremoniesParams) {
				params.Acceptances = unraisedAcceptances{Acceptances: params.Acceptances}
			},
		},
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
			require.Nil(t, rows.acceptance, "a failed acceptance stored its acceptance row")
			require.Equal(t, events, live.auditEvents(t), "a failed acceptance recorded an event")
			require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())

			accepted, err := live.ceremonies.Accept(t.Context(), certification)
			require.NoError(t, err)
			require.Equal(t, int64(2), live.identity.acceptanceSignatures.Load(), "the next acceptance did not sign")

			rows = live.storedRows(t, seeded)
			require.Equal(t, 1, rows.certificates)
			require.NotNil(t, rows.acceptance)
			require.Equal(t, accepted.AcceptanceBytes, rows.certificate.AcceptanceBytes)
			require.Equal(t, accepted.AcceptanceHash, rows.acceptance.Hash)
			require.Equal(t, 1, live.acceptedEvents(t, rows.acceptance.Hash))
		})
	}
}

// raise stores the account's mark at keyEpoch, as an acceptance of a later
// certificate would, leaving its certificate rows as they are.
func (l *liveCeremonies) raise(t *testing.T, seeded seededAccount, keyEpoch uint64) {
	t.Helper()

	acceptance := []byte("an acceptance at a later key epoch")
	certificate := []byte("a certificate of a later key epoch")

	var raised bool

	err := l.manager.Do(t.Context(), func(ctx context.Context) error {
		var err error
		raised, err = postgres.NewAcceptanceRepo(l.handle).Raise(ctx, account.Acceptance{
			AccountID:       seeded.accountID,
			VaultID:         seeded.vaultID,
			KeyEpoch:        keyEpoch,
			CertificateHash: artifact.Hash(certificate),
			Bytes:           acceptance,
			Hash:            artifact.Hash(acceptance),
			AcceptedAt:      liveNow(),
		})

		return err
	})
	require.NoError(t, err)
	require.True(t, raised, "the mark was not raised")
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
