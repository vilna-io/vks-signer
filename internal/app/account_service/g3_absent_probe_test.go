package account_service_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

type absentProbeKey struct{}

type absentProbeAccounts struct {
	*postgres.AccountRepo

	missing            chan struct{}
	resumeStart        chan struct{}
	outcomeLocking     chan struct{}
	outcomeLocked      chan struct{}
	missingOnce        sync.Once
	outcomeLockingOnce sync.Once
	outcomeLockedOnce  sync.Once
}

func (a *absentProbeAccounts) GetLockByAccountID(
	ctx context.Context,
	id ids.AccountID,
) (*account.Account, error) {
	if ctx.Value(absentProbeKey{}) == "outcome" {
		a.outcomeLockingOnce.Do(func() { close(a.outcomeLocking) })
	}

	row, err := a.AccountRepo.GetLockByAccountID(ctx, id)
	if row == nil && err == nil && ctx.Value(absentProbeKey{}) == "start" {
		a.missingOnce.Do(func() { close(a.missing) })

		select {
		case <-a.resumeStart:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if row != nil && err == nil && ctx.Value(absentProbeKey{}) == "outcome" {
		a.outcomeLockedOnce.Do(func() { close(a.outcomeLocked) })
	}

	return row, err
}

type absentProbeAttempts struct {
	*postgres.CeremonyAttemptRepo

	startLocked chan struct{}
	resumeStart chan struct{}
	once        sync.Once
}

func (a *absentProbeAttempts) GetLockByAttemptID(
	ctx context.Context,
	id ids.AttemptID,
) (*account.Attempt, error) {
	row, err := a.CeremonyAttemptRepo.GetLockByAttemptID(ctx, id)
	if row != nil && err == nil && ctx.Value(absentProbeKey{}) == "start" {
		a.once.Do(func() { close(a.startLocked) })

		select {
		case <-a.resumeStart:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	return row, err
}

// The nil account result comes from the real database before the creator
// commits, not from a fake. Both contending operations then use real services.
func TestG3AdmissionsMissingAccountRaceDoesNotDeadlock(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()

	id := ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	seeded := seededAccount{accountID: id, manifest: liveManifest(id)}
	accounts := &absentProbeAccounts{
		AccountRepo:    postgres.NewAccountRepo(live.handle),
		missing:        make(chan struct{}),
		resumeStart:    make(chan struct{}),
		outcomeLocking: make(chan struct{}),
		outcomeLocked:  make(chan struct{}),
	}
	attempts := &absentProbeAttempts{
		CeremonyAttemptRepo: postgres.NewCeremonyAttemptRepo(live.handle),
		startLocked:         make(chan struct{}),
		resumeStart:         make(chan struct{}),
	}
	auditor := auditservice.New(
		live.manager,
		postgres.NewAuditEventRepo(live.handle),
		live.identity,
		auditservice.NewRespMapper(),
	)
	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      live.manager,
		Accounts:     accounts,
		Epochs:       postgres.NewEpochRepo(live.handle),
		Attempts:     attempts,
		Materials:    postgres.NewMaterialRepo(live.handle),
		Certificates: postgres.NewCertificateRepo(live.handle),
		Auditor:      auditor,
		Identity:     live.identity,
		Now:          liveNow,
	})
	admission := accountservice.New(accountservice.Dependencies{
		Manager:     live.manager,
		Accounts:    accounts,
		Vaults:      postgres.NewVaultRepo(live.handle),
		Settings:    postgres.NewSettingsRepo(live.handle),
		Auditor:     auditor,
		Descriptors: admitDescriptors(liveDescriptors()),
		Now:         liveNow,
	})
	admissions := accountservice.NewAdmissions(live.manager, admission, ceremonies)
	fresh := live.adoption(seeded, ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7())), account.AttemptKindDKG)
	fresh.ParentExpiry = liveNow().Add(time.Hour)
	startDone := make(chan error, 1)

	go func() {
		_, err := admissions.Start(
			context.WithValue(ctx, absentProbeKey{}, "start"),
			accountservice.Foundation{AccountID: id, Manifest: seeded.manifest},
			fresh,
		)
		startDone <- err
	}()

	select {
	case <-accounts.missing:
	case <-ctx.Done():
		t.Fatal("real missing-row read not reached")
	}

	// A competing admission becomes visible between Start's two statements.
	record, err := account.New(ids.VaultIDFromUUID(uuid.Must(uuid.NewV7())), seeded.manifest, liveNow())
	require.NoError(t, err)
	now := liveNow()
	require.NoError(t, live.manager.Do(ctx, func(tx context.Context) error {
		_, insertErr := postgres.NewVaultRepo(live.handle).Insert(tx, &vault.Vault{
			VaultID:    record.VaultID,
			State:      vault.StateInvited,
			VaultHash:  seeded.manifest.VaultHash,
			ReceivedAt: now,
			ExpiresAt:  now.Add(time.Hour),
			CreatedAt:  now,
			UpdatedAt:  now,
		})
		if insertErr != nil {
			return insertErr
		}

		_, insertErr = postgres.NewAccountRepo(live.handle).Create(tx, record, &account.Epoch{
			AccountID: id,
			KeyEpoch:  0,
			State:     account.EpochStatePreparing,
			CreatedAt: now,
			UpdatedAt: now,
		})

		return insertErr
	}))
	overdue := live.seedAttemptExpiring(t, seeded, liveNow().Add(-time.Minute))
	close(accounts.resumeStart)

	select {
	case <-attempts.startLocked:
	case <-ctx.Done():
		t.Fatal("Start did not lock the newly visible overdue sibling")
	}

	outcomeDone := make(chan error, 1)
	go func() {
		_, err := ceremonies.Succeed(
			context.WithValue(ctx, absentProbeKey{}, "outcome"),
			accountservice.Outcome{
				AttemptID: overdue,
				Response: artifact.Response{
					Canonical:         []byte("late attestation"),
					IdentitySignature: []byte("signature"),
				},
				EpochState: account.EpochStateAttested,
				AuditEvent: audit.EventDKGAttestationEmitted,
			},
		)
		outcomeDone <- err
	}()

	select {
	case <-accounts.outcomeLocking:
	case <-ctx.Done():
		t.Fatal("outcome did not try to lock the now-existing account")
	}

	// With the broken order, Succeed acquires the account while Start holds the
	// attempt, completing the deadlock cycle. With account-first ordering, this
	// acquisition blocks behind Start until its attempt barrier is released.
	select {
	case <-accounts.outcomeLocked:
	case <-time.After(time.Second):
	}

	close(attempts.resumeStart)
	startErr, outcomeErr := <-startDone, <-outcomeDone
	t.Logf("Start error: %v", startErr)
	t.Logf("Succeed error: %v", outcomeErr)

	for _, err := range []error{startErr, outcomeErr} {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			require.NotEqual(t, "40P01", pgErr.Code, "the account-before-attempt order still deadlocks")
		}
	}
}
