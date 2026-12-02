package account_service_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// This file carries the live fixture every ceremony case below is built on
// and no TestXxx of its own: it mirrors ceremonies.go, the source file that
// declares the type and the ports. The cases live beside the
// source file whose behaviour they pin — adoption_live_test.go,
// outcome_live_test.go, certificates_live_test.go, epoch_live_test.go and
// restart_live_test.go.

func liveNow() time.Time { return time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC) }

type liveCeremonies struct {
	ceremonies *accountservice.Ceremonies
	admissions *accountservice.Admissions
	manager    *postgres.Manager
	handle     *postgres.Database
	identity   *liveIdentity
}

type seededAccount struct {
	accountID ids.AccountID
	manifest  artifacts.AccountManifest
}

func newLiveCeremonies(t *testing.T) *liveCeremonies {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewDatabase(database.Pool(t))

	identity := seedLiveIdentity(t, handle)
	manager := postgres.NewManager(handle)
	auditor := auditservice.New(manager, postgres.NewAuditEventRepo(handle), identity, auditservice.NewRespMapper())

	accounts := postgres.NewAccountRepo(handle)

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      manager,
		Accounts:     accounts,
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     postgres.NewCeremonyAttemptRepo(handle),
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditor,
		Identity:     identity,
		Now:          liveNow,
	})

	// The admission door, real, because Admissions.Start runs it inside the
	// ceremony transaction. Every account these tests start is seeded first, so
	// the door converges on the stored row and its own gates — the ceiling and
	// the vault — are never the subject here; account_service's admission tests
	// are where those live.
	admission := accountservice.New(accountservice.Dependencies{
		Manager:     manager,
		Accounts:    accounts,
		Vaults:      postgres.NewVaultRepo(handle),
		Settings:    postgres.NewSettingsRepo(handle),
		Auditor:     auditor,
		Descriptors: admitDescriptors(liveDescriptors()),
		Now:         liveNow,
	})

	return &liveCeremonies{
		ceremonies: ceremonies,
		admissions: accountservice.NewAdmissions(manager, admission, ceremonies),
		manager:    manager,
		handle:     handle,
		identity:   identity,
	}
}

// liveManifest is one admissible EVM account manifest. The vault hash names a
// vault nothing resolves: the ceremony layer never looks it up, because the
// admission that would have is the manager's act, already committed.
func liveManifest(accountID ids.AccountID) artifacts.AccountManifest {
	return artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     accountID.UUID(),
		VaultHash:     artifact.Hash([]byte("the vault this account lives in")),
		AddressFormat: protocol.AddressFormatEVM,
		Protocol: artifacts.ProtocolBlock{
			Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
			Scheme:         protocol.SchemeECDSAMPC,
			Curve:          protocol.CurveSecp256k1,
			Backend:        "cb-mpc-go",
			BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		KeyEpoch:        0,
		CreatedAtUnixMs: liveNow().UnixMilli(),
		ExpiresAtUnixMs: liveNow().Add(time.Hour).UnixMilli(),
	}
}

// seedAccount writes the account and its first epoch together, the way the
// admission does, and then runs one Start over them so the foundation path
// itself is exercised beside every adoption these tests make.
//
// The seeding attempt's kind is SIGNING: the one kind no test in this file
// ever adopts of its own, so the attempt Start mints here is never a sibling
// any later Adopt or Start call can trip over.
func (l *liveCeremonies) seedAccount(t *testing.T) seededAccount {
	t.Helper()

	accountID := ids.AccountIDFromUUID(uuid.Must(uuid.NewV7()))
	manifest := liveManifest(accountID)
	seeded := seededAccount{accountID: accountID, manifest: manifest}

	record, err := account.New(ids.VaultIDFromUUID(uuid.Must(uuid.NewV7())), manifest, liveNow())
	require.NoError(t, err)

	now := liveNow()
	epoch := &account.Epoch{
		AccountID: accountID,
		KeyEpoch:  0,
		State:     account.EpochStatePreparing,
		CreatedAt: now,
		UpdatedAt: now,
	}

	// The by-account repository speaks only inside a transaction, the way the
	// admission itself writes it. The vault row is seeded in the invited state:
	// the accepted shape carries the manager's signed acceptance, which the
	// ceremony layer never reads — the row exists because the account's
	// foundation names it, and the foreign key enforces exactly that.
	vaults := postgres.NewVaultRepo(l.handle)
	accounts := postgres.NewAccountRepo(l.handle)

	foundation := &vault.Vault{
		VaultID:    record.VaultID,
		State:      vault.StateInvited,
		VaultHash:  manifest.VaultHash,
		ReceivedAt: now,
		ExpiresAt:  now.Add(time.Hour),
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	err = l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, vaultErr := vaults.Insert(ctx, foundation)
		if vaultErr != nil {
			return vaultErr
		}

		inserted, insertErr := accounts.Create(ctx, record, epoch)
		if insertErr != nil {
			return insertErr
		}

		if !inserted {
			require.Fail(t, "the seeded account insert matched an existing row")
		}

		return nil
	})
	require.NoError(t, err)

	seedAttemptID := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))
	_, err = l.admissions.Start(t.Context(),
		accountservice.Foundation{AccountID: accountID, Manifest: manifest},
		l.adoption(seeded, seedAttemptID, account.AttemptKindSigning))
	require.NoError(t, err)

	stored, err := l.ceremonies.Epoch(t.Context(), accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStatePreparing, stored.State,
		"Start moved the epoch of the foundation it only verifies")

	return seeded
}

func (*liveCeremonies) adoption(
	seeded seededAccount,
	attemptID ids.AttemptID,
	kind account.AttemptKind,
) accountservice.Adoption {
	request := []byte("the request this attempt is over")

	return accountservice.Adoption{
		AttemptID:    attemptID,
		AccountID:    seeded.accountID,
		KeyEpoch:     0,
		Kind:         kind,
		RequestBytes: request,
		RequestHash:  canonical.HashString(canonical.DomainAccountManifest, request),
		ExpiresAt:    liveNow().Add(time.Hour),
	}
}

func (l *liveCeremonies) seedAttempt(
	t *testing.T,
	seeded seededAccount,
	kind account.AttemptKind,
	state account.AttemptState,
) ids.AttemptID {
	t.Helper()

	id := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	_, err := l.ceremonies.Adopt(t.Context(), l.adoption(seeded, id, kind))
	require.NoError(t, err)

	if state == account.AttemptStateRunning {
		require.NoError(t, l.ceremonies.Begin(t.Context(), id))
	}

	return id
}

// material is the sealed share a DKG outcome commits beside its attestation.
func (*liveCeremonies) material(seeded seededAccount, state account.MaterialState) *account.Material {
	sealed := []byte("sealed share")

	return &account.Material{
		AccountID:      seeded.accountID,
		KeyEpoch:       0,
		State:          state,
		SealedBytes:    sealed,
		SealedHash:     artifact.Hash(sealed),
		PublicKey:      append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		CreatedAt:      liveNow(),
		UpdatedAt:      liveNow(),
	}
}

func (l *liveCeremonies) seedMaterial(t *testing.T, seeded seededAccount) {
	t.Helper()

	sealed := []byte("sealed share")

	_, err := postgres.NewMaterialRepo(l.handle).Insert(t.Context(), &account.Material{
		AccountID:      seeded.accountID,
		KeyEpoch:       0,
		State:          account.MaterialStatePending,
		SealedBytes:    sealed,
		SealedHash:     artifact.Hash(sealed),
		PublicKey:      append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		CreatedAt:      liveNow(),
		UpdatedAt:      liveNow(),
	})
	require.NoError(t, err)
}

func (l *liveCeremonies) auditEvents(t *testing.T) int {
	t.Helper()

	count, err := postgres.NewAuditEventRepo(l.handle).Count(t.Context())
	require.NoError(t, err)

	return int(count)
}

type liveIdentity struct {
	metadata             domainsigner.Identity
	private              coreidentity.PrivateKey
	acceptanceSignatures atomic.Int64
}

func (l *liveIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return l.metadata, nil
}

func (l *liveIdentity) SignAuditEvent(
	_ context.Context,
	value domainsigner.AuditEventCanonical,
) ([]byte, error) {
	return coreidentity.Sign(l.private, canonical.DomainAuditEvent, value)
}

func (l *liveIdentity) SignCertificateAcceptance(
	_ context.Context,
	value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	l.acceptanceSignatures.Add(1)

	return coreidentity.Sign(l.private, canonical.DomainCertificateAcceptance, value)
}

func seedLiveIdentity(t *testing.T, handle *postgres.Database) *liveIdentity {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerIDFromUUID(uuid.Must(uuid.NewV7()))
	sealed := secret.Sealed{
		KDFVersion: 1,
		WrappedDEK: []byte{0x01},
		DEKNonce:   []byte{0x02},
		Nonce:      []byte{0x03},
		Ciphertext: []byte{0x04},
	}

	inserted, err := postgres.NewIdentityRepo(handle).Insert(t.Context(), &domainsigner.Bundle{
		SignerID:            signerID,
		PartyName:           ids.PartyName(signerID),
		IdentityPublicKey:   coreidentity.PublicKey(public),
		EncryptionPublicKey: encryption.PublicKey().Bytes(),
		SealedIdentityKey:   sealed,
		SealedEncryptionKey: sealed,
		CreatedAtUnixMs:     liveNow().UnixMilli(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	return &liveIdentity{
		metadata: domainsigner.Identity{
			SignerID:            signerID,
			PartyName:           ids.PartyName(signerID),
			IdentityPublicKey:   coreidentity.PublicKey(public),
			IdentityFingerprint: coreidentity.PublicKey(public).Fingerprint(),
		},
		private: coreidentity.PrivateKey(private),
	}
}

const (
	lockOrderOutcome = "outcome"
	lockOrderAdopt   = "adopt"
)

// attemptRowFor is the PENDING row one adoption would insert.
func attemptRowFor(adoption accountservice.Adoption) *account.Attempt {
	return &account.Attempt{
		AttemptID:    adoption.AttemptID,
		AccountID:    adoption.AccountID,
		KeyEpoch:     adoption.KeyEpoch,
		Kind:         adoption.Kind,
		State:        account.AttemptStatePending,
		RequestBytes: adoption.RequestBytes,
		RequestHash:  adoption.RequestHash,
		ExpiresAt:    adoption.ExpiresAt,
		CreatedAt:    liveNow(),
		UpdatedAt:    liveNow(),
	}
}

// certification is one announced certificate over the given bytes.
func (*liveCeremonies) certification(
	seeded seededAccount,
	certificateBytes []byte,
) accountservice.Certification {
	return accountservice.Certification{
		AccountID:           seeded.accountID,
		KeyEpoch:            0,
		AccountManifestHash: seeded.manifest.Hash(),
		CertificateBytes:    certificateBytes,
		CertificateHash:     artifact.Hash(certificateBytes),
	}
}

// seedAttemptExpiring adopts one RUNNING key generation with a chosen
// deadline. The kind is fixed: every deadline rule these tests exercise is
// about the ONE attempt per epoch a DKG may have, which is the kind whose
// sibling rules are strictest.
func (l *liveCeremonies) seedAttemptExpiring(
	t *testing.T,
	seeded seededAccount,
	expiresAt time.Time,
) ids.AttemptID {
	t.Helper()

	id := ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7()))

	adoption := l.adoption(seeded, id, account.AttemptKindDKG)
	adoption.ExpiresAt = expiresAt

	_, err := l.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)
	require.NoError(t, l.ceremonies.Begin(t.Context(), id))

	return id
}
