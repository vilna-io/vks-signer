package postgres_test

import (
	"crypto/rand"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestIdentityRepo_PreservesTheEncryptedSingletonWithoutReplacement(t *testing.T) {
	t.Parallel()

	testDB := newRepositoryTestDatabase(t)
	repo := postgres.NewIdentityRepo(postgres.NewHandle(testDB.owner))

	absent, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, present, "a first boot has no identity")
	require.Nil(t, absent)

	want := repositoryIdentityBundle(t)
	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	found, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, want, found)

	replacement := repositoryIdentityBundle(t)
	inserted, err = repo.Insert(t.Context(), replacement)
	require.NoError(t, err)
	require.False(t, inserted)

	found, present, err = repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, want, found)
}

func TestIdentityRepo_RejectsAStoredFingerprintMismatch(t *testing.T) {
	t.Parallel()

	testDB := newRepositoryTestDatabase(t)
	repo := postgres.NewIdentityRepo(postgres.NewHandle(testDB.owner))
	want := repositoryIdentityBundle(t)
	inserted, err := repo.Insert(t.Context(), want)
	require.NoError(t, err)
	require.True(t, inserted)

	_, err = testDB.owner.Exec(
		t.Context(),
		"UPDATE signer_identity SET identity_fingerprint = $1",
		repositoryTestHash('9'),
	)
	require.NoError(t, err)

	_, present, err := repo.Get(t.Context())
	require.ErrorContains(t, err, "fingerprint")
	require.False(t, present)
}

func repositoryIdentityBundle(t *testing.T) *domainsigner.Bundle {
	t.Helper()

	signerID := ids.NewSignerID()
	identityPublic, identityPrivate, err := identity.Generate(rand.Reader)
	require.NoError(t, err)
	defer func() {
		clear(identityPrivate)
		runtime.KeepAlive(identityPrivate)
	}()
	encryptionPublic, encryptionPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)
	defer func() {
		clear(encryptionPrivate)
		runtime.KeepAlive(encryptionPrivate)
	}()

	return &domainsigner.Bundle{
		SignerID:            signerID,
		PartyName:           ids.PartyName(signerID),
		IdentityPublicKey:   identityPublic,
		EncryptionPublicKey: encryptionPublic,
		SealedIdentityKey: secret.Sealed{
			KDFVersion: 1, WrappedDEK: []byte{0x00, 0xff}, DEKNonce: []byte{0x01},
			Nonce: []byte{0x02}, Ciphertext: []byte{0x00, 0x80, 0xff},
		},
		SealedEncryptionKey: secret.Sealed{
			KDFVersion: 1, WrappedDEK: []byte{0x10, 0xef}, DEKNonce: []byte{0x11},
			Nonce: []byte{0x12}, Ciphertext: []byte{0x10, 0x90, 0xef},
		},
		CreatedAtUnixMs: time.Date(2026, time.September, 1, 20, 0, 0, 123000000, time.UTC).UnixMilli(),
	}
}
