package postgres_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The tables that hold a secret: the sealed identity keys, the sealed key
// share, the local credentials and the encrypted RPC configuration. A write
// that PostgreSQL refuses names the failing row in its DETAIL, and the driver's
// error carries that DETAIL, so the error a repository returns has to hold
// neither a parameter nor the DETAIL, in any rendering and in the hex and base64
// forms of the bytes. Each test makes one write fail on a CHECK of its table,
// the refusal whose DETAIL prints the whole row.

func requireCarriesNone(t *testing.T, err error, secrets ...[]byte) {
	t.Helper()

	// The refusal is the CHECK of the table, not a connection or a privilege
	// failure that would carry nothing whatever the code did.
	require.ErrorContains(t, err, "violates check constraint")

	hidden := make([]string, 1, 1+4*len(secrets))
	hidden[0] = "Failing row contains"

	for _, material := range secrets {
		hidden = append(hidden,
			string(material), hex.EncodeToString(material),
			base64.StdEncoding.EncodeToString(material), base64.RawStdEncoding.EncodeToString(material))
	}

	for _, rendered := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, needle := range hidden {
			require.NotContains(t, rendered, needle)
		}
	}
}

func TestIdentityRepo_InsertFailureCarriesNoSecret(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewIdentityRepo(postgres.NewHandle(testDB.owner))

	bundle := repositoryIdentityBundle(t)
	bundle.SealedIdentityKey = secret.Sealed{
		KDFVersion: 1,
		WrappedDEK: []byte("wrapped-dek-private-marker"),
		DEKNonce:   []byte("dek-nonce-private-marker"),
		Nonce:      []byte("nonce-private-marker-123"),
		Ciphertext: []byte("ciphertext-private-marker"),
	}
	// The party name must be the urn of the signer id: any other value fails the
	// row's CHECK after every column, the sealed keys included, has been bound.
	bundle.PartyName = ids.PartyName(ids.SignerID(uuid.Must(uuid.NewV7())))

	_, err := repo.Insert(t.Context(), bundle)

	requireCarriesNone(t, err, bundle.SealedIdentityKey.Encode(), bundle.SealedEncryptionKey.Encode(),
		[]byte("ciphertext-private-marker"), []byte("wrapped-dek-private-marker"))
}

func TestMaterialRepo_InsertFailureCarriesNoSecret(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	database := postgres.NewHandle(testDB.owner)
	_, owner := repositoryTestSeededAccount(t, database)

	sealed := []byte("sealed-share-private-marker")
	material := repositoryTestMaterial(owner, owner.KeyEpoch, sealed, 0x01)
	material.SealedHash = "sha256:too-short"

	_, err := postgres.NewMaterialRepo(database).Insert(t.Context(), material)

	requireCarriesNone(t, err, sealed)
}

func TestAuthRepo_InsertFailureCarriesNoCredential(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	now := time.Now().UTC().Truncate(time.Microsecond)

	phc := "$argon2id$v=19$m=19456,t=2,p=1$private-marker-salt$private-marker-hash"
	// An active user carries no temporary expiry: the row's CHECK refuses this
	// one after the password hash has been bound.
	err := manager.Do(t.Context(), func(ctx context.Context) error {
		return repo.InsertUser(ctx, auth.User{
			ID: ids.UserID(uuid.Must(uuid.NewV7())), Login: "owner", Role: auth.RoleOwner,
			State: auth.UserStateActive, PasswordPHC: phc, CredentialsVersion: 1,
			TemporaryExpiresAt: null.From(now.Add(time.Hour)),
			CreatedAt:          now, UpdatedAt: now,
		})
	})

	requireCarriesNone(t, err, []byte(phc), []byte("private-marker-hash"))
}

func TestAuthRepo_TOTPInsertFailureCarriesNoCiphertext(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	now := time.Now().UTC().Truncate(time.Microsecond)
	userID := ids.UserID(uuid.Must(uuid.NewV7()))
	sessionID := ids.SessionID(uuid.Must(uuid.NewV7()))

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		insertErr := repo.InsertUser(ctx, auth.User{
			ID: userID, Login: "owner", Role: auth.RoleOwner, State: auth.UserStateActive,
			PasswordPHC: "phc", CredentialsVersion: 1, CreatedAt: now, UpdatedAt: now,
		})
		if insertErr != nil {
			return insertErr
		}

		return repo.InsertSession(ctx, auth.Session{
			ID: sessionID, UserID: userID, State: auth.SessionStateAuthenticated, CredentialsVersion: 1,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Minute),
		})
	}))

	ciphertext := []byte("totp-ciphertext-private-marker")
	// A draft carries an expiry and no accepted step; this one carries neither
	// an expiry nor a step the draft shape allows, so the row's CHECK refuses it.
	err := manager.Do(t.Context(), func(ctx context.Context) error {
		return repo.ReplaceDraft(ctx, auth.TOTP{
			GenerationID: ids.GenerationID(uuid.Must(uuid.NewV7())), UserID: userID, SessionID: sessionID,
			Ciphertext: ciphertext, LastAcceptedStep: null.From(int64(7)),
		})
	})

	requireCarriesNone(t, err, ciphertext)
}

func TestRPCSourceRepo_ReplaceFailureCarriesNoCiphertext(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewRPCSourceRepo(postgres.NewHandle(testDB.owner))
	ciphertext := []byte("rpc-config-ciphertext-private-marker")

	err := repo.Replace(t.Context(), rpcsource.Source{
		Metadata: rpcsource.Metadata{
			ChainGID: "NOT A CHAIN",
			SourceID: ids.RPCSourceID(uuid.Must(uuid.NewV7())),
		},
		ConfigCiphertext: ciphertext,
	})

	requireCarriesNone(t, err, ciphertext)
}

// The API process never reads a sealed recovery key, a signed announcement or
// the bytes of a backup copy, the node's own included; PostgreSQL refuses the
// read, not the repository. What restorability is computed from stays
// readable.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one connection.
func TestTheAPIRoleCannotReadSealedKeysOrCopyBytes(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabaseOnShared(t))

	// Every statement reads no row (WHERE false): the grants are checked before
	// a predicate matters, and the shared tables hold other tests' rows.
	for _, tc := range []struct {
		table, column string
	}{
		{"recovery_keys", "sealed_private_key"},
		{"recovery_keys", "announcement_canonical"},
		{"recovery_keys_seen", "announcement_canonical"},
		{"backup_copies", "canonical"},
		{"backup_rounds", "own_copy_canonical"},
	} {
		t.Run(tc.table+"."+tc.column, func(t *testing.T) {
			_, err := fixture.api.Exec(t.Context(), `SELECT `+tc.column+` FROM `+tc.table+` WHERE false`)
			require.Equal(t, "42501", postgresCode(t, err))

			_, err = fixture.signer.Exec(t.Context(), `SELECT `+tc.column+` FROM `+tc.table+` WHERE false`)
			require.NoError(t, err, "the signer process reads what it stores")
		})
	}

	for _, statement := range []string{
		`SELECT vault_id, issue, public_key, created_at FROM recovery_keys WHERE false`,
		`SELECT vault_id, signer_id, issue, held_issues FROM recovery_keys_seen WHERE false`,
		`SELECT account_id, round_id, vault_id, vault_hash, key_set_hash, certificate_hash, certificate_file, state
			FROM backup_rounds WHERE false`,
		`SELECT account_id, round_id, seat, signer_id, backup_hash FROM backup_copies WHERE false`,
	} {
		_, err := fixture.api.Exec(t.Context(), statement)
		require.NoError(t, err, statement)
	}
}
