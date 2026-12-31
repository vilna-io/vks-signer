package bootstrap_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

func recoveryPHC(password string) string {
	// Exact upstream CLI profile and its 32 ASCII hex-symbol salt.
	salt := []byte("0123456789abcdef0123456789abcdef")
	key := argon2.IDKey([]byte(password), salt, 3, 65536, 1, 32)

	return fmt.Sprintf(
		"$argon2id$v=19$m=65536,t=3,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}

// The owner recovery script replaces the owner's credentials and touches
// nothing else: identity, pairing, key material, decisions and audit keep
// their bytes, every session and personal factor of the owner goes, and the
// recovered owner activates again.
func TestOwnerSQLRecovery(t *testing.T) {
	t.Parallel()
	db := pgtest.Clone(t)
	pool := db.Pool(t, pgtest.Owner, 3)
	seedPreservedOwnerState(t, pool)
	// psql runs one connection at a time, and libpq refuses pgx's own
	// parameters as unknown server settings.
	parsed, err := url.Parse(db.DSN(t, pgtest.Owner, 1))
	require.NoError(t, err)
	query := parsed.Query()
	query.Del("default_query_exec_mode")
	query.Del("pool_max_conns")
	parsed.RawQuery = query.Encode()
	psqlDSN := parsed.String()
	phc := recoveryPHC("temporary recovery input")
	run := func(script, hash string, want bool) {
		t.Helper()
		cmd := exec.CommandContext(
			t.Context(),
			"psql",
			"-X",
			"--no-password",
			"--set=ON_ERROR_STOP=1",
			"--dbname",
			psqlDSN,
			"-f",
			filepath.Join("..", "..", "build", "auth", script),
		)
		cmd.Stdin = strings.NewReader(hash + "\t" + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + "\n\\.\n")
		out, err := cmd.CombinedOutput()
		require.NotContains(t, string(out), hash)
		if want {
			require.NoError(t, err, "%s", out)
		} else {
			require.Error(t, err, "%s", out)
		}
	}
	seedPendingOwner(t, pool, phc)
	var owner string
	var version int64
	require.NoError(
		t,
		pool.QueryRow(t.Context(), "SELECT user_id::text,credentials_version FROM auth_users WHERE role='owner'").
			Scan(&owner, &version),
	)
	require.EqualValues(t, 1, version)
	// Existing auth service verifies salt32 and enters pending activation.
	database := postgres.NewHandle(pool)
	signer := ids.NewSignerID()
	service := authservice.New(authservice.Params{
		Settings:  postgres.NewAuthRepo(database),
		Users:     postgres.NewAuthRepo(database),
		Sessions:  postgres.NewAuthRepo(database),
		TOTP:      postgres.NewAuthRepo(database),
		Manager:   postgres.NewManager(database),
		Hasher:    authcrypto.NewPasswordHasher(),
		Codes:     authcrypto.NewTOTPCodes(),
		Protector: nil,
		SignerID:  signer,
		Now:       time.Now,
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
	})
	issued, err := service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("temporary recovery input")},
	)
	require.NoError(t, err)
	require.Equal(t, "activation_required", issued.Session.Flow.State)
	_, err = pool.Exec(
		t.Context(),
		"INSERT INTO auth_totp(generation_id,user_id,kind,ciphertext,last_accepted_step) VALUES(gen_random_uuid(),$1,'active',$2,1)",
		owner,
		[]byte("synthetic encrypted factor"),
	)
	require.NoError(t, err)
	// Snapshot every pre-auth table; recovery has no authority over identity,
	// pairing, key material, decisions, audit or their historical byte values.
	snapshot := func() []byte {
		t.Helper()
		var tables []string
		rows, e := pool.Query(
			t.Context(),
			"SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename NOT LIKE 'auth_%' ORDER BY tablename",
		)
		require.NoError(t, e)
		for rows.Next() {
			var table string
			require.NoError(t, rows.Scan(&table))
			tables = append(tables, table)
		}
		rows.Close()
		var out bytes.Buffer
		for _, table := range tables {
			var value string
			require.NoError(
				t,
				pool.QueryRow(t.Context(), `SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text)::text,'[]') FROM `+table+` t`).
					Scan(&value),
			)
			out.WriteString(table + value)
		}

		return out.Bytes()
	}
	before := snapshot()
	newPHC := recoveryPHC("replacement recovery input")
	run("recover-owner.sql", newPHC, true)
	require.Equal(t, before, snapshot())
	var afterID string
	require.NoError(
		t,
		pool.QueryRow(t.Context(), "SELECT user_id::text,credentials_version FROM auth_users WHERE role='owner'").
			Scan(&afterID, &version),
	)
	require.Equal(t, owner, afterID)
	require.EqualValues(t, 2, version)
	_, err = service.Authenticate(t.Context(), issued.Token, false)
	require.Error(t, err)
	_, err = service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("temporary recovery input")},
	)
	require.Error(t, err)
	var count int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth_totp").Scan(&count))
	require.Zero(t, count)
	replacement, err := service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("replacement recovery input")},
	)
	require.NoError(t, err)
	require.Equal(t, "activation_required", replacement.Session.Flow.State)
	principal, err := service.Authenticate(t.Context(), replacement.Token, false)
	require.NoError(t, err)
	renamed := "RecoveredOwner"
	activated, err := service.Activate(
		t.Context(),
		principal,
		authservice.ActivateDTO{Login: null.From(renamed), Password: []byte("permanent recovery input")},
	)
	require.NoError(t, err)
	// Best-effort local cleanup failure cannot reactivate a password after activation.
	require.Error(
		t,
		bootstrap.RemoveInitialOwnerCredentials(
			filepath.Join(t.TempDir(), "missing"),
			principal.UserID(),
			principal.CredentialsVersion(),
		),
	)
	_, err = service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: renamed, Password: []byte("replacement recovery input")},
	)
	require.Error(t, err)
	restartDir := t.TempDir()
	require.NoError(t, os.Chmod(restartDir, 0700))
	require.NoError(t, bootstrap.EnsureInitialOwner(t.Context(), service, restartDir))
	run("recover-owner.sql", newPHC, true) // Existing active owner is recovered without identity/login changes.
	_, err = service.Authenticate(t.Context(), activated.Token, false)
	require.Error(t, err)
	var afterLogin string
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT login FROM auth_users WHERE role='owner'").Scan(&afterLogin))
	require.Equal(t, renamed, afterLogin)
	require.Equal(t, before, snapshot())
	require.NoError(
		t,
		pool.QueryRow(t.Context(), "SELECT credentials_version FROM auth_users WHERE role='owner'").Scan(&version),
	)
	require.EqualValues(t, 4, version)
	run("recover-owner.sql", "malformed PHC", false)
	require.NoError(
		t,
		pool.QueryRow(t.Context(), "SELECT credentials_version FROM auth_users WHERE role='owner'").Scan(&version),
	)
	require.EqualValues(t, 4, version)
	// Missing owner/sentinel and wrong migration markers fail within the transaction.
	_, err = pool.Exec(t.Context(), "UPDATE schema_migrations SET dirty=true")
	require.NoError(t, err)
	run("recover-owner.sql", newPHC, false)
	_, err = pool.Exec(t.Context(), "UPDATE schema_migrations SET dirty=false")
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), "UPDATE auth_users SET role='operator' WHERE user_id=$1", owner)
	require.NoError(t, err)
	run("recover-owner.sql", newPHC, false)
	_, err = pool.Exec(t.Context(), "UPDATE auth_users SET role='owner' WHERE user_id=$1", owner)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), "DELETE FROM auth_settings")
	require.NoError(t, err)
	run("recover-owner.sql", newPHC, false)
}

// ownerCLIGoldenPHC is the output of the official Argon2 reference CLI
// (https://github.com/P-H-C/phc-winner-argon2, Debian/Ubuntu package argon2
// 0~20190702+dfsg-5, reference release 20190702) for the operator recipe in
// docs/local-auth-operations.md, run once with a fixed synthetic password and
// salt:
//
//	printf '%s' 'synthetic CLI interoperability fixture' |
//	  argon2 0123456789abcdef0123456789abcdef -id -v 13 -m 16 -t 3 -p 1 -l 32 -e
//
// The vector is checked in rather than regenerated so the proof runs without
// the CLI installed.
const ownerCLIGoldenPHC = "$argon2id$v=19$m=65536,t=3,p=1$" +
	"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$9O0tSHlpdy+TlKomjK3a5v+UGmqMos6yjMXnavfog64"

func TestOwnerCLIProfileInteroperability(t *testing.T) {
	t.Parallel()
	hasher := authcrypto.NewPasswordHasher()
	valid, err := hasher.Verify(t.Context(), ownerCLIGoldenPHC, []byte("synthetic CLI interoperability fixture"))
	require.NoError(t, err)
	require.True(t, valid)
	valid, err = hasher.Verify(t.Context(), ownerCLIGoldenPHC, []byte("another synthetic password"))
	require.NoError(t, err)
	require.False(t, valid)
}

// seedPendingOwner provisions the initial owner as fresh provisioning
// leaves it: pending activation under a temporary password whose verifier is
// phc, at credential generation 1, with the initialization marker
// provisioned.
func seedPendingOwner(t *testing.T, pool *pgxpool.Pool, phc string) {
	t.Helper()
	var owner string
	require.NoError(t, pool.QueryRow(
		t.Context(),
		`INSERT INTO auth_users(user_id,login,role,state,password_phc,temporary_expires_at,credentials_version,created_at,updated_at)
		 VALUES(gen_random_uuid(),'owner','owner','pending',$1,now()+interval '1 hour',1,now(),now()) RETURNING user_id::text`,
		phc,
	).Scan(&owner))
	_, err := pool.Exec(
		t.Context(),
		"UPDATE auth_settings SET initialization_state='provisioned',initial_owner_id=$1,provisioned_at=now() WHERE id=1",
		owner,
	)
	require.NoError(t, err)
}

func seedPreservedOwnerState(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	database := postgres.NewHandle(pool)
	custodian, err := keyprotector.OpenSigner(
		t.Context(),
		filepath.Join(t.TempDir(), "signer"),
		postgres.NewIdentityRepo(database),
	)
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))
	tx, err := pool.Begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(t.Context()) }()
	statements := []string{
		`INSERT INTO hub_pairing(singleton,hub_id,identity_public_key,identity_fingerprint,endpoint,session_generation,paired_at,created_at,updated_at) VALUES(true,gen_random_uuid(),'synthetic public key','sha256:'||repeat('a',64),'https://hub.example',1,now(),now(),now())`,
		`INSERT INTO vaults(vault_id,vault_hash,state,manifest_canonical,received_at,expires_at,created_at,updated_at) VALUES('11111111-1111-4111-8111-111111111111','sha256:'||repeat('b',64),'invited','synthetic manifest',now(),now()+interval '1 hour',now(),now())`,
		`INSERT INTO accounts(account_id,vault_id,address_format,chain_family,suite,key_epoch,state,manifest_canonical,account_manifest_hash,created_at,updated_at) VALUES('22222222-2222-4222-8222-222222222222','11111111-1111-4111-8111-111111111111','synthetic','evm','synthetic',0,'provisioning','synthetic manifest',repeat('c',64),now(),now())`,
		`INSERT INTO account_epochs(account_id,key_epoch,state,created_at,updated_at) VALUES('22222222-2222-4222-8222-222222222222',0,'material_pending',now(),now())`,
		`INSERT INTO key_material(account_id,key_epoch,state,attempt_id,sealed_bytes,sealed_hash,public_key,own_public_share,suite,created_at,updated_at) VALUES('22222222-2222-4222-8222-222222222222',0,'pending',gen_random_uuid(),'synthetic sealed share','sha256:'||repeat('d',64),'synthetic public key','synthetic own public share','synthetic',now(),now())`,
	}
	for _, statement := range statements {
		_, err = tx.Exec(t.Context(), statement)
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit(t.Context()))
}
