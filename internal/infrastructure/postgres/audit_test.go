package postgres_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// An upgrade assigns unknown history without rewriting any signed evidence.
func TestAuditActorMigration(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	const migrations = "../../../database/postgres/migrations"
	pgtest.Migrate(t, migrations, testDB.databaseDSN, "goto", "14")
	signer := uuid.New()
	now := repositoryTestTime()
	repositoryTestSignerIdentity(t, testDB.owner, signer, now)
	eventID := uuid.New()
	_, err := testDB.owner.Exec(
		t.Context(),
		`INSERT INTO audit_events(event_id,signer_id,sequence,event_type,event_payload_hash,canonical_bytes,canonical_hash,identity_signature,created_at,updated_at) VALUES($1,$2,0,'hub_paired','','canonical',$3,'signature',$4,$4)`,
		eventID,
		signer,
		repositoryTestHash('a'),
		now,
	)
	require.NoError(t, err)
	pgtest.Migrate(t, migrations, testDB.databaseDSN, "goto", "15")
	pgtest.Migrate(t, migrations, testDB.databaseDSN, "up")
	var kind string
	var user *uuid.UUID
	var login *string
	var canonical, signature []byte
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT actor_kind,actor_user_id,actor_login_snapshot,canonical_bytes,identity_signature FROM audit_events WHERE event_id=$1`, eventID).
			Scan(&kind, &user, &login, &canonical, &signature),
	)
	require.Equal(t, "historical_unknown", kind)
	require.Nil(t, user)
	require.Nil(t, login)
	require.Equal(t, []byte("canonical"), canonical)
	require.Equal(t, []byte("signature"), signature)
	// The paired-null and kind checks are independent of application validation.
	for _, statement := range []string{
		`UPDATE audit_events SET actor_kind='human'`,
		`UPDATE audit_events SET actor_kind='invalid'`,
		`UPDATE audit_events SET actor_login_snapshot='Owner'`,
	} {
		_, err = testDB.owner.Exec(t.Context(), statement)
		require.Equal(t, "23514", postgresCode(t, err))
	}
	_, err = testDB.owner.Exec(
		t.Context(),
		`UPDATE audit_events SET actor_kind='human',actor_user_id=$1,actor_login_snapshot='Owner'`,
		uuid.New(),
	)
	require.Equal(t, "23503", postgresCode(t, err))
	pgtest.Migrate(t, migrations, testDB.databaseDSN, "down", "1")
	for _, table := range []string{"auth_users", "auth_settings", "auth_sessions", "auth_totp"} {
		_, err = testDB.owner.Exec(t.Context(), "SELECT count(*) FROM "+table)
		require.NoError(t, err)
	}
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT canonical_bytes,identity_signature FROM audit_events WHERE event_id=$1`, eventID).
			Scan(&canonical, &signature),
	)
	require.Equal(t, []byte("canonical"), canonical)
	require.Equal(t, []byte("signature"), signature)
}
