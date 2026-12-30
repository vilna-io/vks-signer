package postgres_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// An upgrade assigns unknown history without rewriting any signed evidence.
func TestAuditActorMigration(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "14")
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
	testDB.clone.Migrate(t, "goto", "15")
	testDB.clone.Migrate(t, "up")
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
	testDB.clone.Migrate(t, "down", "1")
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

// The read of an account's newest event is served by
// audit_events_account_sequence_idx in both plan modes: the plan built for
// the account it is given and the generic plan a prepared statement may fall
// back to each read the index backwards and sort nothing, so the read stops
// at the account's first entry instead of reading the whole table.
func TestTheAccountSequenceIndexServesTheLatestAccountEvent(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	statement := statementOf(t, "audit_events.sql", "AuditEventFindLatestByAccountID")

	// The generic plan's placeholder is no protocol parameter, so the
	// statement goes as a plain simple query, which nothing rewrites.
	for mode, query := range map[string]string{
		"custom":  "EXPLAIN " + strings.ReplaceAll(statement, "sqlc.arg('account_id')", "'"+uuid.NewString()+"'::uuid"),
		"generic": "EXPLAIN (GENERIC_PLAN) " + strings.ReplaceAll(statement, "sqlc.arg('account_id')", "$1"),
	} {
		var plan strings.Builder

		require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off")
			require.NoError(t, execErr)

			results, queryErr := tx.Conn().PgConn().Exec(t.Context(), query).ReadAll()
			require.NoError(t, queryErr)
			require.Len(t, results, 1)

			for _, row := range results[0].Rows {
				plan.WriteString(string(row[0]) + "\n")
			}

			return nil
		}))

		require.Contains(t, plan.String(), "audit_events_account_sequence_idx",
			"the %s plan of the latest account event is not served by the index:\n%s", mode, plan.String())
		require.NotContains(t, plan.String(), "Sort",
			"the %s plan of the latest account event sorts:\n%s", mode, plan.String())
	}
}
