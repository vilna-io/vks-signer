package postgres_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
)

// The actor checks hold whatever the application validates: a human actor
// names a user and a login, a system actor neither, any other kind is
// refused, and a human actor names a user that exists.
func TestTheAuditActorChecksHoldIndependentlyOfTheApplication(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	signer := uuid.New()
	now := repositoryTestTime()
	repositoryTestSignerIdentity(t, testDB.owner, signer, now)
	_, err := testDB.owner.Exec(
		t.Context(),
		`INSERT INTO audit_events(event_id,signer_id,sequence,event_type,event_payload_hash,canonical_bytes,canonical_hash,identity_signature,created_at,updated_at,actor_kind) VALUES($1,$2,0,'hub_paired','','canonical',$3,'signature',$4,$4,'system')`,
		uuid.New(),
		signer,
		repositoryTestHash('a'),
		now,
	)
	require.NoError(t, err)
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

// The event types the chain records once per fact are exactly what the
// storage can find by type and payload: the statement that reads them names
// exactly those types, and the predicate of the index covers each of them.
func TestTheOncePerFactTypesAreTheIndexedOnes(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)

	var predicate string
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `
		SELECT pg_get_expr(i.indpred, i.indrelid)
		FROM pg_index AS i
		JOIN pg_class AS c ON c.oid = i.indexrelid
		WHERE c.relname = 'audit_events_once_fact_idx'`).Scan(&predicate))

	indexed := quotedNames(predicate)

	source, err := os.ReadFile(filepath.Join("sql", "audit_events.sql"))
	require.NoError(t, err)

	_, statement, found := strings.Cut(string(source), "-- name: AuditEventFindByTypeAndPayload")
	require.True(t, found, "the statement is not in sql/audit_events.sql")

	statement, _, _ = strings.Cut(statement, ";")
	_, list, found := strings.Cut(statement, "event_type IN (")
	require.True(t, found, "the statement names no type list")

	list, _, _ = strings.Cut(list, ")")
	searched := quotedNames(list)

	for _, eventType := range audit.RecordedOnceTypes() {
		require.Contains(t, indexed, string(eventType),
			"the predicate of audit_events_once_fact_idx is behind: it does not cover %s", eventType)
		require.Contains(t, searched, string(eventType),
			"the type list of AuditEventFindByTypeAndPayload is behind: it does not name %s", eventType)
	}

	recorded := make([]string, 0, len(audit.RecordedOnceTypes()))
	for _, eventType := range audit.RecordedOnceTypes() {
		recorded = append(recorded, string(eventType))
	}

	require.ElementsMatch(t, recorded, indexed,
		"the predicate of audit_events_once_fact_idx names other types than the chain records once per fact")
	require.ElementsMatch(t, recorded, searched,
		"the statement's type list names other types than the chain records once per fact")
}

// The lookup of each once-per-fact type is served by
// audit_events_once_fact_idx: the statement's type list lies within the
// index predicate, so every plan can use it.
func TestTheOnceIndexServesEveryOncePerFactType(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)

	source, err := os.ReadFile(filepath.Join("sql", "audit_events.sql"))
	require.NoError(t, err)

	_, statement, found := strings.Cut(string(source), "-- name: AuditEventFindByTypeAndPayload :one")
	require.True(t, found, "the statement is not in sql/audit_events.sql")

	statement, _, _ = strings.Cut(statement, ";")

	for _, eventType := range audit.RecordedOnceTypes() {
		query := strings.NewReplacer(
			"sqlc.arg('event_type')", "'"+string(eventType)+"'",
			"sqlc.arg('event_payload_hash')", "'"+hashOf("payload")+"'",
		).Replace(statement)

		var plan strings.Builder

		require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off")
			require.NoError(t, execErr)

			rows, queryErr := tx.Query(t.Context(), "EXPLAIN "+query)
			require.NoError(t, queryErr)

			defer rows.Close()

			for rows.Next() {
				var line string
				require.NoError(t, rows.Scan(&line))
				plan.WriteString(line + "\n")
			}

			return rows.Err()
		}))

		require.Contains(t, plan.String(), "audit_events_once_fact_idx",
			"the lookup of %s is not served by the index:\n%s", eventType, plan.String())
	}
}

// quotedNames lists the single-quoted names in text, in order.
func quotedNames(text string) []string {
	matches := regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(text, -1)
	names := make([]string, 0, len(matches))

	for _, match := range matches {
		names = append(names, match[1])
	}

	return names
}
