// Package pgservertest starts a disposable PostgreSQL server in a container.
//
// It holds the part of the database test harness that needs no *testing.T, so
// both the test helpers (internal/testutil/pgtest) and the schema-map task
// (mise-tasks/schema/dbml) start servers the same way. The container is the
// isolation boundary between processes: it dies with the process that started
// it and shares nothing with the developer's own databases.
package pgservertest
