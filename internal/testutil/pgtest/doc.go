// Package pgtest provisions a throwaway PostgreSQL database per test.
//
// It exists because more than one package needs a real database: the storage
// adapters test their own SQL against it, and the pairing commit path tests an
// atomicity property that only a real transaction can show — an audit append
// that fails must leave no pairing row. A stub cannot demonstrate that, and a
// database shared by tests that do not own their keys would make two parallel
// tests each other's flake.
//
// A test package declares its Provider in TestMain (Postgres, started through
// testinfra.Start): one PostgreSQL container per test binary. At start it
// builds two template databases once, with the committed migrations run by the
// migrate CLI as a deployment runs them: signer_template_empty holds the
// development logins' grants and no table, and signer_template is the same
// with every migration applied. Clone gives a test its own copy of
// signer_template; Empty gives a test of the migration chain on a fresh
// database a copy of signer_template_empty to migrate itself. The copy is dropped when the test
// ends. A provider declared WithShared also makes signer_shared at start, one
// copy for the whole binary: a test whose every row is under keys it minted
// opens a pool of its own on it (Shared) instead of taking a copy. Nothing
// here touches the developer's vks_signer database.
//
// Every connection a test opens to its copy comes from the Database, with the
// width the test declares: Fixtures, the copy's one owner pool that helpers
// build a test's initial state through, Pool, Conn, DSN for code that opens
// its own pool, and AdminConn for a superuser on that copy. The copy's CONNECTION LIMIT is
// twice the most it has had charged at once: PostgreSQL refuses a login beyond
// it, so connections nothing counted cannot take the server from other tests.
// A test that fails with "too many connections for database" opened a
// connection to its copy outside these methods.
//
// Nothing here waits for another test. Every copy and connection is charged
// to the lane of the test that opens it: the parallel unit of the testing
// package it runs in, which is its nearest parallel ancestor or itself. A lane
// holds at most laneDatabases copies and laneConnections connections, and the
// server admits every lane -test.parallel allows at that budget twice over. A
// charge past a budget fails the test that asked, naming what the lane holds.
// The bound holds while tests keep two rules, which a failing test is told
// about: a test creates a database after t.Parallel(), or in a test that never
// calls it; and a test that holds a database runs its subtests in sequence.
// Inside a synctest bubble no database is given, and a bubble passes nothing
// to this package: the check reads the chain of the test that asks, so a
// bubble body calling Clone with the enclosing test's t is not refused. A
// test sets up its database before the bubble starts.
package pgtest
