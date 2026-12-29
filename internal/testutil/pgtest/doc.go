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
// database a copy of signer_template_empty to migrate itself. The copy is
// dropped when the test ends. A provider declared WithShared also makes
// signer_shared at start, one copy for the whole binary: a test whose every
// row is under keys it minted opens a pool of its own on it (Shared) instead
// of taking a copy. Nothing here touches the developer's vks_signer database.
//
// Every connection a test opens to its copy comes from the Database, with the
// width the test declares: Fixtures, the copy's one owner pool that helpers
// build a test's initial state through, Pool, Conn, DSN for code that opens
// its own pool, and AdminConn for a superuser on that copy. The copy's
// CONNECTION LIMIT is twice the most it has had charged at once: PostgreSQL
// refuses a login beyond it, so connections nothing counted cannot take the
// server from other tests. A test that fails with "too many connections for
// database" opened a connection to its copy outside these methods.
//
// A package's expensive initial state, such as parties that went through
// their ceremonies, can be built once per test binary instead of once per
// test (Built). The first test that asks for a key starts its build, and every
// test that asks for it gets the same result. A build runs in a goroutine of
// the provider with a *Build as its Setup, the interface the builders of a
// test's state take instead of *testing.T. Its databases come from Clone,
// Fixtures and Pool like a test's. When its function returns and its cleanups
// have run, every database it created is sealed as a template named
// signer_built_<n>, which a test copies with CloneOf; a build that failed
// drops them, and every asker of its key fails with its cause. Builds run one
// at a time, each on the build lane, which has a lane's budget and which the
// server's limit counts beside the tests' lanes. Files a build writes go
// under its TempDir, in the provider's run directory in the system's
// temporary directory, which the provider removes when it stops; a binary
// that ends without its stop (a panic, -timeout, a kill) leaves it behind, as
// it leaves its tests' temporary directories. A lane holds copies of built
// templates or pools on the shared database, not both. The seal waits until
// no session is left on the build's databases, with no limit: the build's
// cleanups have closed its connections, so only a connection the build opened
// outside Clone, Fixtures and Pool can hold it, and then the binary runs into
// its -timeout with the build's goroutine waiting in the seal in its dump.
//
// Nothing here waits for another test. Every copy and connection is charged
// to the lane of the test that opens it: the parallel unit of the testing
// package it runs in, which is its nearest parallel ancestor or itself. A lane
// holds at most laneDatabases copies and laneConnections connections, and the
// server admits every lane -test.parallel allows and the build lane at that
// budget twice over. A charge past a budget fails the test that asked, naming
// what the lane holds.
// The bound holds while tests keep two rules, which a failing test is told
// about: a test creates a database after t.Parallel(), or in a test that never
// calls it; and a test that holds a database runs its subtests in sequence.
// Inside a synctest bubble no database is given, and a bubble passes nothing
// to this package: the check reads the chain of the test that asks, so a
// bubble body calling Clone with the enclosing test's t is not refused. A
// test sets up its database before the bubble starts. A build has no testing
// unit and waits for no test, so the wait for a build is the one wait here;
// Built is refused inside a synctest bubble, which a build's goroutine would
// join. A test that builds its own state because that state's steps are its
// subject declares so with RealPath, and Built refuses it and its subtests a
// built value.
package pgtest
