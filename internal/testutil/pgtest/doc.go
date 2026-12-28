// Package pgtest provisions a throwaway PostgreSQL database per test.
//
// It exists because more than one package needs a real database: the storage
// adapters test their own SQL against it, and the pairing commit path tests an
// atomicity property that only a real transaction can show — an audit append
// that fails must leave no pairing row. A stub cannot demonstrate that, and a
// shared database would make two parallel tests each other's flake.
//
// A test package declares its Provider in TestMain (Postgres, started through
// testinfra.Start): one PostgreSQL container per test binary. At start it
// builds two template databases once, with the committed migrations run by the
// migrate CLI as a deployment runs them: signer_template_empty holds the
// development logins' grants and no table, and signer_template is the same
// with every migration applied. Clone gives a test its own copy of
// signer_template; Empty gives a test of the migration chain on a fresh
// database a copy of signer_template_empty to migrate itself. The copy is dropped when the test
// ends. Nothing here touches the developer's vks_signer database.
//
// Every connection a test opens to its copy comes from the Database, with the
// width the test declares: Fixtures, the copy's one owner pool that helpers
// build a test's initial state through, Pool, Conn, DSN for code that opens
// its own pool, and AdminConn for a superuser on that copy. The copy's CONNECTION LIMIT is
// twice the most it has had charged at once: PostgreSQL refuses a login beyond
// it, so connections nothing counted cannot take the server from other tests.
package pgtest
