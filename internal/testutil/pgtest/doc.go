// Package pgtest provisions a throwaway PostgreSQL database per test.
//
// It exists because more than one package now needs a real database: the
// storage adapters test their own SQL against it, and the pairing commit path
// tests an atomicity property that only a real transaction can show — an audit
// append that fails must leave no pairing row. A stub cannot demonstrate that,
// and a shared database would make two parallel tests each other's flake.
//
// Each call creates its own database, applies the committed migrations to it,
// and drops it when the test ends. Nothing here touches the developer's
// vks_signer database.
package pgtest
