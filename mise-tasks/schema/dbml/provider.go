package main

import "github.com/vilna-io/vks-signer/internal/testutil/pgservertest"

// newProvider is the one part of this task the service owns: the provider that
// starts the disposable PostgreSQL. This service's migrations grant to two
// capability roles that deployment provisions before they run, so its provider
// creates them as well as the migration login. seed is unused: the provider
// applies no migration of its own.
func newProvider(_, superuser, password string) *pgservertest.Provider {
	return pgservertest.NewProvider(superuser, password)
}
