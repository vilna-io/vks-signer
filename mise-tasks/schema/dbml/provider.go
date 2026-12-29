package main

import "github.com/vilna-io/vks-signer/internal/testutil/pgservertest"

// schemaConnections is the client limit of the task's server. The task opens
// one connection at a time: the provisioning, each migrate step, db2dbml.
// Ten leaves room beside PostgreSQL's three superuser slots for a backend
// still exiting when the next tool connects.
const schemaConnections = 10

// newProvider is the one part of this task the service owns: the provider that
// starts the disposable PostgreSQL. This service's migrations grant to two
// capability roles that deployment provisions before they run, so its provider
// creates them as well as the migration login. seed is unused: the provider
// applies no migration of its own.
func newProvider(_, superuser, password string) *pgservertest.Provider {
	return pgservertest.NewProvider(superuser, password, schemaConnections)
}
