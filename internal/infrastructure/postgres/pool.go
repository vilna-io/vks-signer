package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
)

// AfterConnect pins TIMESTAMPTZ scans to UTC.
//
// It is a hook rather than a property of this package, so it holds only where
// it is installed: bootstrap.NewPool installs it on the runtime pool of both
// processes, and the test helpers install it on every throwaway database's
// pool and connection.
func AfterConnect() func(context.Context, *pgx.Conn) error {
	return pgconv.RegisterUTCTimestamptz
}
