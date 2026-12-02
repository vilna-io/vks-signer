package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// AfterConnect pins TIMESTAMPTZ scans to UTC.
//
// It is a hook rather than a property of this package, so it holds only where
// it is installed: bootstrap.NewPool installs it on the runtime pool of both
// processes, and the test helpers install it on every throwaway database's
// pool and connection.
func AfterConnect() func(context.Context, *pgx.Conn) error {
	return func(_ context.Context, conn *pgx.Conn) error {
		conn.TypeMap().RegisterType(&pgtype.Type{
			Name:  "timestamptz",
			OID:   pgtype.TimestamptzOID,
			Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC},
		})

		return nil
	}
}
