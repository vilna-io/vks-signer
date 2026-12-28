package pgservertest

import (
	"context"
	"strconv"

	"github.com/gokern/werr/v2"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

const (
	// image is the major version the compose bundle and the image smoke test
	// run, so the tests exercise the server the product is deployed against.
	image = "postgres:18"

	// superuser, password and database name the bootstrap administrator of the
	// container. The server lives and dies with one test process and listens on
	// a port published for it alone, so the credential protects nothing.
	superuser = "app"
	password  = "app"
	database  = "postgres"
)

// Server is a running PostgreSQL container.
type Server struct {
	container *postgres.PostgresContainer
	adminURL  string
}

// MaxConnections is the client limit of the server: room for what pgtest
// lets the tests of one binary hold at once (3 tests × 8 databases × 8
// connections = 192, as pgtest states it), the connections that create and
// drop the databases, and headroom for a test that opens one pool more.
const MaxConnections = 256

// clientCheckInterval is how often a backend running a statement checks that
// its client is still there. A test that ends while a statement of its own is
// running leaves a backend whose client is gone; with the check it ends within
// this interval even if the cancel request pgx sends is lost.
const clientCheckInterval = "100ms"

// Start runs a PostgreSQL container that admits maxConnections clients and
// waits until it accepts connections.
//
// Durability is switched off: the database dies with the process, so an fsync
// buys nothing and the suite is measurably faster without it.
func Start(ctx context.Context, maxConnections int) (*Server, error) {
	container, err := postgres.Run(ctx, image,
		postgres.WithDatabase(database),
		postgres.WithUsername(superuser),
		postgres.WithPassword(password),
		testcontainers.WithCmdArgs(
			"-c", "fsync=off",
			"-c", "synchronous_commit=off",
			"-c", "full_page_writes=off",
			"-c", "max_connections="+strconv.Itoa(maxConnections),
			"-c", "client_connection_check_interval="+clientCheckInterval,
		),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		// A failed Run can leave a created container behind; Terminate is a
		// no-op on nil and removes whatever exists otherwise.
		_ = testcontainers.TerminateContainer(container)

		return nil, werr.Wrapf(err, "start the PostgreSQL container")
	}

	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = testcontainers.TerminateContainer(container)

		return nil, werr.Wrapf(err, "read the PostgreSQL container address")
	}

	return &Server{container: container, adminURL: adminURL}, nil
}

// AdminURL is the connection URL of the administrator, on the bootstrap
// database. Nothing else in the container is shared: callers create databases
// and roles of their own through it.
func (s *Server) AdminURL() string {
	return s.adminURL
}

// Stop removes the container.
func (s *Server) Stop(ctx context.Context) error {
	err := s.container.Terminate(ctx)
	if err != nil {
		return werr.Wrapf(err, "remove the PostgreSQL container")
	}

	return nil
}
