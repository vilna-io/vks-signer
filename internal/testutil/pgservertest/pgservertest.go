package pgservertest

import (
	"context"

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

// Start runs a PostgreSQL container and waits until it accepts connections.
//
// Durability is switched off: the database dies with the process, so an fsync
// buys nothing and the suite is measurably faster without it.
func Start(ctx context.Context) (*Server, error) {
	container, err := postgres.Run(ctx, image,
		postgres.WithDatabase(database),
		postgres.WithUsername(superuser),
		postgres.WithPassword(password),
		testcontainers.WithCmdArgs(
			"-c", "fsync=off",
			"-c", "synchronous_commit=off",
			"-c", "full_page_writes=off",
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
