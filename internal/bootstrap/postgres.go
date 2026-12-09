package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/secret"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// NewPool verifies a bounded runtime connection compatible with transaction pooling.
// Server policy is provisioned externally; local deadlines bound client operations.
func NewPool(
	ctx context.Context,
	dsn secret.Value,
	cfg config.PostgresConfig,
	reg prometheus.Registerer,
) (*pgxpool.Pool, error) {
	// The cause is kept: pgx's message masks the password. Only its text
	// travels, never the error node, whose exported ConnString field holds the
	// raw DSN. The failure happens at boot and reaches operators only; no client
	// response is built from it.
	poolConfig, err := pgxpool.ParseConfig(dsn.Reveal())
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid PostgreSQL connection configuration: %s", err.Error())
	}
	poolConfig.AfterConnect = postgres.AfterConnect()
	poolConfig.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	poolConfig.ConnConfig.Tracer = postgres.WithDeadlines(
		poolConfig.ConnConfig.Tracer,
		cfg.AcquireTimeout,
		cfg.QueryTimeout,
	)
	ctx, cancel := context.WithTimeout(ctx, cfg.StartupTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "opening postgres pool")
	}
	err = pool.Ping(ctx)
	if err != nil {
		pool.Close()

		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "connecting to postgres")
	}
	reg.MustRegister(newPoolCollector(pool))
	effective := pool.Config()
	log.Info().Int32("max_conns", effective.MaxConns).Int32("min_conns", effective.MinConns).
		Dur("connect_timeout_ms", effective.ConnConfig.ConnectTimeout).
		Dur("acquire_timeout_ms", cfg.AcquireTimeout).Dur("query_timeout_ms", cfg.QueryTimeout).
		Dur("startup_timeout_ms", cfg.StartupTimeout).
		Str("query_exec_mode", effective.ConnConfig.DefaultQueryExecMode.String()).
		Msg("postgres connection established")

	return pool, nil
}

// postgresCloseTimeout bounds ShutdownPostgres. It is a fixed constant
// rather than a new config field: it matches every other bootstrap-owned
// teardown's own fixed bound in this package (probezShutdownTimeout,
// reporterFlushTimeout), because closing a pool the caller's own task group
// has already drained is a bounded cleanup step this process performs the
// same way on every exit, not a per-deployment tuning knob.
const postgresCloseTimeout = 5 * time.Second

// ShutdownPostgres closes pool, bounded .
//
// pgxpool.Pool.Close blocks until every checked-out connection is returned,
// and a handler an HTTP server drain already abandoned can still be holding
// one. An unbounded wait here would hang the whole exit path behind it — the
// process's own error classification and the deferred custodian zeroization
// both sit on the same defer stack above this call — so after the budget the
// close is abandoned with a warning rather than an error: the process is
// exiting either way.
func ShutdownPostgres(pool *pgxpool.Pool) {
	closePool(pool, postgresCloseTimeout)
}

// closePool does the work behind ShutdownPostgres and returns the channel the
// abandoned Close will still close later. The exit path ignores that channel;
// a test that wedges a pool on purpose needs it to wait the leaked goroutine
// out before the package's own goleak barrier runs.
func closePool(pool *pgxpool.Pool, budget time.Duration) <-chan struct{} {
	done := make(chan struct{})

	go func() {
		pool.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(budget):
		log.Warn().Dur("timeout", budget).
			Msg("postgres pool close timed out, abandoning the wait for exit")
	}

	return done
}
