package pgtest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// sharedName is the database the provider of a package declared WithShared
// creates at start, a copy of signer_template.
const sharedName = "signer_shared"

var (
	errNoShared = errors.New("pgtest: this binary's provider has no shared database; " +
		"declare it with pgtest.Postgres(migrations, pgtest.WithShared())")
	errSharedNotStarted = errors.New("pgtest: the provider that holds the shared database is not started")
)

// Option is a choice a package makes when it declares its provider.
type Option func(*Provider)

// WithShared makes Start create the package's shared database as well: one
// copy of signer_template for the whole binary, which tests whose rows are
// keyed by what they mint themselves use instead of a copy each (Shared).
func WithShared() Option {
	return func(p *Provider) {
		p.withShared = true
	}
}

// SharedDatabase is the one migrated database of a test binary whose
// provider was declared WithShared. Every test that uses it sees every other
// test's committed rows, the rows of earlier -count iterations included, so a
// test on it reads and writes only rows under keys it minted itself.
//
// A test reaches it only through Pool: a pool of its own, closed and no
// longer charged at the test's cleanup. The database's CONNECTION LIMIT is
// twice what its open pools are charged, raised before a pool opens and
// lowered once it closed. The database itself is created by the provider
// before any test runs and is charged to no lane; its connections are,
// through the pools.
type SharedDatabase struct {
	Name string

	provider *Provider

	mu      sync.Mutex
	charged int32
}

// Shared is the shared database of this binary. It fails t when the provider
// was not declared WithShared.
func Shared(t *testing.T) *SharedDatabase {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal(noProviderMessage)
	}

	shared, err := provider.sharedDatabase()
	if err != nil {
		t.Fatal(err)
	}

	return shared
}

// sharedDatabase is the provider's shared database, or why it has none.
func (p *Provider) sharedDatabase() (*SharedDatabase, error) {
	if !p.withShared {
		return nil, werr.Wrap(errNoShared)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.shared == nil {
		return nil, werr.Wrap(errSharedNotStarted)
	}

	return p.shared, nil
}

// createShared creates the shared database of a provider declared
// WithShared from the migrated template, with the template's access list and
// a CONNECTION LIMIT for no open pool.
func (p *Provider) createShared(ctx context.Context) error {
	if !p.withShared {
		return nil
	}

	quoted := pgx.Identifier{sharedName}.Sanitize()

	_, err := p.admin.Exec(ctx, "CREATE DATABASE "+quoted+
		" TEMPLATE "+pgx.Identifier{templateName}.Sanitize()+" OWNER "+pgx.Identifier{string(Owner)}.Sanitize()+
		" CONNECTION LIMIT 0")
	if err != nil {
		return werr.Wrapf(err, "create %s", sharedName)
	}

	_, err = p.admin.Exec(ctx, grantsSQL(sharedName, p.grants[templateName]))
	if err != nil {
		return werr.Wrapf(err, "grant access to %s", sharedName)
	}

	p.shared = &SharedDatabase{Name: sharedName, provider: p, mu: sync.Mutex{}, charged: 0}

	return nil
}

// Pool opens a pool of at most conns connections as login on the shared
// database for t, charged to t's lane until t's cleanup closes it.
func (s *SharedDatabase) Pool(t *testing.T, login Login, conns int32) *pgxpool.Pool {
	t.Helper()

	if conns < 1 {
		t.Fatalf("pgtest: a pool on %s declares %d connections; it needs at least one", s.Name, conns)
	}

	charge := s.provider.lanes.take(t, t, amounts{databases: 0, connections: int(conns)})
	if charge == nil {
		return nil
	}

	err := s.reserve(t.Context(), conns)
	if err != nil {
		charge.release()
		t.Fatalf("pgtest: %v", err)
	}

	var pool *pgxpool.Pool

	cleanupContext := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		if pool != nil {
			pool.Close()
		}

		releaseErr := s.reserve(cleanupContext, -conns)
		if releaseErr != nil {
			t.Errorf("pgtest: %v", releaseErr)
		}

		charge.end()
	})

	config, err := pgxpool.ParseConfig(poolURL(s.provider.databaseURL(s.Name, login), conns))
	require.NoError(t, err)

	pool, err = pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)

	return pool
}

// reserve changes the connections charged on the shared database by delta
// and sets its CONNECTION LIMIT to twice the new count: raised before a pool
// opens, lowered after it closed. A failed change leaves the count as it was.
func (s *SharedDatabase) reserve(ctx context.Context, delta int32) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	limit := headroom * (s.charged + delta)

	_, err := s.provider.admin.Exec(ctx,
		"ALTER DATABASE "+pgx.Identifier{s.Name}.Sanitize()+" CONNECTION LIMIT "+strconv.Itoa(int(limit)))
	if err != nil {
		return werr.Wrapf(err, "set the connection limit of %s to %d", s.Name, limit)
	}

	s.charged += delta

	return nil
}
