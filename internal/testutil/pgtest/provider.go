package pgtest

import (
	"context"
	"errors"
	"flag"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vilna-io/vks-signer/internal/testutil/pgservertest"
)

const (
	// templateName is the migrated template every Clone copies.
	templateName = "signer_template"

	// emptyTemplateName is the template with the logins' grants and no
	// migration, which Empty copies for the tests of the migration chain.
	emptyTemplateName = "signer_template_empty"

	// sessionPollInterval is how often Start asks whether the sessions that
	// built the templates have left.
	sessionPollInterval = 10 * time.Millisecond
)

// active is the provider a Clone or Empty of this binary uses: the one that
// started. Threading the provider through every fixture that makes a database
// would reach about every test of the module; a binary has one server anyway.
//
//nolint:gochecknoglobals // one server per test binary is the unit of isolation; there is no narrower owner.
var active atomic.Pointer[Provider]

var (
	errStartedTwice = errors.New("pgtest: the provider is already started; a binary starts it once")
	errSecondServer = errors.New("pgtest: another provider of this binary is started; a binary has one")
	errNoParallel   = errors.New("pgtest: -test.parallel is not a flag of this binary; " +
		"the provider starts from a test binary's TestMain")
	errServerLimits = errors.New("pgtest: the server's connection limits are not the ones it was started with")
)

// Provider is the PostgreSQL server of one test binary and the two template
// databases it builds once: signer_template_empty, with the logins and the
// provisioning of build/provision-postgres.sql only, and signer_template, the
// same with every committed migration applied. A test database is a copy of
// one of them, or of a template a build sealed (Built).
type Provider struct {
	migrationsFromHere string

	mu      sync.Mutex
	started bool

	migrations string
	server     *pgservertest.Server
	serverURL  *url.URL
	admin      *pgxpool.Pool
	lanes      *lanes

	// templatesMu guards grants, which every copy reads, and the sealed
	// built templates, which a build adds while tests run.
	templatesMu    sync.Mutex
	grants         map[string][]grant
	builtTemplates map[string]string

	// builtMu guards the memo of the builds by key; buildMu is held by the
	// one build that runs. buildContext is the builds' context, which stop
	// cancels before it waits for builds.
	builtMu      sync.Mutex
	built        map[string]*builtEntry
	buildMu      sync.Mutex
	builds       sync.WaitGroup
	builtCount   atomic.Int64
	buildContext context.Context //nolint:containedctx // the builds outlive every call; stop cancels it.
	cancelBuilds context.CancelFunc

	// runDir is the directory of the builds' files, made on first use.
	runMu  sync.Mutex
	runDir string

	withShared bool
	shared     *SharedDatabase
}

// grant is one grantee's privileges on a database, as GRANT spells them.
type grant struct {
	grantee    string
	privileges string
}

// Postgres returns the provider of the calling package. TestMain declares it
// and starts it through testinfra:
//
//	var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")
//
//	func TestMain(m *testing.M) {
//		testinfra.Main(m, testinfra.Start(postgresServer))
//	}
//
// migrationsFromHere is the relative path from the calling package's
// directory to database/postgres/migrations; a test package cannot learn its
// own location any other way. WithShared adds the package's shared database.
func Postgres(migrationsFromHere string, options ...Option) *Provider {
	provider := &Provider{
		migrationsFromHere: migrationsFromHere,
		mu:                 sync.Mutex{},
		started:            false,
		migrations:         "",
		server:             nil,
		serverURL:          nil,
		admin:              nil,
		lanes:              nil,
		templatesMu:        sync.Mutex{},
		grants:             nil,
		builtTemplates:     map[string]string{},
		builtMu:            sync.Mutex{},
		built:              map[string]*builtEntry{},
		buildMu:            sync.Mutex{},
		builds:             sync.WaitGroup{},
		builtCount:         atomic.Int64{},
		buildContext:       nil,
		cancelBuilds:       nil,
		runMu:              sync.Mutex{},
		runDir:             "",
		withShared:         false,
		shared:             nil,
	}

	for _, option := range options {
		option(provider)
	}

	return provider
}

// Start runs the server and builds the two templates, and the shared database
// of a provider declared WithShared. A provider starts once,
// and a binary has one started provider. The stop it returns is non-nil as
// soon as a container exists, including when a later step fails.
//
// The server admits ceiling(-test.parallel) clients, which testinfra.Main has
// parsed by now: every lane at its budget twice over, the administrator pool
// and the superusers' reserve.
func (p *Provider) Start(ctx context.Context) (func(context.Context) error, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.started {
		return nil, werr.Wrap(errStartedTwice)
	}

	if !active.CompareAndSwap(nil, p) {
		return nil, werr.Wrap(errSecondServer)
	}

	p.started = true

	migrations, err := filepath.Abs(p.migrationsFromHere)
	if err != nil {
		active.Store(nil)

		return nil, werr.Wrapf(err, "resolve the migrations directory")
	}

	p.migrations = migrations

	parallel, err := testParallel()
	if err != nil {
		active.Store(nil)

		return nil, err
	}

	p.lanes = newLanes(parallel)

	server, err := pgservertest.Start(ctx, ceiling(parallel))
	if err != nil {
		active.Store(nil)

		return nil, werr.Wrapf(err, "start the PostgreSQL container for this package's tests")
	}

	p.server = server
	p.buildContext, p.cancelBuilds = context.WithCancel(context.WithoutCancel(ctx))

	p.serverURL, err = url.Parse(server.AdminURL())
	if err != nil {
		return p.stop, werr.Wrapf(err, "parse the server address")
	}

	err = p.build(ctx)
	if err != nil {
		return p.stop, werr.Wrapf(err, "build the template databases")
	}

	err = p.createShared(ctx)
	if err != nil {
		return p.stop, err
	}

	err = p.checkLimits(ctx, ceiling(parallel))
	if err != nil {
		return p.stop, err
	}

	return p.stop, nil
}

// testParallel is the -test.parallel of this test binary.
func testParallel() (int, error) {
	parallel := flag.Lookup("test.parallel")
	if parallel == nil {
		return 0, werr.Wrap(errNoParallel)
	}

	getter, ok := parallel.Value.(flag.Getter)
	if !ok {
		return 0, werr.Wrap(errNoParallel)
	}

	value, ok := getter.Get().(int)
	if !ok || value < 1 {
		return 0, werr.Wrap(errNoParallel)
	}

	return value, nil
}

// checkLimits checks that the server admits maxConnections clients and keeps
// no slots aside beyond the superusers' reserve, which ceiling counts.
func (p *Provider) checkLimits(ctx context.Context, maxConnections int) error {
	for setting, want := range map[string]string{
		"max_connections":                strconv.Itoa(maxConnections),
		"superuser_reserved_connections": strconv.Itoa(superuserReserve),
		"reserved_connections":           "0",
	} {
		var got string

		err := p.admin.QueryRow(ctx, "SHOW "+setting).Scan(&got)
		if err != nil {
			return werr.Wrapf(err, "read %s", setting)
		}

		if got != want {
			return werr.Wrapf(errServerLimits, "%s is %s, not %s", setting, got, want)
		}
	}

	return nil
}

// stop cancels a build still running and waits for it, closes the
// administrator pool, removes the container and the run directory.
func (p *Provider) stop(ctx context.Context) error {
	defer active.CompareAndSwap(p, nil)

	p.cancelBuilds()
	p.builds.Wait()

	if p.admin != nil {
		p.admin.Close()
	}

	var errs []error

	err := p.server.Stop(ctx)
	if err != nil {
		errs = append(errs, werr.Wrapf(err, "stop the PostgreSQL container"))
	}

	p.runMu.Lock()
	defer p.runMu.Unlock()

	if p.runDir != "" {
		//nolint:forbidigo // the test harness's run directory in the system's temporary directory.
		err = os.RemoveAll(p.runDir)
		if err != nil {
			errs = append(errs, werr.Wrapf(err, "remove the run directory"))
		}
	}

	if len(errs) == 0 {
		return nil
	}

	return werr.Wrap(errors.Join(errs...))
}

// build creates the logins and both templates, migrates signer_template once,
// waits until no session is left on either and closes them to connections.
//
// CREATE DATABASE copies a template's contents but not its access list, so
// the provisioning runs in each template, and a copy takes the list from its
// template (readGrants, grantsSQL).
func (p *Provider) build(ctx context.Context) error {
	err := p.openAdmin(ctx)
	if err != nil {
		return err
	}

	logins, err := p.readBuildFile("development-logins.sql")
	if err != nil {
		return err
	}

	_, err = p.admin.Exec(ctx, logins)
	if err != nil {
		return werr.Wrapf(err, "create the development logins")
	}

	err = p.createProvisioned(ctx, emptyTemplateName, "")
	if err != nil {
		return err
	}

	err = p.createProvisioned(ctx, templateName, emptyTemplateName)
	if err != nil {
		return err
	}

	output, err := runMigrate(ctx, p.migrations, p.ownerURL(templateName), "up")
	if err != nil {
		return werr.Wrapf(err, "migrate %s:\n%s", templateName, output)
	}

	err = p.awaitNoSessions(ctx, emptyTemplateName, templateName)
	if err != nil {
		return err
	}

	return p.closeTemplates(ctx)
}

// openAdmin opens the administrator pool on the server's bootstrap database.
func (p *Provider) openAdmin(ctx context.Context) error {
	config, err := pgxpool.ParseConfig(p.serverURL.String())
	if err != nil {
		return werr.Wrapf(err, "parse the server address")
	}

	config.MaxConns = adminConnections

	p.admin, err = pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return werr.Wrapf(err, "open the administrator pool")
	}

	return nil
}

// closeTemplates closes both templates to connections, which lets CREATE
// DATABASE copy them at once, and reads the access list each copy takes.
func (p *Provider) closeTemplates(ctx context.Context) error {
	templates := []string{emptyTemplateName, templateName}
	grants := make(map[string][]grant, len(templates))

	for _, template := range templates {
		_, err := p.admin.Exec(ctx,
			"ALTER DATABASE "+pgx.Identifier{template}.Sanitize()+" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true")
		if err != nil {
			return werr.Wrapf(err, "close %s to connections", template)
		}

		grants[template], err = p.readGrants(ctx, template)
		if err != nil {
			return err
		}
	}

	p.templatesMu.Lock()
	p.grants = grants
	p.templatesMu.Unlock()

	return nil
}

// grantsOf is the access list a copy of template takes.
func (p *Provider) grantsOf(template string) []grant {
	p.templatesMu.Lock()
	defer p.templatesMu.Unlock()

	return p.grants[template]
}

// createProvisioned creates database name owned by the owner login, copied
// from template unless it is empty, and runs the provisioning in it.
func (p *Provider) createProvisioned(ctx context.Context, name, template string) (err error) {
	create := "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
	if template != "" {
		create += " TEMPLATE " + pgx.Identifier{template}.Sanitize()
	}

	_, err = p.admin.Exec(ctx, create+" OWNER "+pgx.Identifier{string(Owner)}.Sanitize())
	if err != nil {
		return werr.Wrapf(err, "create %s", name)
	}

	policy, err := p.readBuildFile("provision-postgres.sql")
	if err != nil {
		return err
	}

	conn, err := pgx.Connect(ctx, p.adminURL(name))
	if err != nil {
		return werr.Wrapf(err, "connect to %s", name)
	}

	defer func() { err = errors.Join(err, conn.Close(ctx)) }()

	_, err = conn.Exec(ctx, policy)
	if err != nil {
		return werr.Wrapf(err, "provision %s", name)
	}

	return nil
}

// awaitNoSessions waits until no session is on any of the databases. A
// client that closed its connection, the migrate process included, leaves a
// backend that exits a moment later, and a session on a template makes CREATE
// DATABASE wait for it.
func (p *Provider) awaitNoSessions(ctx context.Context, databases ...string) error {
	ticker := time.NewTicker(sessionPollInterval)
	defer ticker.Stop()

	for {
		var sessions int

		err := p.admin.QueryRow(ctx,
			"SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = ANY($1)",
			databases).Scan(&sessions)
		if err != nil {
			return werr.Wrapf(err, "count the sessions on %v", databases)
		}

		if sessions == 0 {
			return nil
		}

		select {
		case <-ctx.Done():
			return werr.Wrapf(ctx.Err(), "waiting for %d sessions to leave %v", sessions, databases)
		case <-ticker.C:
		}
	}
}

// readGrants reads the template's access list, one grant per grantee in the
// list's own order.
func (p *Provider) readGrants(ctx context.Context, template string) ([]grant, error) {
	rows, err := p.admin.Query(ctx, `
		SELECT CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_catalog.pg_get_userbyid(acl.grantee)) END,
		       string_agg(acl.privilege_type, ', ' ORDER BY acl.privilege_type)
		FROM pg_catalog.pg_database AS database,
		     LATERAL pg_catalog.aclexplode(database.datacl) WITH ORDINALITY AS acl
		WHERE database.datname = $1
		GROUP BY acl.grantee
		ORDER BY min(acl.ordinality)`, template)
	if err != nil {
		return nil, werr.Wrapf(err, "read the access list of %s", template)
	}

	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (grant, error) {
		var g grant

		return g, row.Scan(&g.grantee, &g.privileges)
	})
	if err != nil {
		return nil, werr.Wrapf(err, "read the access list of %s", template)
	}

	return grants, nil
}

// grantsSQL is the statements that give database the access list grants
// describe: PUBLIC loses the access a new database gives it, and each grantee
// gets its privileges.
func grantsSQL(database string, grants []grant) string {
	name := pgx.Identifier{database}.Sanitize()
	statements := make([]string, 0, len(grants)+1)
	statements = append(statements, "REVOKE ALL ON DATABASE "+name+" FROM PUBLIC")

	for _, g := range grants {
		statements = append(statements, "GRANT "+g.privileges+" ON DATABASE "+name+" TO "+g.grantee)
	}

	return strings.Join(statements, ";\n")
}

// readBuildFile reads one of the repository's build/ SQL files, which sit
// beside database/ at the repository root.
func (p *Provider) readBuildFile(name string) (string, error) {
	//nolint:gosec // a fixture of this same repository, under a path this package builds.
	content, err := os.ReadFile(filepath.Join(p.migrations, "..", "..", "..", "build", name))
	if err != nil {
		return "", werr.Wrapf(err, "read build/%s", name)
	}

	return string(content), nil
}

// adminURL is the administrator's URL of database.
func (p *Provider) adminURL(database string) string {
	dsn := *p.serverURL
	dsn.Path = "/" + database

	return dsn.String()
}

// databaseURL is the URL of database for login, in pgx's exec query mode: the
// product runs behind a transaction pooler, which prepared statements do not
// survive.
func (p *Provider) databaseURL(database string, login Login) *url.URL {
	dsn := *p.serverURL
	dsn.Path = "/" + database
	dsn.User = url.UserPassword(string(login), string(login))
	query := dsn.Query()
	query.Set("default_query_exec_mode", "exec")
	dsn.RawQuery = query.Encode()

	return &dsn
}

// poolURL is dsn with pool_max_conns=conns, which pgxpool reads as the pool's
// width.
func poolURL(dsn *url.URL, conns int32) string {
	query := dsn.Query()
	query.Set("pool_max_conns", strconv.Itoa(int(conns)))
	dsn.RawQuery = query.Encode()

	return dsn.String()
}

// ownerURL is the owner login's URL of database.
func (p *Provider) ownerURL(database string) string {
	dsn := *p.serverURL
	dsn.Path = "/" + database
	dsn.User = url.UserPassword(string(Owner), string(Owner))

	return dsn.String()
}

// runMigrate runs the migrate CLI over the migrations directory against
// databaseURL. The CLI speaks lib/pq, which refuses pgx's own parameters as
// unknown server settings, so they are removed from the URL it gets.
func runMigrate(ctx context.Context, migrations, databaseURL string, args ...string) ([]byte, error) {
	direct, err := url.Parse(databaseURL)
	if err != nil {
		return nil, werr.Wrapf(err, "parse the database URL")
	}

	query := direct.Query()
	query.Del("default_query_exec_mode")
	query.Del("pool_max_conns")
	direct.RawQuery = query.Encode()

	//nolint:gosec // the path is this repository's own, the URL is one this package built, and the arguments are literals its callers write.
	cmd := exec.CommandContext(ctx, "migrate",
		append([]string{"-path", migrations, "-database", direct.String()}, args...)...)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return output, werr.Wrapf(err, "run migrate %v", args)
	}

	return output, nil
}
