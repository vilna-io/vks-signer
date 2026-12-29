package pgtest_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// variant is a key no other test or -count iteration asks for, so that each
// run of a test sees its own build.
func variant(t *testing.T) string {
	t.Helper()

	return t.Name() + "/" + uuid.NewString()
}

// builtVersion is the schema_migrations version the builds of these tests
// write, which no migration has.
const builtVersion = -1

// cloneWithRow is a build that makes one database, writes the builtVersion
// row through its Fixtures pool and returns its name.
func cloneWithRow(b *pgtest.Build) string {
	database := pgtest.Clone(b)

	_, err := database.Fixtures(b).Exec(b.Context(),
		"INSERT INTO schema_migrations (version, dirty) VALUES ($1, false)", builtVersion)
	require.NoError(b, err)

	return database.Name
}

func TestABuildRunsOnceForEveryAskerOfItsKey(t *testing.T) {
	t.Parallel()

	key := variant(t)

	var runs atomic.Int32

	build := func(b *pgtest.Build) string {
		runs.Add(1)

		return cloneWithRow(b)
	}

	for range 8 {
		t.Run("asker", func(t *testing.T) {
			t.Parallel()

			template := pgtest.Built(t, key, build)
			database := pgtest.CloneOf(t, template)

			var rows int
			require.NoError(t, database.Owner.QueryRow(t.Context(),
				"SELECT count(*) FROM schema_migrations WHERE version = $1", builtVersion).Scan(&rows))
			require.Equal(t, 1, rows, "the copy has the row the build wrote")
		})
	}

	t.Cleanup(func() {
		require.EqualValues(t, 1, runs.Load(), "every asker of the key got the one build")
	})
}

// The build leaves its owner connection, its Fixtures pool and a pool of its
// own open: the build's cleanups close them before the seal.
func TestATemplateIsClosedWhenItIsSealed(t *testing.T) {
	t.Parallel()

	template := pgtest.Built(t, variant(t), func(b *pgtest.Build) string {
		database := pgtest.Clone(b)

		pool := database.Pool(b, pgtest.Worker, 4)
		require.NoError(b, pool.Ping(b.Context()))
		require.NoError(b, database.Fixtures(b).Ping(b.Context()))

		return database.Name
	})

	admin := pgtest.Clone(t).AdminConn(t)

	var (
		isTemplate bool
		sessions   int
	)
	require.NoError(t, admin.QueryRow(t.Context(),
		"SELECT datistemplate FROM pg_catalog.pg_database WHERE datname = $1", template).Scan(&isTemplate))
	require.True(t, isTemplate, "the database is a template")
	require.NoError(t, admin.QueryRow(t.Context(),
		"SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = $1", template).Scan(&sessions))
	require.Zero(t, sessions, "no session of the build is left on the template")

	config := admin.Config().Copy()
	config.Database = template

	conn, err := pgx.ConnectConfig(t.Context(), config)
	if err == nil {
		require.NoError(t, conn.Close(t.Context()))
	}

	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55000", pgErr.Code, "%s does not accept connections", template)

	require.NotNil(t, pgtest.CloneOf(t, template), "the sealed template is copied at once")
}

// builtDatabases is which of names pg_database still holds.
func builtDatabases(t *testing.T, names []string) []string {
	t.Helper()

	admin := pgtest.Clone(t).AdminConn(t)

	rows, err := admin.Query(t.Context(),
		"SELECT datname FROM pg_catalog.pg_database WHERE datname = ANY($1) ORDER BY datname", names)
	require.NoError(t, err)

	left, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)

	return left
}

//nolint:tparallel // the askers run in a group that ends before the test reads the recorder.
func TestAFailedBuildFailsEveryAskerWithItsCause(t *testing.T) {
	t.Parallel()

	recorder := pgtest.ActiveLanes().RecordFailures(t)

	// Each build writes the name of the database it made before it fails;
	// its askers read it after Built returned.
	var made [2]string

	failing := map[string]func(*pgtest.Build) string{
		"boom at step two": func(b *pgtest.Build) string {
			made[0] = pgtest.Clone(b).Name
			require.FailNow(b, "boom at step two")

			return ""
		},
		"kaboom": func(b *pgtest.Build) string {
			made[1] = pgtest.Clone(b).Name
			panic("kaboom")
		},
	}

	keys := map[string]string{}

	t.Run("askers", func(t *testing.T) {
		for cause, build := range failing {
			key := variant(t)
			keys[cause] = key

			for range 2 {
				t.Run("asker", func(t *testing.T) {
					t.Parallel()
					require.Empty(t, pgtest.Built(t, key, build))
				})
			}
		}
	})

	refusals := recorder.Refusals()
	require.Len(t, refusals, 4, "%+v", refusals)

	for cause, key := range keys {
		askers := 0

		for _, refusal := range refusals {
			if !strings.Contains(refusal.Message, key) {
				continue
			}

			askers++

			require.True(t, refusal.Fatal)
			require.Contains(t, refusal.Message, "pgtest: building "+key+" failed: ")
			require.Contains(t, refusal.Message, cause)

			if cause == "kaboom" {
				require.Contains(t, refusal.Message, "built_test.go", "a panic is told with its stack")
			}
		}

		require.Equal(t, 2, askers, "both askers of %s are told its cause: %+v", key, refusals)
	}

	require.NotEmpty(t, made[0])
	require.NotEmpty(t, made[1])
	require.Empty(t, builtDatabases(t, made[:]), "a failed build drops the databases it made")

	require.NotNil(t, pgtest.CloneOf(t, pgtest.Built(t, variant(t), cloneWithRow)),
		"a healthy key builds after the failed ones")
}

// A failure is the fact that the build failed, whatever it said: a build that
// records an empty message, or calls FailNow with none, fails its askers too.
func TestABuildThatFailsWithoutAMessageFailsItsAskers(t *testing.T) {
	t.Parallel()

	recorder := pgtest.ActiveLanes().RecordFailures(t)

	silent := map[string]func(*pgtest.Build) string{
		"an empty message": func(b *pgtest.Build) string {
			b.Errorf("%s", "")

			return pgtest.Clone(b).Name
		},
		"a bare FailNow": func(b *pgtest.Build) string {
			b.FailNow()

			return ""
		},
	}

	for name, build := range silent {
		key := variant(t)

		require.Empty(t, pgtest.Built(t, key, build), name)

		refusals := recorder.Refusals()
		require.NotEmpty(t, refusals, name)
		require.Contains(t, refusals[len(refusals)-1].Message,
			"pgtest: building "+key+" failed: the build failed without a message", name)
	}
}

//nolint:tparallel // the asker runs in a subtest so that the test reads the recorder after it ended.
func TestBuiltIsChargedToTheBuildLaneNotTheAsker(t *testing.T) {
	t.Parallel()

	var (
		askerHeld pgtest.Holding
		buildHeld pgtest.Holding
	)

	pgtest.Built(t, variant(t), func(b *pgtest.Build) string {
		database := pgtest.Clone(b)
		database.Pool(b, pgtest.Worker, 4)

		askerHeld = pgtest.ActiveLanes().Held(t)
		buildHeld = pgtest.ActiveLanes().BuildLaneHeld()

		return database.Name
	})

	require.Equal(t, pgtest.Holding{Databases: 0, Connections: 0}, askerHeld,
		"the asker's lane holds nothing of the build")
	require.Equal(t, pgtest.Holding{Databases: 1, Connections: 5}, buildHeld,
		"the build lane holds the build's database, its owner connection and its pool")

	recorder := pgtest.ActiveLanes().RecordFailures(t)
	key := variant(t)

	t.Run("past the budget", func(t *testing.T) {
		pgtest.Built(t, key, func(b *pgtest.Build) string {
			pgtest.Clone(b).Pool(b, pgtest.Worker, pgtest.LaneConnections+1)

			return ""
		})
	})

	requireRefusals(t, recorder, wantRefusal{
		test: t.Name() + "/past_the_budget", fatal: true,
		fragments: []string{"pgtest: building " + key + " failed: ", "the build lane", "129 connections"},
	})
}

func TestBuiltInsideASynctestBubbleIsRefused(t *testing.T) {
	t.Parallel()

	recorder := pgtest.ActiveLanes().RecordFailures(t)

	var runs atomic.Int32

	synctest.Test(t, func(t *testing.T) {
		require.Empty(t, pgtest.Built(t, variant(t), func(*pgtest.Build) string {
			runs.Add(1)

			return "built"
		}))
	})

	require.Zero(t, runs.Load(), "no build starts inside the bubble")
	requireRefusals(t, recorder, wantRefusal{
		test: t.Name(), fatal: true, fragments: []string{"inside a synctest bubble"},
	})
}

func TestABuiltCopyAndASharedPoolAreRefusedInOneLane(t *testing.T) {
	t.Parallel()

	template := pgtest.Built(t, variant(t), cloneWithRow)
	both := []string{"a copy of a built template", "a pool on the shared database"}

	t.Run("the copy first", func(t *testing.T) {
		t.Parallel()

		recorder := pgtest.ActiveLanes().RecordFailures(t)

		require.NotNil(t, pgtest.CloneOf(t, template))
		require.Nil(t, pgtest.Shared(t).Pool(t, pgtest.Owner, 1))

		requireRefusals(t, recorder, wantRefusal{test: t.Name(), fatal: true, fragments: both})
	})

	t.Run("the pool first", func(t *testing.T) {
		t.Parallel()

		recorder := pgtest.ActiveLanes().RecordFailures(t)

		require.NotNil(t, pgtest.Shared(t).Pool(t, pgtest.Owner, 1))
		require.Nil(t, pgtest.CloneOf(t, template))

		requireRefusals(t, recorder, wantRefusal{test: t.Name(), fatal: true, fragments: both})
	})
}

func TestCloneOfANameThatIsNoBuiltTemplateNamesTheKnownOnes(t *testing.T) {
	t.Parallel()

	template := pgtest.Built(t, variant(t), cloneWithRow)
	recorder := pgtest.ActiveLanes().RecordFailures(t)

	require.Nil(t, pgtest.CloneOf(t, "signer_template"))

	requireRefusals(t, recorder, wantRefusal{
		test: t.Name(), fatal: true,
		fragments: []string{"signer_template is not a sealed built template", template},
	})
}

// A build connects only to the databases it created, and a test only to its
// own: a test copies a built template instead of reaching into the build's
// database.
func TestADatabaseOfABuildIsTheBuildsAlone(t *testing.T) {
	t.Parallel()

	own := pgtest.Clone(t)
	recorder := pgtest.ActiveLanes().RecordFailures(t)
	key := variant(t)

	var built *pgtest.Database

	require.Empty(t, pgtest.Built(t, key, func(b *pgtest.Build) string {
		built = pgtest.Clone(b)
		own.Fixtures(b)

		return built.Name
	}))

	require.Nil(t, built.Fixtures(t))
	require.Nil(t, built.Pool(t, pgtest.Worker, 1))

	requireRefusals(t, recorder,
		wantRefusal{test: t.Name(), fatal: true, fragments: []string{
			"pgtest: building " + key + " failed: ",
			"asks for a connection to " + own.Name + ", which it did not create",
		}},
		wantRefusal{test: t.Name(), fatal: true, fragments: []string{
			"asks for a connection to " + built.Name + ", a database of the build of " + key,
		}},
		wantRefusal{test: t.Name(), fatal: true, fragments: []string{
			"asks for a connection to " + built.Name + ", a database of the build of " + key,
		}})
}

// runDirectoryVariable makes TestTheRunDirectoryIsAbsoluteOutsideTheModuleAndRemovedAtStop
// run its build. Only its child process sets it.
const runDirectoryVariable = "PGTEST_TEST_RUN_DIRECTORY"

// runDirectoryLine is how the child names the directory its build wrote in.
var runDirectoryLine = regexp.MustCompile(`build directory: (\S+)`)

// moduleRoot is the directory of the nearest go.mod above the working
// directory.
func moduleRoot(t *testing.T) string {
	t.Helper()

	directory, err := os.Getwd()
	require.NoError(t, err)

	for {
		_, statErr := os.Stat(filepath.Join(directory, "go.mod"))
		if statErr == nil {
			return directory
		}

		parent := filepath.Dir(directory)
		require.NotEqual(t, directory, parent, "no go.mod above the working directory")
		directory = parent
	}
}

func TestTheRunDirectoryIsAbsoluteOutsideTheModuleAndRemovedAtStop(t *testing.T) {
	t.Parallel()

	if os.Getenv(runDirectoryVariable) != "" { // testinfra:allow the switch of the child process, not an address
		directory := pgtest.Built(t, variant(t), func(b *pgtest.Build) string {
			directory := b.TempDir()
			require.NoError(b, os.WriteFile(filepath.Join(directory, "key"), []byte("material"), 0o600))

			return directory
		})

		for _, made := range []string{directory, filepath.Dir(directory)} {
			info, err := os.Stat(made)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), made)
		}

		t.Logf("build directory: %s", directory)

		return
	}

	child := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestTheRunDirectoryIsAbsoluteOutsideTheModuleAndRemovedAtStop$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), runDirectoryVariable+"=1")

	output, err := child.CombinedOutput()
	require.NoError(t, err, "the child passes:\n%s", output)

	found := runDirectoryLine.FindSubmatch(output)
	require.NotNil(t, found, "the child names its build directory:\n%s", output)

	directory := string(found[1])
	runDirectory := filepath.Dir(directory)

	require.True(t, filepath.IsAbs(directory), directory)
	require.Equal(t, filepath.Clean(os.TempDir()), filepath.Dir(runDirectory),
		"the run directory is in the system's temporary directory")
	require.True(t, strings.HasPrefix(filepath.Base(runDirectory), "pgtest-"), runDirectory)

	relative, err := filepath.Rel(moduleRoot(t), directory)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(relative, ".."), "%s is outside the module root", directory)

	_, err = os.Stat(runDirectory)
	require.ErrorIs(t, err, os.ErrNotExist, "the provider's stop removed the run directory")
}

func TestABackdatedBuildRunsOnItsOwnClock(t *testing.T) {
	t.Parallel()

	key := variant(t)

	var runs atomic.Int32

	clock := func(b *pgtest.Build) time.Time {
		runs.Add(1)

		return pgtest.Now(b)
	}

	before := time.Now()
	plain := pgtest.Built(t, key, clock)
	backdated := pgtest.Built(t, key, clock, pgtest.Backdated(2*time.Hour))
	after := time.Now()

	require.EqualValues(t, 2, runs.Load(), "the backdated build is a variant of its own")
	require.False(t, plain.Before(before), "a plain build reads the time")
	require.False(t, plain.After(after), "a plain build reads the time")
	require.False(t, backdated.After(after.Add(-2*time.Hour)), "the build's clock is two hours back")
	require.False(t, backdated.Before(before.Add(-2*time.Hour)), "the build's clock is two hours back")
	require.False(t, pgtest.Now(t).Before(after), "a test's clock is the time")
}

// notASetupKind is a Setup that is neither a test nor a build.
type notASetupKind struct {
	testing.TB

	messages []string
	failed   bool
}

func (*notASetupKind) Helper() {}

func (s *notASetupKind) Errorf(format string, args ...any) {
	s.messages = append(s.messages, fmt.Sprintf(format, args...))
}

func (s *notASetupKind) FailNow() { s.failed = true }

func TestASetupThatIsNeitherATestNorABuildIsRefused(t *testing.T) {
	t.Parallel()

	setup := &notASetupKind{TB: t, messages: nil, failed: false}

	require.Nil(t, pgtest.Clone(setup))
	require.True(t, setup.failed)
	require.Len(t, setup.messages, 1)
	require.Contains(t, setup.messages[0], "takes a *testing.T or a *pgtest.Build")
}

// A test that declared it builds its own state is refused a built value, and
// so is every subtest of it; a test beside it that declared nothing is
// served.
func TestATestThatBuildsItsOwnStateIsRefusedABuiltValue(t *testing.T) {
	t.Parallel()

	key := variant(t)
	rule := []string{"declared that it builds its own state", "a built value would replace the step it tests"}

	t.Run("declared", func(t *testing.T) {
		t.Parallel()

		recorder := pgtest.ActiveLanes().RecordFailures(t)
		pgtest.RealPath(t)

		require.Empty(t, pgtest.Built(t, key, cloneWithRow))
		requireRefusals(t, recorder, wantRefusal{test: t.Name(), fatal: true, fragments: rule})
	})

	t.Run("a subtest of a declared test", func(t *testing.T) {
		t.Parallel()

		pgtest.RealPath(t)

		t.Run("asker", func(t *testing.T) {
			t.Parallel()

			recorder := pgtest.ActiveLanes().RecordFailures(t)

			require.Empty(t, pgtest.Built(t, key, cloneWithRow))
			requireRefusals(t, recorder, wantRefusal{test: t.Name(), fatal: true, fragments: rule})
		})
	})

	t.Run("a sibling that declared nothing", func(t *testing.T) {
		t.Parallel()

		require.NotEmpty(t, pgtest.Built(t, key, cloneWithRow))
	})
}
