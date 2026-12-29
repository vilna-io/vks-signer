package pgtest_test

import (
	"flag"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The scenario tests build real trees of t.Run and t.Parallel and charge a
// limiter of their own, whose failures a recorder collects; each scenario
// runs in a subtest, so it has ended, cleanups included, when its checks run.

// hold charges amount of kind to t's lane until t ends, as a database or a
// connection does, and reports whether the charge was admitted.
func hold(t *testing.T, lanes *pgtest.Lanes, kind pgtest.Kind, amount int) bool {
	t.Helper()

	release := lanes.ChargeLane(t, kind, amount)
	if release == nil {
		return false
	}

	t.Cleanup(release)

	return true
}

// requireRefusals asserts the recorder holds exactly one refusal per entry of
// want, each of the test named and with the fatality given, its message
// containing every fragment.
func requireRefusals(t *testing.T, recorder *pgtest.Recorder, want ...wantRefusal) {
	t.Helper()

	got := recorder.Refusals()
	require.Len(t, got, len(want), "%+v", got)

	for _, expected := range want {
		require.True(t, containsRefusal(got, expected), "no %+v among %+v", expected, got)
	}
}

type wantRefusal struct {
	test      string
	fatal     bool
	fragments []string
}

func containsRefusal(got []pgtest.Refusal, want wantRefusal) bool {
	for _, refusal := range got {
		if refusal.Test != want.test || refusal.Fatal != want.fatal {
			continue
		}

		matches := true
		for _, fragment := range want.fragments {
			matches = matches && strings.Contains(refusal.Message, fragment)
		}

		if matches {
			return true
		}
	}

	return false
}

//nolint:tparallel // the scenario's subtest is sequential: its tree is the property.
func TestADatabaseCreatedBeforeParallelIsReportedAtItsCleanup(t *testing.T) {
	t.Parallel()

	lanes := pgtest.LanesOfParallel(4)
	recorder := lanes.RecordFailures(t)

	t.Run("scenario", func(t *testing.T) {
		t.Run("late", func(t *testing.T) {
			require.True(t, hold(t, lanes, pgtest.Databases, 1))
			t.Parallel()
		})
	})

	requireRefusals(t, recorder, wantRefusal{
		test: t.Name() + "/scenario/late", fatal: false,
		fragments: []string{t.Name() + "/scenario/late created a database before t.Parallel()"},
	})
}

//nolint:tparallel // the scenario's subtests are sequential where its tree says so.
func TestAHolderWithAParallelSubtestIsReportedAtItsCleanup(t *testing.T) {
	t.Parallel()

	lanes := pgtest.LanesOfParallel(4)
	recorder := lanes.RecordFailures(t)

	t.Run("holder", func(t *testing.T) {
		require.True(t, hold(t, lanes, pgtest.Databases, 1))
		t.Run("parallel", func(t *testing.T) { t.Parallel() })
	})

	requireRefusals(t, recorder, wantRefusal{
		test: t.Name() + "/holder", fatal: false,
		fragments: []string{"held a database while its subtests ran in parallel"},
	})
}

func TestAParallelTestUnderAHolderIsRefusedAtCreation(t *testing.T) {
	t.Parallel()

	t.Run("the holder is its ancestor", func(t *testing.T) {
		t.Parallel()

		lanes := pgtest.LanesOfParallel(4)
		recorder := lanes.RecordFailures(t)

		t.Run("holder", func(t *testing.T) {
			require.True(t, hold(t, lanes, pgtest.Databases, 1))
			t.Run("descendant", func(t *testing.T) {
				t.Parallel()
				require.False(t, hold(t, lanes, pgtest.Databases, 1))
			})
		})

		requireRefusals(t, recorder,
			wantRefusal{
				test: t.Name() + "/holder/descendant", fatal: true,
				fragments: []string{
					"runs in parallel under the lane of " + t.Name() + ",",
					"a test that holds a database runs its subtests in sequence",
					t.Name() + "/holder 1 databases",
				},
			},
			wantRefusal{
				test: t.Name() + "/holder", fatal: false,
				fragments: []string{"held a database while its subtests ran in parallel"},
			})
	})

	t.Run("the holder is a sibling started from a goroutine", func(t *testing.T) {
		t.Parallel()

		lanes := pgtest.LanesOfParallel(4)
		recorder := lanes.RecordFailures(t)

		//nolint:paralleltest // the scenario: one lane, a holder and a sibling with a parallel subtest.
		t.Run("lane", func(t *testing.T) {
			charged := make(chan struct{})
			done := make(chan struct{})

			var holder sync.WaitGroup
			holder.Go(func() {
				//nolint:paralleltest // the holder runs in its parent's lane.
				t.Run("holder", func(t *testing.T) {
					require.True(t, hold(t, lanes, pgtest.Databases, 1))
					close(charged)
					<-done
				})
			})

			<-charged

			//nolint:paralleltest // the sibling gives its lane's unit to its parallel subtest.
			t.Run("sibling", func(t *testing.T) {
				t.Run("descendant", func(t *testing.T) {
					t.Parallel()
					require.False(t, hold(t, lanes, pgtest.Connections, 1))
				})
			})

			close(done)
			holder.Wait()
		})

		requireRefusals(t, recorder, wantRefusal{
			test: t.Name() + "/lane/sibling/descendant", fatal: true,
			fragments: []string{
				"runs in parallel under the lane of " + t.Name() + ",",
				t.Name() + "/lane/holder 1 databases",
			},
		})
	})
}

// A top-level test is in the sequential phase: a database it holds is held
// while every parallel test of the package runs. Here the holder runs a
// parallel subtest of its own; the refusal cannot tell that from a database
// created before t.Parallel(), so it names both rules.
//
//nolint:tparallel // the holder is a sequential top-level test with a parallel subtest: that is the property.
func TestAParallelTestUnderAHolderOfTheSequentialPhaseIsRefusedAsSuch(t *testing.T) {
	lanes := pgtest.LanesOfParallel(4)
	recorder := lanes.RecordFailures(t)

	require.True(t, hold(t, lanes, pgtest.Databases, 1))

	t.Run("descendant", func(t *testing.T) {
		t.Parallel()
		require.False(t, hold(t, lanes, pgtest.Databases, 1))
	})

	t.Cleanup(func() {
		got := recorder.Refusals()
		require.True(t, containsRefusal(got, wantRefusal{
			test: t.Name() + "/descendant", fatal: true,
			fragments: []string{
				"a test creates its databases after t.Parallel(), and a test that holds a database runs its subtests in sequence",
				t.Name() + " 1 databases",
			},
		}), "%+v", got)
	})
}

//nolint:tparallel // the holder's subtests are sequential: that is the property.
func TestAHolderWithSequentialSubtestsSharesItsLaneWithThem(t *testing.T) {
	t.Parallel()

	lanes := pgtest.LanesOfParallel(4)
	recorder := lanes.RecordFailures(t)

	var peakDatabases, peakConnections int

	//nolint:paralleltest // the scenario: a holder whose subtests run in turn.
	t.Run("holder", func(t *testing.T) {
		require.True(t, hold(t, lanes, pgtest.Databases, 1))
		require.True(t, hold(t, lanes, pgtest.Connections, 1))

		for i := range 3 {
			//nolint:paralleltest // the scenario: sequential subtests that each clone.
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				require.True(t, hold(t, lanes, pgtest.Databases, 1))
				require.True(t, hold(t, lanes, pgtest.Connections, 4))

				held := lanes.Held(t)
				peakDatabases = max(peakDatabases, held.Databases)
				peakConnections = max(peakConnections, held.Connections)
			})
		}
	})

	require.Empty(t, recorder.Refusals())
	require.Equal(t, 2, peakDatabases, "the holder's database and one subtest's")
	require.Equal(t, 5, peakConnections, "the holder's connection and one subtest's four")
}

//nolint:tparallel // the scenarios run in turn in this test's lane.
func TestALaneIsRefusedPastItsBudget(t *testing.T) {
	t.Parallel()

	lanes := pgtest.LanesOfParallel(4)
	recorder := lanes.RecordFailures(t)

	//nolint:paralleltest // one lane: the subtests run in this test's.
	t.Run("databases", func(t *testing.T) {
		for range pgtest.LaneDatabases {
			require.True(t, hold(t, lanes, pgtest.Databases, 1))
		}

		require.False(t, hold(t, lanes, pgtest.Databases, 1))
	})

	//nolint:paralleltest // one lane: the subtests run in this test's.
	t.Run("connections", func(t *testing.T) {
		require.True(t, hold(t, lanes, pgtest.Connections, pgtest.LaneConnections))
		require.False(t, hold(t, lanes, pgtest.Connections, 1))
	})

	requireRefusals(t, recorder,
		wantRefusal{
			test: t.Name() + "/databases", fatal: true,
			fragments: []string{"in the lane of " + t.Name() + ", which holds 8 databases, 0 connections",
				t.Name() + "/databases 8 databases"},
		},
		wantRefusal{
			test: t.Name() + "/connections", fatal: true,
			fragments: []string{"in the lane of " + t.Name() + ", which holds 0 databases, 128 connections",
				t.Name() + "/connections 0 databases, 128 connections"},
		})
}

// Two lanes in turn, the first keeping its charge after it ended: the shape of
// a lane that holds a charge without a unit, which only the totals bound.
func TestTheBinaryIsRefusedPastParallelLanesAtTheirBudget(t *testing.T) {
	t.Parallel()

	for _, scenario := range []struct {
		name          string
		kind          pgtest.Kind
		first, second int
		reached       string
	}{
		{name: "connections", kind: pgtest.Connections, first: 100, second: 29, reached: "0 databases, 129 connections"},
		{name: "databases", kind: pgtest.Databases, first: pgtest.LaneDatabases, second: 1, reached: "9 databases, 0 connections"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()

			lanes := pgtest.LanesOfParallel(1)
			recorder := lanes.RecordFailures(t)

			var kept func()

			t.Run("first", func(t *testing.T) {
				t.Run("lane", func(t *testing.T) {
					t.Parallel()

					kept = lanes.ChargeLane(t, scenario.kind, scenario.first)
					require.NotNil(t, kept)
				})
			})

			t.Run("second", func(t *testing.T) {
				t.Run("lane", func(t *testing.T) {
					t.Parallel()
					require.Nil(t, lanes.ChargeLane(t, scenario.kind, scenario.second))
				})
			})

			kept()

			requireRefusals(t, recorder, wantRefusal{
				test: t.Name() + "/second/lane", fatal: true,
				fragments: []string{"brings this binary to " + scenario.reached, "above 1 lanes",
					"the lane of " + t.Name() + "/first/lane: " + t.Name() + "/first/lane"},
			})
		})
	}
}

func TestCloneInsideASynctestBubbleIsRefused(t *testing.T) {
	t.Parallel()

	recorder := pgtest.ActiveLanes().RecordFailures(t)

	synctest.Test(t, func(t *testing.T) {
		require.Nil(t, pgtest.Clone(t))
	})

	requireRefusals(t, recorder, wantRefusal{
		test: t.Name(), fatal: true, fragments: []string{"inside a synctest bubble"},
	})
}

func TestTheTestTreeIsReadable(t *testing.T) {
	t.Parallel()

	tree, err := pgtest.ReadTree(t)
	require.NoError(t, err)
	require.Equal(t, pgtest.Tree{
		Name: t.Name(), Parallel: true, Synctest: false, Parent: "", HasParent: true, ParallelSubtests: 0,
	}, tree)

	parent := t.Name()

	//nolint:paralleltest // a sequential subtest reads as sequential.
	t.Run("sequential", func(t *testing.T) {
		tree, err := pgtest.ReadTree(t)
		require.NoError(t, err)
		require.Equal(t, pgtest.Tree{
			Name: t.Name(), Parallel: false, Synctest: false, Parent: parent, HasParent: true, ParallelSubtests: 0,
		}, tree)
	})

	t.Run("parallel", func(t *testing.T) { t.Parallel() })

	tree, err = pgtest.ReadTree(t)
	require.NoError(t, err)
	require.Equal(t, 1, tree.ParallelSubtests, "the paused parallel subtest is queued on its parent")

	synctest.Test(t, func(t *testing.T) {
		tree, err := pgtest.ReadTree(t)
		require.NoError(t, err)
		require.True(t, tree.Synctest)
	})
}

func TestTheServerAdmitsEveryLaneTwiceOver(t *testing.T) {
	t.Parallel()

	require.Equal(t, 1031, pgtest.ServerCeiling(4))
	require.Equal(t, 4615, pgtest.ServerCeiling(18))

	parallel, err := strconv.Atoi(flag.Lookup("test.parallel").Value.String())
	require.NoError(t, err)

	admin := pgtest.Clone(t).AdminConn(t)

	for setting, want := range map[string]string{
		"max_connections":                  strconv.Itoa(pgtest.ServerCeiling(parallel)),
		"superuser_reserved_connections":   "3",
		"reserved_connections":             "0",
		"client_connection_check_interval": "100ms",
	} {
		var got string
		require.NoError(t, admin.QueryRow(t.Context(), "SHOW "+setting).Scan(&got))
		require.Equal(t, want, got, setting)
	}
}
