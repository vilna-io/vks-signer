package pgtest

import "testing"

// Lanes is the limiter, for the scenario tests of its rules.
type Lanes = lanes

// Refusal is one failure the limiter reported to a recorder.
type Refusal = refusal

// Recorder collects the failures the limiter reports for one test's tree.
type Recorder = recorder

// Kind is what a charge counts.
type Kind = resourceKind

// The kinds of charge and the budget of one lane.
const (
	Databases       = kindDatabases
	Connections     = kindConnections
	LaneDatabases   = laneDatabases
	LaneConnections = laneConnections
)

// LanesOfParallel is a limiter of its own for a binary run with
// -test.parallel set to parallel, apart from the one the tests' databases are
// charged to.
func LanesOfParallel(parallel int) *Lanes {
	return newLanes(parallel)
}

// ActiveLanes is the limiter of the started provider.
func ActiveLanes() *Lanes {
	return active.Load().lanes
}

// ChargeLane charges amount of kind to t's lane; it returns the release, or
// nil after the charge was refused.
func (l *lanes) ChargeLane(t *testing.T, kind Kind, amount int) func() {
	t.Helper()

	return l.charge(t, kind, amount)
}

// RecordFailures makes every failure the limiter reports for t and its
// subtests a refusal in the recorder instead, until t ends.
func (l *lanes) RecordFailures(t *testing.T) *Recorder {
	t.Helper()

	return l.record(t)
}

// Holding is what a lane holds.
type Holding struct {
	Databases   int
	Connections int
}

// Held is what t's lane holds now.
func (l *lanes) Held(t *testing.T) Holding {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		t.Fatal(err)
	}

	key, _ := layout.node(t).head()

	l.mu.Lock()
	defer l.mu.Unlock()

	if current := l.heads[key]; current != nil {
		return Holding{Databases: current.held.databases, Connections: current.held.connections}
	}

	return Holding{Databases: 0, Connections: 0}
}

// Refusals is what the recorder has collected so far.
func (r *recorder) Refusals() []Refusal {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]Refusal(nil), r.refusals...)
}

// ServerCeiling is max_connections of the server for
// -test.parallel=parallel.
func ServerCeiling(parallel int) int {
	return ceiling(parallel)
}

// Tree is what the limiter reads of one test.
type Tree struct {
	Name             string
	Parallel         bool
	Synctest         bool
	Parent           string
	HasParent        bool
	ParallelSubtests int
}

// ReadTree reads t's fields as the limiter does.
func ReadTree(t *testing.T) (Tree, error) {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		return Tree{}, err
	}

	node := layout.node(t)
	parent, hasParent := node.parent()

	tree := Tree{
		Name: node.name(), Parallel: node.parallel(), Synctest: node.inSynctest(),
		Parent: "", HasParent: hasParent, ParallelSubtests: node.parallelSubtests(),
	}
	if hasParent {
		tree.Parent = parent.name()
	}

	return tree, nil
}

// SharedOf is the shared database of provider, or why it has none.
func SharedOf(provider *Provider) (*SharedDatabase, error) {
	return provider.sharedDatabase()
}

// BuildLaneHeld is what the running build holds on the build lane.
func (l *lanes) BuildLaneHeld() Holding {
	l.mu.Lock()
	defer l.mu.Unlock()

	return Holding{Databases: l.build.databases, Connections: l.build.connections}
}
