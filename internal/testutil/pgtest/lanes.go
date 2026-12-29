package pgtest

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gokern/werr/v2"
)

// The budget of one lane and what the server keeps beside the lanes.
//
// A lane is the parallel unit of the testing package a test runs in: the
// nearest parallel test among the test and its ancestors, or the tests that
// run before any parallel one when there is none. -test.parallel bounds how
// many lanes run at once, and every database and connection a test opens
// through this package is charged to its lane, so the server needs room for
// -test.parallel lanes at their budget, twice over (ceiling). The shared
// database counts as no lane's database: the provider makes it before any
// test runs and it lives as long as the server. Its pools are charged to the
// lanes of their tests like any connection, so the ceiling covers them.
//
// Beside the tests' lanes there is the build lane, with the same budget: what
// the one build running at a time holds (Built). It is no test's lane, so it
// takes nothing from the -test.parallel lanes, and the ceiling counts it.
const (
	// laneConnections is the connection capacity one lane may hold at once.
	laneConnections = 128

	// laneDatabases is how many test databases one lane may hold at once.
	laneDatabases = 8

	// adminConnections is the size of the provider's administrator pool,
	// which creates and drops the test databases.
	adminConnections = 4

	// superuserReserve is PostgreSQL's superuser_reserved_connections,
	// which the server keeps out of max_connections for superusers.
	superuserReserve = 3

	// headroom is the factor every connection limit keeps above what is
	// charged: room for backends that outlive their clients for a moment,
	// such as one whose statement was cancelled or one refused at login.
	headroom = 2

	// buildLanes is how many lanes of the tests' budget the server's limit
	// keeps for builds (ceiling). The provider runs one build at a time.
	buildLanes = 1
)

// sequentialLane names the lane of the tests that run before any parallel
// test, whose head is the testing package's root and has no name.
const sequentialLane = "the sequential tests"

// ceiling is max_connections of the server of a test binary run with
// -test.parallel=parallel: every lane at its budget, the build lane's
// included, twice, the administrator pool and the superusers' reserve.
func ceiling(parallel int) int {
	return headroom*(parallel+buildLanes)*laneConnections + adminConnections + superuserReserve
}

// laneUse is what a charge uses a lane for, where one use excludes another.
type laneUse int

const (
	// useNone is a charge any lane may hold beside any other.
	useNone laneUse = iota
	// useBuilt is a copy of a built template.
	useBuilt
	// useShared is a pool on the shared database.
	useShared
)

func (u laneUse) String() string {
	switch u {
	case useBuilt:
		return "a copy of a built template"
	case useShared:
		return "a pool on the shared database"
	case useNone:
		return "a database or a connection"
	default:
		return "lane use " + strconv.Itoa(int(u))
	}
}

// resourceKind is what a charge counts.
type resourceKind int

const (
	// kindDatabases counts test databases.
	kindDatabases resourceKind = iota
	// kindConnections counts connection capacity.
	kindConnections
)

// amounts is a charge: databases and connection capacity.
type amounts struct {
	databases   int
	connections int
}

func (a amounts) String() string {
	return fmt.Sprintf("%d databases, %d connections", a.databases, a.connections)
}

func (a amounts) add(b amounts) amounts {
	return amounts{databases: a.databases + b.databases, connections: a.connections + b.connections}
}

func (a amounts) sub(b amounts) amounts {
	return amounts{databases: a.databases - b.databases, connections: a.connections - b.connections}
}

func (a amounts) zero() bool {
	return a.databases == 0 && a.connections == 0
}

// lanes counts what every lane of a test binary holds and refuses a charge
// that would take a lane past its budget or the binary past
// -test.parallel lanes at their budget.
//
// It never waits: a charge succeeds at once or fails the test that asked.
// That is what keeps a test that holds databases from waiting for a test
// that cannot run until it ends. The bound holds because of two rules every
// test keeps, which lanes checks:
//
//   - a test creates a database or opens a connection only once it will not
//     call t.Parallel() any more: after the call, or in a test that never
//     makes it; and
//   - a test that holds one runs its subtests in sequence, so no test of its
//     lane gives the lane's unit to parallel subtests while it holds.
//
// Then every lane that holds a charge holds one of the -test.parallel units
// of the testing package.
type lanes struct {
	parallel int

	mu        sync.Mutex
	heads     map[uintptr]*lane
	kept      []*claim
	total     amounts
	recorders map[uintptr]*recorder

	// realPaths are the tests that declared they build their own state
	// (RealPath), by their key in the test tree.
	realPaths map[uintptr]bool

	// build is what the running build holds on the build lane.
	build amounts
}

// lane is what the tests of one lane hold.
type lane struct {
	head   string
	held   amounts
	claims map[*claim]struct{}
}

// claim is one charge, open until it is released or kept.
type claim struct {
	lanes   *lanes
	lane    *lane
	key     uintptr
	creator *testing.T
	name    string
	need    amounts
	use     laneUse

	// parallel is whether creator was parallel when the charge was made.
	parallel bool
}

func newLanes(parallel int) *lanes {
	return &lanes{
		parallel:  parallel,
		mu:        sync.Mutex{},
		heads:     map[uintptr]*lane{},
		kept:      nil,
		total:     amounts{databases: 0, connections: 0},
		recorders: map[uintptr]*recorder{},
		realPaths: map[uintptr]bool{},
		build:     amounts{databases: 0, connections: 0},
	}
}

// charge charges amount of kind to t's lane until the release it returns,
// which a test calls at its cleanup. It returns nil after it failed t.
func (l *lanes) charge(t *testing.T, kind resourceKind, amount int) func() {
	t.Helper()

	need := amounts{databases: 0, connections: amount}
	if kind == kindDatabases {
		need = amounts{databases: amount, connections: 0}
	}

	held := l.take(t, t, need, useNone)
	if held == nil {
		return nil
	}

	return held.end
}

// take charges need to the lane of owner, which a resource that t creates
// for owner belongs to; t is the test that asked and the one that fails if
// the charge is refused. A charge of one use is refused in a lane that holds
// one of the other (laneUse). It returns nil after it failed t.
func (l *lanes) take(t, owner *testing.T, need amounts, use laneUse) *claim {
	t.Helper()

	held, refusal := l.admit(t, owner, need, use)
	if refusal != "" {
		l.refuse(t, refusal)

		return nil
	}

	return held
}

// admit records the charge, or returns why it is refused.
func (l *lanes) admit(t, owner *testing.T, need amounts, use laneUse) (*claim, string) {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		return nil, err.Error()
	}

	asker := layout.node(t)
	if asker.inSynctest() {
		return nil, fmt.Sprintf("pgtest: %s asks for a database inside a synctest bubble; "+
			"a database is real time and real I/O, so it is set up outside the bubble", asker.name())
	}

	creator := layout.node(owner)
	key, head := creator.head()

	l.mu.Lock()
	defer l.mu.Unlock()

	refusal := l.parallelUnderHolder(asker)
	if refusal != "" {
		return nil, refusal
	}

	current := l.heads[key]

	refusal = current.refuses(asker.name(), head, need, use)
	if refusal != "" {
		return nil, refusal
	}

	if after := l.total.add(need); after.databases > l.parallel*laneDatabases ||
		after.connections > l.parallel*laneConnections {
		return nil, fmt.Sprintf("pgtest: %s asks for %s, which brings this binary to %s, above %d lanes "+
			"(-test.parallel) of %d databases and %d connections. More lanes hold databases than run at once: "+
			"a test created a database before it called t.Parallel(), or held one while its subtests ran "+
			"in parallel. Held: %s",
			asker.name(), need, after, l.parallel, laneDatabases, laneConnections, l.allHolders())
	}

	if current == nil {
		current = &lane{head: head, held: amounts{databases: 0, connections: 0}, claims: map[*claim]struct{}{}}
		l.heads[key] = current
	}

	made := &claim{
		lanes: l, lane: current, key: key, creator: owner, name: creator.name(), need: need, use: use,
		parallel: creator.parallel(),
	}
	current.held = current.held.add(need)
	current.claims[made] = struct{}{}
	l.total = l.total.add(need)

	return made, ""
}

// refuses is why the lane of head, nil while it holds nothing, refuses need
// of use, or empty: the use it holds (excludes), or its budget.
func (ln *lane) refuses(asker, head string, need amounts, use laneUse) string {
	held := amounts{databases: 0, connections: 0}
	if ln != nil {
		held = ln.held

		if excluded := ln.excludes(asker, use); excluded != "" {
			return excluded
		}
	}

	if after := held.add(need); after.databases > laneDatabases || after.connections > laneConnections {
		return fmt.Sprintf("pgtest: %s asks for %s in the lane of %s, which holds %s; "+
			"a lane holds at most %d databases and %d connections. Held: %s",
			asker, need, laneName(head), held, laneDatabases, laneConnections, ln.holders())
	}

	return ""
}

// excludes is why the lane refuses a charge of use, or empty. A lane holds
// copies of built templates or pools on the shared database, not both: a
// built template is one state for every test that copies it, and the shared
// database is where two tests of a package meet, so a test with both could
// meet another test's identities.
func (ln *lane) excludes(asker string, use laneUse) string {
	if use == useNone {
		return ""
	}

	for held := range ln.claims {
		if held.use != useNone && held.use != use {
			return fmt.Sprintf("pgtest: %s asks for %s in the lane of %s, which holds %s (%s); "+
				"a lane holds copies of built templates or pools on the shared database, not both",
				asker, use, laneName(ln.head), held.use, laneName(held.name))
		}
	}

	return ""
}

// takeBuild charges need to the build lane, for the build of key, until the
// release it returns; or it returns why the charge is refused.
func (l *lanes) takeBuild(key string, need amounts) (func(), string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if after := l.build.add(need); after.databases > laneDatabases || after.connections > laneConnections {
		return nil, fmt.Sprintf("pgtest: the build of %s asks for %s on the build lane, which holds %s; "+
			"the build lane holds at most %d databases and %d connections",
			key, need, l.build, laneDatabases, laneConnections)
	}

	l.build = l.build.add(need)

	var once sync.Once

	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()

			l.build = l.build.sub(need)
		})
	}, ""
}

// parallelUnderHolder refuses a charge by a test that runs in parallel under a
// test of a lane that holds a charge: that lane gave its unit to the parallel
// tests while it held, so its charge is no longer bounded by a unit.
//
// It looks at every parallel test among the asker and its ancestors and at
// the lane of that test's parent, so it sees a holder of that lane that is not
// an ancestor, such as a sibling started by Run from another goroutine. When
// that lane is the one of the sequential tests, the refusal names both rules
// the holder may have broken.
func (l *lanes) parallelUnderHolder(asker treeNode) string {
	for test := asker; ; {
		parent, ok := test.parent()
		if !ok {
			return ""
		}

		if test.parallel() {
			key, head := parent.head()
			if holder := l.heads[key]; holder != nil {
				return holderRefusal(asker.name(), head, holder)
			}
		}

		test = parent
	}
}

// holderRefusal words the refusal of a parallel test under a holder: as the
// two rules a test of the sequential phase can break while it holds, which
// the lane cannot tell apart, or as the rule about subtests when the holder is
// a parallel test.
func holderRefusal(asker, head string, holder *lane) string {
	if head == "" {
		return fmt.Sprintf("pgtest: %s runs in parallel while a test of the sequential phase holds %s; "+
			"a test creates its databases after t.Parallel(), and a test that holds a database "+
			"runs its subtests in sequence. Held: %s", asker, holder.held, holder.holders())
	}

	return fmt.Sprintf("pgtest: %s runs in parallel under the lane of %s, which still holds %s; "+
		"a test that holds a database runs its subtests in sequence. Held: %s",
		asker, head, holder.held, holder.holders())
}

// end releases the charge at the cleanup of the test it was made for, after
// checking that the test kept both rules while it held it.
func (c *claim) end() {
	layout, err := testTree()
	if err == nil {
		creator := layout.node(c.creator)
		if creator.parallel() != c.parallel {
			c.lanes.complain(c.creator, fmt.Sprintf(
				"pgtest: %s created a database before t.Parallel(); a test creates its databases "+
					"after t.Parallel(), or never calls it", c.name))
		}

		if creator.parallelSubtests() > 0 {
			c.lanes.complain(c.creator, fmt.Sprintf(
				"pgtest: %s held a database while its subtests ran in parallel; "+
					"a test that holds a database runs its subtests in sequence", c.name))
		}
	}

	c.release()
}

// release stops counting the charge.
func (c *claim) release() {
	limiter := c.lanes

	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	c.leaveLane()
	limiter.total = limiter.total.sub(c.need)
}

// keep moves the charge out of its lane and keeps it in the binary's total:
// what a database that could not be dropped still takes from the server. The
// lane no longer answers for it, since the test that made it has ended.
func (c *claim) keep() {
	limiter := c.lanes

	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	c.leaveLane()
	limiter.kept = append(limiter.kept, c)
}

// leaveLane takes the charge off its lane, and the lane off the map once it
// holds nothing. The caller holds the lanes' mutex.
func (c *claim) leaveLane() {
	limiter := c.lanes

	c.lane.held = c.lane.held.sub(c.need)
	delete(c.lane.claims, c)

	if limiter.heads[c.key] == c.lane && c.lane.held.zero() {
		delete(limiter.heads, c.key)
	}
}

// holders lists what each test of the lane holds, by test name.
func (ln *lane) holders() string {
	if ln == nil || len(ln.claims) == 0 {
		return "nothing"
	}

	byTest := map[string]amounts{}
	for held := range ln.claims {
		byTest[held.name] = byTest[held.name].add(held.need)
	}

	names := make([]string, 0, len(byTest))
	for name := range byTest {
		names = append(names, name)
	}

	slices.Sort(names)

	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, fmt.Sprintf("%s %s", laneName(name), byTest[name]))
	}

	return strings.Join(parts, ", ")
}

// allHolders lists every lane that holds a charge, and the charges kept by
// databases that could not be dropped.
func (l *lanes) allHolders() string {
	parts := make([]string, 0, len(l.heads)+len(l.kept))
	for _, current := range l.heads {
		parts = append(parts, fmt.Sprintf("the lane of %s: %s", laneName(current.head), current.holders()))
	}

	for _, kept := range l.kept {
		parts = append(parts, fmt.Sprintf("kept by %s, whose database was not dropped: %s",
			laneName(kept.name), kept.need))
	}

	slices.Sort(parts)

	return strings.Join(parts, "; ")
}

// laneName is a head's name for a message.
func laneName(head string) string {
	if head == "" {
		return sequentialLane
	}

	return head
}

// refuse fails t and ends it with message, or hands the message to the
// recorder of t or one of its ancestors and returns.
func (l *lanes) refuse(t *testing.T, message string) {
	t.Helper()

	if recorded := l.recorderOf(t); recorded != nil {
		recorded.add(refusal{Test: t.Name(), Fatal: true, Message: message})

		return
	}

	t.Fatal(message)
}

// complain fails t with message and lets it go on, or hands the message to
// the recorder of t or one of its ancestors.
func (l *lanes) complain(t *testing.T, message string) {
	t.Helper()

	if recorded := l.recorderOf(t); recorded != nil {
		recorded.add(refusal{Test: t.Name(), Fatal: false, Message: message})

		return
	}

	t.Error(message)
}

// recorderOf is the recorder registered for t or its nearest ancestor.
func (l *lanes) recorderOf(t *testing.T) *recorder {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.recorders) == 0 {
		return nil
	}

	for test, ok := layout.node(t), true; ok; test, ok = test.parent() {
		if recorded := l.recorders[test.key()]; recorded != nil {
			return recorded
		}
	}

	return nil
}

// record makes every failure lanes reports for t and its subtests a refusal
// in the recorder it returns until t ends, for the tests of lanes itself.
func (l *lanes) record(t *testing.T) *recorder {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		t.Fatal(err)
	}

	key := layout.node(t).key()
	recorded := &recorder{mu: sync.Mutex{}, refusals: nil}

	l.mu.Lock()
	l.recorders[key] = recorded
	l.mu.Unlock()

	t.Cleanup(func() {
		l.mu.Lock()
		delete(l.recorders, key)
		l.mu.Unlock()
	})

	return recorded
}

// markRealPath records that t builds its own state, until t ends.
func (l *lanes) markRealPath(t *testing.T) {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		t.Fatal(err)
	}

	key := layout.node(t).key()

	l.mu.Lock()
	l.realPaths[key] = true
	l.mu.Unlock()

	t.Cleanup(func() {
		l.mu.Lock()
		delete(l.realPaths, key)
		l.mu.Unlock()
	})
}

// realPathRefusal is why t may not have the built state of variant: t or
// an ancestor declared that it builds its own state, or the test tree cannot
// be read, so that cannot be ruled out. It is empty when t may have it.
func (l *lanes) realPathRefusal(t *testing.T, variant string) string {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		return fmt.Sprintf("pgtest: %s asks for the built state %s, and whether it declared that it builds its "+
			"own state (RealPath) cannot be told: %v", t.Name(), variant, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	for test, ok := layout.node(t), true; ok; test, ok = test.parent() {
		if l.realPaths[test.key()] {
			return fmt.Sprintf("pgtest: %s asks for the built state %s, but %s declared that it builds its own "+
				"state (RealPath); a built value would replace the step it tests", t.Name(), variant, test.name())
		}
	}

	return ""
}

// refusal is one failure lanes reported.
type refusal struct {
	Test    string
	Fatal   bool
	Message string
}

// recorder collects the failures lanes reports for one test's tree.
type recorder struct {
	mu       sync.Mutex
	refusals []refusal
}

func (r *recorder) add(entry refusal) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.refusals = append(r.refusals, entry)
}

// The test tree, read from testing's unexported fields.
//
// The rules lanes checks are about the tree of running tests: which test is
// parallel, which is its parent, which has parallel subtests. testing exposes
// none of it, so lanes reads these fields of testing.common by reflection,
// and only reads them. The Go version is pinned in mise.toml, and a test of
// this package fails if a field is gone or changed its type.

// errTestTree is what every charge fails with when testing's fields are not
// what lanes reads.
var errTestTree = errors.New("pgtest cannot read the test tree of this Go version")

// treeLayout is where the fields lanes reads are, inside testing.T.
type treeLayout struct {
	common     []int
	isParallel int
	isSynctest int
	parent     int
	sub        int
	name       int
}

//nolint:gochecknoglobals // the layout of testing.T is one per binary, read once.
var testTree = sync.OnceValues(readTreeLayout)

// readTreeLayout finds the fields and checks their types.
func readTreeLayout() (treeLayout, error) {
	tType := reflect.TypeFor[testing.T]()

	commonField, embedded := tType.FieldByName("common")
	if !embedded || !commonField.Anonymous || commonField.Type.Kind() != reflect.Struct {
		return treeLayout{}, werr.Wrapf(errTestTree, "testing.T embeds no common")
	}

	common := commonField.Type
	layout := treeLayout{common: commonField.Index, isParallel: 0, isSynctest: 0, parent: 0, sub: 0, name: 0}

	fields := []struct {
		name  string
		index *int
		fits  func(reflect.Type) bool
	}{
		{"isParallel", &layout.isParallel, func(f reflect.Type) bool { return f.Kind() == reflect.Bool }},
		{"isSynctest", &layout.isSynctest, func(f reflect.Type) bool { return f.Kind() == reflect.Bool }},
		{"parent", &layout.parent, func(f reflect.Type) bool { return f == reflect.PointerTo(common) }},
		{"sub", &layout.sub, func(f reflect.Type) bool { return f == reflect.TypeFor[[]*testing.T]() }},
		{"name", &layout.name, func(f reflect.Type) bool { return f.Kind() == reflect.String }},
	}

	for _, field := range fields {
		found, ok := common.FieldByName(field.name)
		if !ok || len(found.Index) != 1 || !field.fits(found.Type) {
			return treeLayout{}, werr.Wrapf(errTestTree, "testing.common.%s is missing or has another type", field.name)
		}

		*field.index = found.Index[0]
	}

	return layout, nil
}

// treeNode is one test of the tree: its testing.common.
type treeNode struct {
	layout treeLayout
	value  reflect.Value
}

// node is t's place in the tree.
func (l treeLayout) node(t *testing.T) treeNode {
	t.Helper()

	return treeNode{layout: l, value: reflect.ValueOf(t).Elem().FieldByIndex(l.common)}
}

func (n treeNode) key() uintptr {
	return n.value.Addr().Pointer()
}

func (n treeNode) name() string {
	return n.value.Field(n.layout.name).String()
}

func (n treeNode) parallel() bool {
	return n.value.Field(n.layout.isParallel).Bool()
}

// parallelSubtests is how many subtests called t.Parallel().
func (n treeNode) parallelSubtests() int {
	return n.value.Field(n.layout.sub).Len()
}

func (n treeNode) parent() (treeNode, bool) {
	parent := n.value.Field(n.layout.parent)
	if parent.IsNil() {
		return treeNode{layout: n.layout, value: reflect.Value{}}, false
	}

	return treeNode{layout: n.layout, value: parent.Elem()}, true
}

// inSynctest is whether the test or an ancestor is a synctest bubble.
func (n treeNode) inSynctest() bool {
	for test, ok := n, true; ok; test, ok = test.parent() {
		if test.value.Field(n.layout.isSynctest).Bool() {
			return true
		}
	}

	return false
}

// head is the test whose unit the test runs in, as a key and a name: the
// nearest parallel test among it and its ancestors, or the root.
func (n treeNode) head() (uintptr, string) {
	test := n
	for !test.parallel() {
		parent, ok := test.parent()
		if !ok {
			break
		}

		test = parent
	}

	return test.key(), test.name()
}
