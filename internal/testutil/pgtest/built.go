package pgtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
)

// Setup is what a builder of a test's initial state uses of the test, or of
// the build it runs for. *testing.T and *Build satisfy it.
type Setup interface {
	Helper()
	Errorf(format string, args ...any)
	FailNow()
	Context() context.Context
	Cleanup(f func())
	TempDir() string
}

// errRelativeTemp is why a build has no run directory when the system's
// temporary directory is a relative path.
var errRelativeTemp = errors.New("pgtest: the system's temporary directory is not an absolute path, " +
	"so a build's run directory would depend on the working directory")

// builtPrefix starts the name of every database a build creates; a sealed
// one is a built template.
const builtPrefix = "signer_built_"

// Build is one run of a build function given to Built: the Setup its
// builders use instead of a test. It runs in a goroutine of the provider, not
// in a test, so it takes no testing unit and can start no subtest. Errorf
// fails the build, and FailNow fails it and ends the goroutine that calls it,
// which is the build function's or a cleanup's; a panic there fails the build
// with its stack. The cleanups run when the build function has returned or
// ended, last registered first, and then every database the build created is
// sealed as a template, or dropped if the build failed. A build uses no
// *testing.T and asks for no other built value: it holds the one build turn.
type Build struct {
	key      string
	provider *Provider
	ctx      context.Context //nolint:containedctx // the provider's context, which the build hands out as a Setup's.
	backdate time.Duration

	mu        sync.Mutex
	cleanups  []func()
	failures  []string
	failed    bool
	databases []*builtDatabase
}

// builtDatabase is a database a build created and the build lane's charge
// for it, released once it is sealed or dropped.
type builtDatabase struct {
	name    string
	release func()
}

// Helper marks nothing: a build has no test output to attribute a line to.
func (*Build) Helper() {}

// Errorf records the message; the build has failed.
func (b *Build) Errorf(format string, args ...any) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.failures = append(b.failures, fmt.Sprintf(format, args...))
	b.failed = true
}

// FailNow records the failure and ends the goroutine that calls it, as a
// test's FailNow does.
func (b *Build) FailNow() {
	b.mu.Lock()
	b.failed = true
	b.mu.Unlock()

	runtime.Goexit()
}

// Context is the provider's context, cancelled when the provider stops; it
// has no deadline.
func (b *Build) Context() context.Context {
	return b.ctx
}

// Cleanup registers f to run when the build function has returned, before the
// seal.
func (b *Build) Cleanup(f func()) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.cleanups = append(b.cleanups, f)
}

// TempDir is a new directory, mode 0700, under the provider's run directory,
// which the provider removes when it stops.
func (b *Build) TempDir() string {
	run, err := b.provider.runDirectory()
	if err != nil {
		b.refuse(err.Error())
	}

	//nolint:forbidigo // the test harness's run directory in the system's temporary directory, not a container's filesystem.
	directory, err := os.MkdirTemp(run, "build-")
	if err != nil {
		b.refuse(fmt.Sprintf("pgtest: making a directory of the build of %s: %v", b.key, err))
	}

	return directory
}

// Now is the time on the build's clock: time.Now() moved back by its
// Backdated offset.
func (b *Build) Now() time.Time {
	return time.Now().Add(-b.backdate)
}

// Now is the time on s's clock: b.Now() for a *Build, time.Now() otherwise.
func Now(s Setup) time.Time {
	if b, ok := s.(*Build); ok {
		return b.Now()
	}

	return time.Now()
}

// refuse fails the build with message and ends the calling goroutine.
func (b *Build) refuse(message string) {
	b.Errorf("%s", message)
	b.FailNow()
}

// failure is what the build recorded, or false when it has not failed.
func (b *Build) failure() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.failed {
		return "", false
	}

	message := strings.Join(b.failures, "\n")
	if strings.TrimSpace(message) == "" {
		return "the build failed without a message", true
	}

	return message, true
}

// BuildOption is a choice of the variant a build makes.
type BuildOption func(*buildOptions)

type buildOptions struct {
	backdate time.Duration
}

// Backdated moves the build's clock (Build.Now) back by the duration. It is
// part of the variant's identity: the key gets a suffix of its own, so a
// backdated build and a plain one of the same key are two builds.
func Backdated(by time.Duration) BuildOption {
	return func(options *buildOptions) {
		options.backdate = by
	}
}

// builtEntry is the memo of one variant: its result once done is closed.
// failed is whether the build failed, and failure what it recorded.
type builtEntry struct {
	done    chan struct{}
	value   any
	failed  bool
	failure string
}

// Built is the value build made for key in this test binary. The first asker
// of key starts the build in a goroutine of the provider; every asker, the
// first included, waits for it, and every later asker gets the same result at
// once. A build that failed fails every asker of its key with its recorded
// messages, or its panic and stack; the databases it created are dropped. A
// build that returned has every database it created sealed as a template,
// which a test copies with CloneOf; the value it returns is handed to every
// asker as it is, so it holds what each asker can copy, such as template
// names, bytes and paths, and nothing one asker could change under another.
//
// Builds run one at a time, each on the build lane, which the server's limit
// counts beside the tests' lanes. A build takes no testing unit, so waiting
// for it is the one wait in this package, and it waits for no test. A build
// function uses only its *Build: it asks for no other built value and uses no
// *testing.T it captured. It holds the one build turn while it runs, so a
// Built inside it would wait for a build that cannot start.
func Built[V any](t *testing.T, key string, build func(*Build) V, options ...BuildOption) V {
	t.Helper()

	var zero V

	provider := active.Load()
	if provider == nil {
		t.Fatal(noProviderMessage)
	}

	chosen := buildOptions{backdate: 0}
	for _, option := range options {
		option(&chosen)
	}

	variant := key
	if chosen.backdate != 0 {
		variant += " backdated " + chosen.backdate.String()
	}

	refusal := insideSynctest(t, variant)
	if refusal != "" {
		provider.lanes.refuse(t, refusal)

		return zero
	}

	if marked, onRealPath := provider.lanes.onRealPath(t); onRealPath {
		provider.lanes.refuse(t, fmt.Sprintf("pgtest: %s asks for the built state %s, but %s declared that it "+
			"builds its own state (RealPath); a built value would replace the step it tests", t.Name(), variant, marked))

		return zero
	}

	entry := provider.builtEntry(variant, chosen.backdate, func(b *Build) any { return build(b) })
	<-entry.done

	if entry.failed {
		provider.lanes.refuse(t, "pgtest: building "+variant+" failed: "+entry.failure)

		return zero
	}

	value, ok := entry.value.(V)
	if !ok {
		provider.lanes.refuse(t, fmt.Sprintf("pgtest: the build of %s made a %T; %s asks for a %T",
			variant, entry.value, t.Name(), zero))

		return zero
	}

	return value
}

// RealPath declares that t, and every subtest of it, builds its own state
// and runs the steps it tests: Built refuses t a built value, naming this
// rule, so a test of a builder cannot silently get a template in place of the
// ceremony it is about, whether or not another test built that variant
// before.
func RealPath(t *testing.T) {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal(noProviderMessage)
	}

	provider.lanes.markRealPath(t)
}

// insideSynctest is why t may not ask for a build, or empty: a goroutine
// started inside a synctest bubble would join the bubble.
func insideSynctest(t *testing.T, key string) string {
	t.Helper()

	layout, err := testTree()
	if err != nil {
		return err.Error()
	}

	if asker := layout.node(t); asker.inSynctest() {
		return fmt.Sprintf("pgtest: %s asks for the built state %s inside a synctest bubble; "+
			"a build is real time and real I/O, so it is asked for outside the bubble", asker.name(), key)
	}

	return ""
}

// builtEntry is the memo entry of key, which the first asker's call creates
// and starts the build of.
func (p *Provider) builtEntry(key string, backdate time.Duration, build func(*Build) any) *builtEntry {
	p.builtMu.Lock()
	defer p.builtMu.Unlock()

	if entry := p.built[key]; entry != nil {
		return entry
	}

	entry := &builtEntry{done: make(chan struct{}), value: nil, failed: false, failure: ""}
	p.built[key] = entry

	p.builds.Go(func() { p.runBuild(entry, key, backdate, build) })

	return entry
}

// runBuild runs one build after the one before it has ended, its cleanups,
// and the seal or the drop of its databases, and records the result.
func (p *Provider) runBuild(entry *builtEntry, key string, backdate time.Duration, build func(*Build) any) {
	defer close(entry.done)

	p.buildMu.Lock()
	defer p.buildMu.Unlock()

	b := &Build{
		key: key, provider: p, ctx: p.buildContext, backdate: backdate,
		mu: sync.Mutex{}, cleanups: nil, failures: nil, failed: false, databases: nil,
	}

	var value any

	b.step(func() { value = build(b) })
	b.runCleanups()

	if failure, failed := b.failure(); failed {
		entry.failed, entry.failure = true, failure+p.dropBuilt(b)

		return
	}

	err := p.seal(b)
	if err != nil {
		entry.failed, entry.failure = true, err.Error()+p.dropBuilt(b)

		return
	}

	entry.value = value
}

// step runs run in a goroutine of its own and waits for it, so that a FailNow
// or a panic in it ends that goroutine and not the build's. A panic fails the
// build with its stack, and so does an end that is neither a return nor a
// recorded failure.
func (b *Build) step(run func()) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		returned := false

		defer func() {
			if recovered := recover(); recovered != nil {
				b.Errorf("panic: %v\n%s", recovered, debug.Stack())

				return
			}

			if _, failed := b.failure(); !returned && !failed {
				b.Errorf("%s", "the build ended by runtime.Goexit without a failure")
			}
		}()

		run()

		returned = true
	}()

	<-done
}

// runCleanups runs the build's cleanups, last registered first, including
// any a cleanup registers.
func (b *Build) runCleanups() {
	for {
		b.mu.Lock()

		if len(b.cleanups) == 0 {
			b.mu.Unlock()

			return
		}

		last := b.cleanups[len(b.cleanups)-1]
		b.cleanups = b.cleanups[:len(b.cleanups)-1]
		b.mu.Unlock()

		b.step(last)
	}
}

// seal makes every database of the build a template: it waits until no
// session is left on it, closes it to connections and reads the access list
// its copies take. The build's charges end with it.
//
// The wait has no limit but the provider's context. The build's own
// connections are closed by its cleanups before the seal, and a backend
// that is leaving goes within moments, so only a connection the build opened
// outside Clone, Fixtures and Pool can hold it. Such a connection holds the
// build's turn as well, so the test binary waits until its -timeout, and the
// goroutine dump it prints then shows this goroutine in awaitNoSessions under
// seal.
func (p *Provider) seal(b *Build) error {
	sealed := make(map[string][]grant, len(b.databases))

	for _, database := range b.databases {
		err := p.awaitNoSessions(b.ctx, database.name)
		if err != nil {
			return err
		}

		_, err = p.admin.Exec(b.ctx, "ALTER DATABASE "+pgx.Identifier{database.name}.Sanitize()+
			" WITH ALLOW_CONNECTIONS false IS_TEMPLATE true")
		if err != nil {
			return werr.Wrapf(err, "pgtest: sealing %s of the build of %s", database.name, b.key)
		}

		sealed[database.name], err = p.readGrants(b.ctx, database.name)
		if err != nil {
			return err
		}
	}

	p.templatesMu.Lock()
	for name, grants := range sealed {
		p.grants[name] = grants
		p.builtTemplates[name] = b.key
	}
	p.templatesMu.Unlock()

	for _, database := range b.databases {
		database.release()
	}

	return nil
}

// dropBuilt drops every database of a failed build and ends its charges; it
// returns what could not be dropped, to add to the build's failure.
func (p *Provider) dropBuilt(b *Build) string {
	ctx := context.WithoutCancel(b.ctx)

	var left []string

	for _, database := range b.databases {
		quoted := pgx.Identifier{database.name}.Sanitize()

		_, err := p.admin.Exec(ctx, "ALTER DATABASE "+quoted+" WITH IS_TEMPLATE false")
		if err == nil {
			_, err = p.admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)")
		}

		if err != nil {
			left = append(left, fmt.Sprintf("dropping %s: %v", database.name, err))

			continue
		}

		database.release()
	}

	if len(left) == 0 {
		return ""
	}

	return "\n" + strings.Join(left, "\n")
}

// CloneOf creates a copy of a sealed built template for t and drops it at
// cleanup, charged to t's lane as a Clone is. A lane holds either copies of
// built templates or pools on the shared database, never both.
func CloneOf(t *testing.T, template string) *Database {
	t.Helper()

	provider := active.Load()
	if provider == nil {
		t.Fatal(noProviderMessage)
	}

	if known, ok := provider.builtTemplate(template); !ok {
		provider.lanes.refuse(t, fmt.Sprintf("pgtest: %s is not a sealed built template of this binary; "+
			"the templates Built has sealed: %s", template, known))

		return nil
	}

	return copyTemplate(t, template, useBuilt)
}

// builtTemplate reports whether name is a sealed built template, and lists
// the sealed ones when it is not.
func (p *Provider) builtTemplate(name string) (string, bool) {
	p.templatesMu.Lock()
	defer p.templatesMu.Unlock()

	if _, ok := p.builtTemplates[name]; ok {
		return "", true
	}

	known := make([]string, 0, len(p.builtTemplates))
	for template, key := range p.builtTemplates {
		known = append(known, template+" ("+key+")")
	}

	if len(known) == 0 {
		return "none", false
	}

	slices.Sort(known)

	return strings.Join(known, ", "), false
}

// clone creates a database of the build from the migrated template, with
// the template's access list and its owner's connection, charged to the
// build lane until the build ends.
func (b *Build) clone() *Database {
	p := b.provider
	need := amounts{databases: 1, connections: ownerConnections}

	release, refusal := p.lanes.takeBuild(b.key, need)
	if refusal != "" {
		b.refuse(refusal)
	}

	name := builtPrefix + strconv.FormatInt(p.builtCount.Add(1), 10)

	_, err := p.admin.Exec(b.ctx, createCopySQL(name, templateName))
	if err != nil {
		release()
		b.refuse(fmt.Sprintf("pgtest: creating %s for the build of %s: %v", name, b.key, err))
	}

	b.mu.Lock()
	b.databases = append(b.databases, &builtDatabase{name: name, release: release})
	b.mu.Unlock()

	return p.openCopy(b, name, templateName)
}

// holdBuild counts conns more connections of the build on the build lane and
// on its database, raising the database's CONNECTION LIMIT before any of them
// opens. It returns the release; it ends the calling goroutine if refused.
func (d *Database) holdBuild(b *Build, conns int32) func() {
	if d.build != b {
		b.refuse(fmt.Sprintf("pgtest: the build of %s asks for a connection to %s, which it did not create; "+
			"a build connects only to its own databases", b.key, d.Name))
	}

	release, refusal := b.provider.lanes.takeBuild(b.key, amounts{databases: 0, connections: int(conns)})
	if refusal != "" {
		b.refuse(refusal)
	}

	err := d.connections.reserve(b.ctx, conns)
	if err != nil {
		release()
		b.refuse(fmt.Sprintf("pgtest: %v", err))
	}

	return func() {
		d.connections.release(conns)
		release()
	}
}

// runDirectory is the provider's directory for the files of its builds,
// made on first use in the system's temporary directory and removed when the
// provider stops.
func (p *Provider) runDirectory() (string, error) {
	p.runMu.Lock()
	defer p.runMu.Unlock()

	if p.runDir != "" {
		return p.runDir, nil
	}

	base := os.TempDir()
	if !filepath.IsAbs(base) {
		return "", werr.Wrapf(errRelativeTemp, "%s", base)
	}

	//nolint:forbidigo // the test harness's run directory in the system's temporary directory, not a container's filesystem.
	directory, err := os.MkdirTemp(base, "pgtest-")
	if err != nil {
		return "", werr.Wrapf(err, "pgtest: making the run directory")
	}

	p.runDir = directory

	return directory, nil
}

// refuseSetup fails setup, a Setup that is neither a test nor a build.
func refuseSetup(setup Setup, method string) {
	setup.Helper()
	setup.Errorf("pgtest: %s takes a *testing.T or a *pgtest.Build, not a %T", method, setup)
	setup.FailNow()
}
