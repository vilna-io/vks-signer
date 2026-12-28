package transactionservice_test

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations")

// capturedLog is everything this suite's code under test wrote to the global
// logger, guarded because the tests run in parallel.
//
// It is installed for the WHOLE binary rather than swapped inside one test,
// and that is what makes it race-free AND makes the assertion stronger: what
// a test reads is not only its own line but every line any test produced, so
// "a payload canary never reaches the log" is a statement about the package
// rather than about one call.
type capturedLog struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (c *capturedLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buffer.Write(p)
}

func (c *capturedLog) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buffer.String()
}

// contains reports whether anything the suite logged carries needle.
func (c *capturedLog) contains(needle string) bool {
	return strings.Contains(c.String(), needle)
}

var logged = &capturedLog{mu: sync.Mutex{}, buffer: bytes.Buffer{}}

// goleak is one package-level concern this suite keeps: every announcing
// test reaches the describe step, whose goroutines must not outlive the run.
// The chain families the tests serve travel as a chain.Set value
// (view_test.go's viewSet) handed to each constructor, so there is
// nothing left to register before the tests start.
//
// The log destination is the other: the ingress refusal writes a line, and
// what may appear in it is a property this suite asserts.
func TestMain(m *testing.M) {
	log.Logger = zerolog.New(logged).Level(zerolog.DebugLevel)

	testinfra.Main(m, testinfra.Start(postgresServer))
}
