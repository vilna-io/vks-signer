// Command persistence is the program behind `mise run lint:persistence`: the
// persistence layer's eight conventions that a linter cannot say, each a check with
// a number.
//
//	N1  an exported struct of the root package of internal/infrastructure/postgres ends
//	    in Repo, Store, Manager, Database, Factory, Handle, Transactions, Option(s), Budget,
//	    Observer or Session
//	N2  no ambient-unit getter, no default context manager and no pgxpool outside a
//	    function that returns the Handle, a `// Session:` type or a Trace callback, and no
//	    Provide function that takes a pool
//	N3  an adapter builds an errorz value only for a storage tag, in a method marked
//	    //lint:absent-is-error <reason>, or in an `// Admission:` type
//	N4  a locking query runs on TxClient(ctx) or a tenant handle's Client(ctx), and never
//	    inside the adapter's own Do
//	N5  configs/sqlc.yaml overrides are the canonical set plus declared column entries
//	N6  a pgtype carrier or uuid.NullUUID literal is written only in encode/, decode/,
//	    jsonb/ and pgconv, and a txmanager.Handle literal
//	    is not written in production code at all
//	N7  migrations: names, named CHECKs and no domain DEFAULT above the recorded
//	    high-water sequence, lock and statement timeouts at the top of every file, and a
//	    destructive down that refuses or says why it is safe
//	N8  a fixed statement is never a string literal in an adapter file
//
// The Go checks read syntax and import paths, not types: they cost no build and
// run on a tree that does not compile. They do not follow aliases of an alias,
// reflection or vendored code. A finding is a position and a sentence; a check
// with nothing to read (no sql directory, no sqlc config) passes.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	persistenceRoot = "internal/infrastructure/postgres"
	outboxRoot      = "internal/infrastructure/outbox"
	sqlcConfigPath  = "configs/sqlc.yaml"
	migrationsRoot  = "database/postgres/migrations"
	highWaterPath   = "database/postgres/migrations-high-water"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run checks the repository named by -dir (the current directory by default) and
// returns the exit code: 0 when every check passes, 1 on findings, 2 when a file
// could not be read or parsed.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("persistence", flag.ContinueOnError)
	flags.SetOutput(stderr)

	dir := flags.String("dir", ".", "repository root")

	err := flags.Parse(args)
	if err != nil {
		return exitError
	}

	findings, err := checkRepository(*dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "persistence: %v\n", err)

		return exitError
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(
			stdout,
			"persistence OK: the adapter, its sqlc configuration and its migrations hold the conventions",
		)

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "persistence conventions broken:")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

var errUnreadable = errors.New("unreadable")

// checkRepository runs N1–N8 over the repository rooted at root.
func checkRepository(root string) ([]string, error) {
	persistence, err := loadTree(root, persistenceRoot)
	if err != nil {
		return nil, err
	}

	outbox, err := loadTree(root, outboxRoot)
	if err != nil {
		return nil, err
	}

	locks, err := readLockQueries(root)
	if err != nil {
		return nil, err
	}

	var findings []string

	findings = append(findings, checkTypeNames(persistence)...)
	findings = append(findings, checkAmbientAccess(append(slices.Clone(persistence), outbox...))...)
	findings = append(findings, checkErrorzCodes(persistence)...)
	findings = append(findings, checkLockClients(persistence, locks)...)
	findings = append(findings, checkCarrierLiterals(persistence)...)
	findings = append(findings, checkHandleLiterals(append(slices.Clone(persistence), outbox...))...)
	findings = append(findings, checkInlineStatements(persistence)...)

	sqlcFindings, err := checkSqlcConfig(root)
	if err != nil {
		return nil, err
	}

	migrationFindings, err := checkMigrations(root)
	if err != nil {
		return nil, err
	}

	findings = append(findings, sqlcFindings...)
	findings = append(findings, migrationFindings...)

	return findings, nil
}
