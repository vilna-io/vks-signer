// Command decrypt is the program behind `mise run lint:decrypt`: the calls that
// decrypt a share backup, open a restore part or assemble key material out of
// one are made from one file each, and nothing else can reach them.
//
// It loads the module's non-test files with their types, once with the
// default build tags and once for every other build tag the module's own
// production files name, and reports
//
//   - every reference, a call or a method value, to a guarded object outside
//     the one file the table below allows it in, every one in that file that
//     is not the function operand of a call (a method value or a method
//     expression, which could be stored and called from anywhere), and
//     every reference after the first inside that file;
//   - every reference to a function of the MPC binding
//     (github.com/coinbase/cb-mpc-go/pkg/mpc) whose name contains Decrypt,
//     Aggregate or Attach outside the adapter's restore file, so that a
//     variant the table does not name is guarded too;
//   - every interface other than the transfer service's two ports whose
//     method set holds a guarded method or a method of the same name and an
//     identical signature: declared, written as a literal, embedded, used as
//     a constraint, named as an instance of a generic interface, asserted to
//     or named in a type switch case, the two ports
//     included as the target of an assertion or a case; and every call
//     through such an interface. Go interfaces are structural, so a value
//     kept behind any port, or as `any`, could otherwise be asserted to a
//     method set that reaches a guarded method under a name no table holds;
//   - every conversion to an interface, implicit or explicit, of a value
//     whose method set (of its type or of a pointer to it, promoted methods
//     included) holds a guarded method, when the interface's method set
//     holds a method of that name; and every type argument of that kind for
//     a type parameter whose constraint holds one.
//
// Two places may convert: the bodies of the providers of the signer
// process's composition root that hand the adapter and the custodian to the
// transfer service as its ports, and the test-support package that composes
// the live service for tests. The other rules apply to both.
//
// Objects are matched by package path, receiver type and name as go/types
// resolves them, so an import alias, a method value or a method expression is
// a reference like a call. The table must name what the tree holds: an
// object of the table that neither the module nor its imports declare is a
// finding, and so is one the product names itself (every object but those
// reached through another guarded one) that its file does not reference, so
// a renamed or removed object fails the check instead of dropping out of it.
// A signature is matched only once the guarded method it comes from exists.
//
// What it does not see, so that nobody reads a clean run as a proof: calls
// made through reflection (reflect.Value.MethodByName and the like), symbols
// reached with //go:linkname or through cgo, files that build only for
// another operating system or architecture than the one it runs on, files
// that build only without cgo or only under another compiler than gc, build
// tags that no production file of the module names, and combinations of
// build tags (each tag is loaded on its own), and a function declared in an
// allowed file that hands the guarded call's result, or a closure over the
// call, to another package: the one direct call stays in its file while what
// it returns leaves it. Nor does it guard the master key's own unsealing:
// keyprotector.Open and (*keyprotector.Protector).Unseal under a
// secret.RecoveryKeyAAD a caller builds itself open a recovery private key
// without naming any object of the table. Unseal is the one primitive
// behind every key the node seals under its master key and is called for
// each of them, so it does not fit the one-file, one-call rule; keeping it
// inside internal/infrastructure/keyprotector is left to code review. Test
// files are not read.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	module         = "github.com/vilna-io/vks-signer"
	bindingPackage = "github.com/coinbase/cb-mpc-go/pkg/mpc"
	coreArtifacts  = "github.com/vilna-io/vks-core/artifacts"
	coreEnvelope   = "github.com/vilna-io/vks-core/envelope"

	cbmpcPackage    = module + "/internal/infrastructure/cbmpc"
	custodyPackage  = module + "/internal/infrastructure/keyprotector"
	transferPackage = module + "/internal/app/transferservice"
	signerEntry     = module + "/internal/entrypoints/signer"
	testWorld       = module + "/internal/testutil/transfertest"

	libraryPort = "Library"
	custodyPort = "Custody"

	adapterRestoreFile = "internal/infrastructure/cbmpc/restore.go"
	custodyRestoreFile = "internal/infrastructure/keyprotector/restore.go"
	issuerFile         = "internal/app/transferservice/issue.go"
	restorerFile       = "internal/app/transferservice/restore.go"
)

// object names a function or a method: its package's import path, the name
// of its receiver's type (empty for a function; a pointer receiver is named
// by its element) and its own name.
type object struct {
	pkg  string
	recv string
	name string
}

func (o object) String() string {
	if o.recv == "" {
		return o.pkg + "." + o.name
	}

	return "(" + o.pkg + "." + o.recv + ")." + o.name
}

// The guarded objects that are reached through others: the core's opening
// of a restore part reaches the envelope's, and every port method reaches
// the adapter's or the custodian's method behind it.
//
//nolint:gochecknoglobals // fixed names of the lookup tables below, not mutable state
var (
	envelopeOpenPart = object{pkg: coreEnvelope, recv: "", name: "OpenRestorePart"}
	corePartOpen     = object{pkg: coreArtifacts, recv: "ShareRestorePart", name: "Open"}

	backendDecryptPart = object{pkg: cbmpcPackage, recv: "Backend", name: "DecryptRestorePart"}
	portDecryptPart    = object{pkg: transferPackage, recv: libraryPort, name: backendDecryptPart.name}
	custodianOpenKey   = object{pkg: custodyPackage, recv: "RestoreCustodian", name: "OpenRecoveryKey"}
	portOpenKey        = object{pkg: transferPackage, recv: custodyPort, name: custodianOpenKey.name}
	backendRestore     = object{pkg: cbmpcPackage, recv: backendDecryptPart.recv, name: "RestoreShare"}
	portRestore        = object{pkg: transferPackage, recv: libraryPort, name: backendRestore.name}
	custodianOpenParts = object{pkg: custodyPackage, recv: custodianOpenKey.recv, name: "OpenRestoreParts"}
	portOpenParts      = object{pkg: transferPackage, recv: custodyPort, name: custodianOpenParts.name}
)

// guarded maps every guarded object to the one module-relative file that may
// reference it, once.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var guarded = map[object]string{
	{pkg: bindingPackage, recv: "", name: "PVEACPartyDecryptRow"}:       adapterRestoreFile,
	{pkg: bindingPackage, recv: "", name: "PVEACAggregateToRestoreRow"}: adapterRestoreFile,
	{pkg: bindingPackage, recv: "", name: "ECDSAMPAttachPrivateScalar"}: adapterRestoreFile,

	envelopeOpenPart: custodyRestoreFile,
	corePartOpen:     custodyRestoreFile,
	{pkg: custodyPackage, recv: "RecoveryCustodian", name: "Open"}: custodyRestoreFile,

	backendDecryptPart: issuerFile,
	portDecryptPart:    issuerFile,
	custodianOpenKey:   issuerFile,
	portOpenKey:        issuerFile,
	backendRestore:     restorerFile,
	portRestore:        restorerFile,
	custodianOpenParts: restorerFile,
	portOpenParts:      restorerFile,
}

// reachedThrough maps every guarded object the product never names itself to
// the guarded object it is reached through: a method behind one of the
// transfer service's ports is called through the port's method, and the
// envelope's opening of a restore part by the core's
// ShareRestorePart.Open. Every other guarded object must be referenced in
// its file, so that one renamed or removed fails the check instead of
// dropping out of it.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var reachedThrough = map[object]object{
	envelopeOpenPart:   corePartOpen,
	backendDecryptPart: portDecryptPart,
	custodianOpenKey:   portOpenKey,
	backendRestore:     portRestore,
	custodianOpenParts: portOpenParts,
}

// providers are the functions whose bodies may convert a guarded value to
// an interface: they hand the adapter and the custodian to the transfer
// service as its ports, in the signer process's composition root, where the
// application layer's ports meet the infrastructure.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var providers = []object{
	{pkg: signerEntry, recv: "", name: "ProvideTransferLibrary"},
	{pkg: signerEntry, recv: "", name: "ProvideTransferCustody"},
}

// ports are the transfer service's interfaces whose declarations hold
// guarded methods.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var ports = []string{libraryPort, custodyPort}

// bindingWords mark a function of the binding that decrypts or assembles key
// material.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var bindingWords = []string{"Decrypt", "Aggregate", "Attach"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns
// the exit code: 0 when nothing reaches a guarded object, 1 when something
// does, 2 when the packages could not be loaded. env, when set, is the
// environment the loader runs under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	flags.SetOutput(stderr)

	dir := flags.String("dir", "", "directory to load from (default: the current one)")

	err := flags.Parse(args)
	if err != nil {
		return exitError
	}

	patterns := flags.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	root := *dir
	if root == "" {
		root = "."
	}

	tags, err := buildTags(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "decrypt: reading build tags: %v\n", err)

		return exitError
	}

	passes := [][]string{nil}
	for _, tag := range tags {
		passes = append(passes, []string{"-tags=" + tag})
	}

	all := newChecker()

	for _, flags := range passes {
		pkgs, loadErr := load(*dir, env, patterns, flags, stderr)
		if loadErr != nil {
			return exitError
		}

		all.scan(pkgs)
	}

	return report(all.result(), stdout, stderr)
}

// checker gathers the findings of every pass. A file loaded by several passes
// is read by each of them, so findings are kept once and references are kept
// once per position.
type checker struct {
	findings map[string]bool
	refs     map[object]map[string]reference
	// declared holds the guarded objects some pass found declared.
	declared map[object]bool
	// moduleDir is the directory of the module the passes loaded, which
	// the findings about the table name their files under.
	moduleDir string
}

func newChecker() *checker {
	return &checker{
		findings: map[string]bool{}, refs: map[object]map[string]reference{}, declared: map[object]bool{},
		moduleDir: "",
	}
}

func (c *checker) add(findings []string) {
	for _, finding := range findings {
		c.findings[finding] = true
	}
}

// scan reads the production files of one pass's packages.
func (c *checker) scan(pkgs []*packages.Package) {
	signatures := guardedSignatures(pkgs)
	c.markDeclared(pkgs)

	for _, pkg := range pkgs {
		if c.moduleDir == "" && pkg.Module != nil {
			c.moduleDir = pkg.Module.Dir
		}

		for index, file := range pkg.Syntax {
			name := pkg.CompiledGoFiles[index]
			if strings.HasSuffix(name, "_test.go") {
				continue
			}

			unit := source{pkg: pkg, file: file, rel: relative(pkg, name), signatures: signatures}
			c.add(unit.references(c.refs))
			c.add(unit.methodSets())
			c.add(unit.conversions())
		}
	}
}

// result is every finding, the misplaced references included.
func (c *checker) result() []string {
	c.add(misplaced(c.refs))
	c.add(stale(c.declared, c.refs, c.moduleDir))

	findings := make([]string, 0, len(c.findings))
	for finding := range c.findings {
		findings = append(findings, finding)
	}

	return findings
}

// report prints the findings and returns the exit code they make.
func report(findings []string, stdout, stderr io.Writer) int {
	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "decrypt OK: every decrypting call is made from its one file")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "decrypting calls reached from outside their one file:")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

var errLoad = errors.New("packages did not load")

// load type-checks the packages under the build flags, printing every load
// error.
func load(dir string, env, patterns, buildFlags []string, stderr io.Writer) ([]*packages.Package, error) {
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedModule,
		Dir:        dir,
		Env:        env,
		Tests:      false,
		Context:    context.Background(),
		Logf:       nil,
		BuildFlags: buildFlags,
		Fset:       nil,
		ParseFile:  nil,
		Overlay:    nil,
	}, patterns...)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "decrypt: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "decrypt: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// relative returns filename relative to the package's module, with slashes.
func relative(pkg *packages.Package, filename string) string {
	if pkg.Module == nil {
		return filepath.ToSlash(filename)
	}

	rel, err := filepath.Rel(pkg.Module.Dir, filename)
	if err != nil {
		return filepath.ToSlash(filename)
	}

	return filepath.ToSlash(rel)
}
