// Command enums is the program behind `mise run lint:enums`: a closed set of values
// in the domain is a generated enum, not a hand-rolled one.
//
// In every production package under internal/domain it reports a defined type that
// is declared by hand and is
//
//   - an integer type with two or more constants declared with iota, whose zero
//     member is a real state; or
//   - a string type with two or more constants of that type and no `ENUM(` comment
//     on the type, so the set is written out by hand and nothing generates its
//     String, Parse and validation surface.
//
// Generated files are not read for declarations, and a type with an `ENUM(` comment
// owns the constants its generator writes.
//
// An integer that is itself the external identity of a value (a protocol number, a
// protobuf mirror) is the one exemption, and it says so on the type with a reason:
//
//	//lint:wire-enum protobuf mirror: Unspecified is never a valid state
//
// A bare marker is still a finding. A module with no domain directory has nothing
// to check and passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	defaultDomain   = "internal/domain"
	wireMarker      = "lint:wire-enum"
	enumMarker      = "ENUM("
	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
	minMembers      = 2
)

// declaration is a type the program may report: where it is written and what it
// says about itself.
type declaration struct {
	position token.Position
	enum     bool
	wire     bool
	bareWire bool
}

// members counts the constants of one defined type by how they were declared.
type members struct {
	iota   int
	values int
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns the
// exit code: 0 when every closed set is generated, 1 when one is not, 2 when the
// packages could not be loaded. env, when set, is the environment the loader runs
// under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("enums", flag.ContinueOnError)
	flags.SetOutput(stderr)

	domain := flags.String("domain", defaultDomain, "module-relative directory holding the domain packages")
	dir := flags.String("dir", "", "directory to load from (default: the current one)")

	err := flags.Parse(args)
	if err != nil {
		return exitError
	}

	patterns := flags.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	pkgs, err := load(*dir, env, patterns, stderr)
	if err != nil {
		return exitError
	}

	declared := map[string]declaration{}
	counted := map[string]*members{}
	found := false

	for _, pkg := range pkgs {
		if !strings.HasPrefix(relative(pkg), *domain+"/") {
			continue
		}

		found = true

		collect(pkg, declared, counted)
	}

	if !found {
		_, _ = fmt.Fprintf(stdout, "enums OK: the module has no %s — nothing to check\n", *domain)

		return exitOK
	}

	findings := report(declared, counted)
	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "enums OK: every closed set in the domain is a generated enum")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "closed sets written by hand (generate the enum):")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

var errLoad = errors.New("packages did not load")

// load type-checks the packages, printing every load error. Imports come from
// export data, so only the module's own packages are checked from source.
func load(dir string, env, patterns []string, stderr io.Writer) ([]*packages.Package, error) {
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedModule,
		Dir:        dir,
		Env:        env,
		Tests:      false,
		Context:    context.Background(),
		Logf:       nil,
		BuildFlags: nil,
		Fset:       nil,
		ParseFile:  nil,
		Overlay:    nil,
	}, patterns...)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "enums: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "enums: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// relative returns the package's import path with the module path removed.
func relative(pkg *packages.Package) string {
	if pkg.Module == nil {
		return pkg.PkgPath
	}

	return strings.TrimPrefix(pkg.PkgPath, pkg.Module.Path+"/")
}

// collect reads one package: the hand-written type declarations it makes and the
// constants of every defined type it declares, generated files included, since a
// generator writes a type's members there.
func collect(pkg *packages.Package, declared map[string]declaration, counted map[string]*members) {
	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		if !isGenerated(file) {
			collectTypes(pkg, file, declared)
		}

		collectConstants(pkg, file, counted)
	}
}

// collectTypes records the defined types a hand-written file declares.
func collectTypes(pkg *packages.Package, file *ast.File, declared map[string]declaration) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}

		for _, spec := range gen.Specs {
			typeSpec, isType := spec.(*ast.TypeSpec)
			if !isType || typeSpec.Assign.IsValid() {
				continue
			}

			notes := notesOf(gen.Doc, typeSpec.Doc, typeSpec.Comment)
			declared[pkg.PkgPath+"."+typeSpec.Name.Name] = declaration{
				position: pkg.Fset.Position(typeSpec.Pos()),
				enum:     notes.enum,
				wire:     notes.wire,
				bareWire: notes.bareWire,
			}
		}
	}
}

// notes is what the comments of one type declaration say about it.
type notes struct {
	enum     bool
	wire     bool
	bareWire bool
}

// notesOf reads the comment groups of a type declaration for the generator's
// ENUM( marker and the wire-identity exemption.
func notesOf(groups ...*ast.CommentGroup) notes {
	var found notes

	for _, group := range groups {
		if group == nil {
			continue
		}

		for _, comment := range group.List {
			found = found.read(comment.Text)
		}
	}

	return found
}

// read adds what one comment says.
func (n notes) read(text string) notes {
	if strings.Contains(text, enumMarker) {
		n.enum = true
	}

	_, reason, marked := strings.Cut(text, wireMarker)

	switch {
	case !marked:
	case strings.TrimSpace(reason) == "":
		n.bareWire = true
	default:
		n.wire = true
	}

	return n
}

// constant is one name a const block declares and whether its value is written with
// iota, directly or by repeating the spec before it.
type constant struct {
	name *ast.Ident
	iota bool
}

// collectConstants counts, per defined type, the constants of an integer type
// declared with iota and the constants of a string type.
func collectConstants(pkg *packages.Package, file *ast.File, counted map[string]*members) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}

		for _, entry := range constantsOf(gen) {
			tally(pkg, entry, counted)
		}
	}
}

// constantsOf lists the names of one const block. A spec without values repeats the
// previous one, iota included.
func constantsOf(gen *ast.GenDecl) []constant {
	var entries []constant

	withIota := false

	for _, spec := range gen.Specs {
		valueSpec, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}

		if len(valueSpec.Values) > 0 {
			withIota = mentionsIota(valueSpec.Values)
		}

		for _, name := range valueSpec.Names {
			entries = append(entries, constant{name: name, iota: withIota})
		}
	}

	return entries
}

// tally adds one constant to its type's count.
func tally(pkg *packages.Package, entry constant, counted map[string]*members) {
	object, ok := pkg.TypesInfo.Defs[entry.name].(*types.Const)
	if !ok {
		return
	}

	named, ok := types.Unalias(object.Type()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return
	}

	basic, ok := named.Underlying().(*types.Basic)
	if !ok {
		return
	}

	key := named.Obj().Pkg().Path() + "." + named.Obj().Name()

	if counted[key] == nil {
		counted[key] = &members{iota: 0, values: 0}
	}

	if basic.Info()&types.IsString != 0 {
		counted[key].values++
	}

	if entry.iota && basic.Info()&types.IsInteger != 0 {
		counted[key].iota++
	}
}

// mentionsIota reports whether any expression names the predeclared iota.
func mentionsIota(values []ast.Expr) bool {
	found := false

	for _, value := range values {
		ast.Inspect(value, func(node ast.Node) bool {
			ident, ok := node.(*ast.Ident)
			if ok && ident.Name == "iota" {
				found = true
			}

			return !found
		})
	}

	return found
}

// report returns one finding per hand-written closed set.
func report(declared map[string]declaration, counted map[string]*members) []string {
	var findings []string

	for key, tally := range counted {
		decl, ok := declared[key]
		if !ok {
			continue
		}

		finding := judge(key, decl, tally)
		if finding != "" {
			findings = append(findings, fmt.Sprintf("%s:%d: %s", decl.position.Filename, decl.position.Line, finding))
		}
	}

	return findings
}

// judge returns what is wrong with one declared type, or nothing.
func judge(key string, decl declaration, tally *members) string {
	switch {
	case decl.bareWire:
		return fmt.Sprintf("%s: %s needs a reason", key, wireMarker)
	case decl.wire:
		return ""
	case tally.iota >= minMembers:
		return fmt.Sprintf("%s has %d constants declared with iota; its zero member is a real state", key, tally.iota)
	case tally.values >= minMembers && !decl.enum:
		return fmt.Sprintf("%s has %d constants and no ENUM( comment", key, tally.values)
	default:
		return ""
	}
}

// isGenerated reports whether file carries the standard generated-code header.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, generatedPrefix) && strings.HasSuffix(comment.Text, generatedSuffix) {
				return true
			}
		}
	}

	return false
}
