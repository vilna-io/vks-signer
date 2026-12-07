package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the leak barrier the sibling lint:goleak checks every package for.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// The fixture domain: an entity (with the receipt of its command), a fact and a
// value object, each saying its kind the way the real domain does, and a null
// package standing in for github.com/gokern/null (the program takes its path as a
// flag, because a fixture module cannot fetch the real one).
const (
	invoiceDoc = `// Package invoice holds the invoice.
//
// Kind: entity.
package invoice

import "time"

type Invoice struct{ Amount int64 }

func NewInvoice(amount int64) (*Invoice, error) { return &Invoice{Amount: amount}, nil }

type Status string

// Key has a pointer-receiver command and no constructor of its own; RawKey wraps it.
type Key struct{ Revoked bool }

func (k *Key) Revoke() { k.Revoked = true }

type RawKey struct{ Inner Key }

func NewRawKey() RawKey { return RawKey{} }

type Pid struct{ Raw string }

// Line has no constructor of its own: it is a value of the package, like Status.
type Line struct{ Qty int }

// Principal is immutable: it has a constructor and value receivers only.
type Principal struct{ Name string }

func NewPrincipal(name string) Principal { return Principal{Name: name} }

func (p Principal) Display() string { return p.Name }

// Parcel is built by a bare New whose first result is the type.
type Parcel struct{ Weight int }

func New() *Parcel { return &Parcel{} }

type StateChange struct {
	From, To string
	At       time.Time
}

func (i *Invoice) Pay() (StateChange, error) { return StateChange{}, nil }

func (i *Invoice) Cancel() (StateChange, error) { return StateChange{}, nil }
`

	balanceDoc = `// Package balance holds a reading.
//
// Kind: fact.
package balance

type Reading struct{ Owed int64 }
`

	moneyDoc = `// Package money holds an amount.
//
// Kind: value object.
package money

type Amount int64
`

	undeclaredDoc = `// Package loose says nothing about itself.
package loose

type Thing struct{ N int }
`

	nullSource = `package null

type Null[T any] struct {
	Val   T
	Valid bool
}
`

	otherChange = `package other

type StateChange struct{ From, To string }

func Make() (StateChange, error) { return StateChange{}, nil }
`
)

func write(t *testing.T, root, name, source string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(name))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))
}

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	write(t, root, "go.mod", "module fixture\n\ngo 1.26\n")
	write(t, root, "internal/domain/invoice/doc.go", invoiceDoc)
	write(t, root, "internal/domain/balance/doc.go", balanceDoc)
	write(t, root, "internal/domain/money/doc.go", moneyDoc)
	write(t, root, "internal/domain/loose/doc.go", undeclaredDoc)
	write(t, root, "null/null.go", nullSource)
	write(t, root, "other/other.go", otherChange)

	for name, source := range files {
		write(t, root, name, source)
	}

	return root
}

func runOn(
	t *testing.T,
	root string,
) (int, string, string) { //nolint:revive // three results of two kinds read clearly at the call
	t.Helper()

	var out, errs bytes.Buffer

	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "CGO_ENABLED=0")
	code := run([]string{"-dir", root, "-null", "fixture/null", "./..."}, &out, &errs, env)

	return code, out.String(), errs.String()
}

type testCase struct {
	name   string
	file   string
	source string
	want   int
}

func runCases(t *testing.T, cases []testCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{tc.file: tc.source}
			if strings.HasSuffix(tc.file, "_test.go") {
				files[filepath.ToSlash(filepath.Join(filepath.Dir(tc.file), "b.go"))] = "package a\n"
			}

			code, _, stderr := runOn(t, fixture(t, files))
			if tc.want == 0 {
				require.Equal(t, exitOK, code, stderr)

				return
			}

			require.Equal(t, exitFindings, code, stderr)
			require.Equal(t, tc.want, strings.Count(stderr, "\n  "), stderr)
		})
	}
}

// ---------------------------------------------------------------------------
// (a) an entity leaves the app
// ---------------------------------------------------------------------------

func TestEntityReturns(t *testing.T) {
	t.Parallel()

	const header = "package a\n\nimport (\n\t\"fixture/internal/domain/balance\"\n\t\"fixture/internal/domain/invoice\"\n" +
		"\t\"fixture/internal/domain/loose\"\n\t\"fixture/internal/domain/money\"\n\t\"fixture/null\"\n)\n\n" +
		"var _ = balance.Reading{}\nvar _ = invoice.Invoice{}\nvar _ = loose.Thing{}\nvar _ money.Amount\nvar _ null.Null[int]\n\n" +
		"type Service struct{}\n\n"

	runCases(t, []testCase{
		{
			"a pointer to an entity",
			"internal/app/a/a.go",
			header + "func (s *Service) Get() (*invoice.Invoice, error) { return nil, nil }\n",
			1,
		},
		{
			"an entity by value",
			"internal/app/a/a.go",
			header + "func (s Service) Get() invoice.Invoice { return invoice.Invoice{} }\n",
			1,
		},
		{
			"a slice of entities",
			"internal/app/a/a.go",
			header + "func (s *Service) List() ([]*invoice.Invoice, error) { return nil, nil }\n",
			1,
		},
		{
			"a map of entities",
			"internal/app/a/a.go",
			header + "func (s *Service) ByID() map[int64]*invoice.Invoice { return nil }\n",
			1,
		},
		{
			"an array of entities",
			"internal/app/a/a.go",
			header + "func (s *Service) Pair() [2]invoice.Invoice { return [2]invoice.Invoice{} }\n",
			1,
		},
		{
			"a channel of entities",
			"internal/app/a/a.go",
			header + "func (s *Service) Watch() <-chan invoice.Invoice { return nil }\n",
			1,
		},
		{
			"an entity as a type argument",
			"internal/app/a/a.go",
			header + "func (s *Service) Find() null.Null[invoice.Invoice] { return null.Null[invoice.Invoice]{} }\n",
			1,
		},
		{
			"an entity among several results",
			"internal/app/a/a.go",
			header + "func (s *Service) Both() (int, *invoice.Invoice, error) { return 0, nil, nil }\n",
			1,
		},
		{
			"one finding per method however many results name an entity",
			"internal/app/a/a.go",
			header + "func (s *Service) Both() (*invoice.Invoice, *invoice.Invoice) { return nil, nil }\n",
			1,
		},
		{
			"a nested package of the app",
			"internal/app/a/sub/a.go",
			strings.Replace(
				header,
				"package a",
				"package sub",
				1,
			) + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			1,
		},
		{
			"an immutable struct with a constructor and value receivers (a principal)",
			"internal/app/a/a.go",
			header + "func (s *Service) Who() invoice.Principal { return invoice.NewPrincipal(\"x\") }\n",
			0,
		},
		{
			"a value type of an entity package (a string type)",
			"internal/app/a/a.go",
			header + "func (s *Service) Status() invoice.Status { return \"\" }\n",
			0,
		},
		{
			"a struct value type of an entity package (no constructor, no pointer receiver)",
			"internal/app/a/a.go",
			header + "func (s *Service) Change() invoice.StateChange { return invoice.StateChange{} }\n",
			0,
		},
		{
			"a line of an entity package",
			"internal/app/a/a.go",
			header + "func (s *Service) Lines() []invoice.Line { return nil }\n",
			0,
		},
		{
			"a constructor alone does not make an entity",
			"internal/app/a/a.go",
			header + "func (s *Service) Parcel() *invoice.Parcel { return nil }\n",
			0,
		},
		{
			"an entity with a pointer-receiver command and no constructor of its own",
			"internal/app/a/a.go",
			header + "func (s *Service) Key() invoice.Key { return invoice.Key{} }\n",
			1,
		},
		{
			"a wrapper built through a constructor, without pointer receivers, is a value",
			"internal/app/a/a.go",
			header + "func (s *Service) Raw() invoice.RawKey { return invoice.NewRawKey() }\n",
			0,
		},
		{
			"a fact may cross",
			"internal/app/a/a.go",
			header + "func (s *Service) Read() balance.Reading { return balance.Reading{} }\n",
			0,
		},
		{
			"a value object may cross",
			"internal/app/a/a.go",
			header + "func (s *Service) Amount() money.Amount { return 0 }\n",
			0,
		},
		{
			"a package that declares no kind is not an entity",
			"internal/app/a/a.go",
			header + "func (s *Service) Thing() loose.Thing { return loose.Thing{} }\n",
			0,
		},
		{"primitives", "internal/app/a/a.go", header + "func (s *Service) Count() (int, error) { return 0, nil }\n", 0},
		{
			"a response type of the app",
			"internal/app/a/a.go",
			header + "type Resp struct{ Item *invoice.Invoice }\n\nfunc (s *Service) Find() (Resp, error) { return Resp{}, nil }\n",
			0,
		},
		{
			"an unexported method",
			"internal/app/a/a.go",
			header + "func (s *Service) find() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"an exported method of an unexported type",
			"internal/app/a/a.go",
			header + "type mapper struct{}\n\nfunc (mapper) ToDomain() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a function with no receiver",
			"internal/app/a/a.go",
			header + "func Build() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a port is an interface, not a method",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tInsert() *invoice.Invoice\n}\n",
			0,
		},
		{
			"the Refs container's accessors",
			"internal/app/a/a.go",
			header + "type Refs struct{}\n\nfunc (Refs) Invoice() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a worker-facing surface by its type comment",
			"internal/app/a/a.go",
			header + "// Ceremonies is what the worker calls.\n//\n// Kind: worker-facing surface.\ntype Ceremonies struct{}\n\n" +
				"func (Ceremonies) Next() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a worker-facing surface declared in a grouped type block",
			"internal/app/a/a.go",
			header + "type (\n\t// Admissions is what the worker calls.\n\t//\n\t// Kind: worker-facing surface.\n\tAdmissions struct{}\n)\n\n" +
				"func (Admissions) Next() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a collaborator package by its package comment",
			"internal/app/a/a.go",
			"// Package a is reached by sibling services.\n//\n// Kind: collaborator.\n" + header + "func (s *Service) Next() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a protocol leaf package by its package comment",
			"internal/app/a/a.go",
			"// Package a is reached by sibling services.\n//\n// Kind: protocol leaf.\n" + header + "func (s *Service) Next() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"an edge service package still reports",
			"internal/app/a/a.go",
			"// Package a is reached by sibling services.\n//\n// Kind: edge service.\n" + header + "func (s *Service) Next() *invoice.Invoice { return nil }\n",
			1,
		},
		{
			"a worker-facing surface by its package comment",
			"internal/app/a/a.go",
			"// Package a is called by workers.\n//\n// Kind: worker-facing surface.\n" + header + "func (s *Service) Next() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"another type of the same file is not exempted",
			"internal/app/a/a.go",
			header + "// Ceremonies is what the worker calls.\n//\n// Kind: worker-facing surface.\ntype Ceremonies struct{}\n\n" +
				"func (Ceremonies) Next() *invoice.Invoice { return nil }\n\nfunc (s *Service) Get() *invoice.Invoice { return nil }\n",
			1,
		},
		{
			"a noun service's kind line is not the exemption",
			"internal/app/a/a.go",
			"// Package a is a service.\n//\n// Kind: noun service.\n" + header + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			1,
		},
		{
			"a transport package is not read",
			"internal/transport/a/a.go",
			header + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a worker package is not read",
			"internal/workers/a/a.go",
			header + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a test file",
			"internal/app/a/a_test.go",
			header + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			0,
		},
		{
			"a generated file",
			"internal/app/a/a.go",
			"// Code generated by hand. DO NOT EDIT.\n\n" + header + "func (s *Service) Get() *invoice.Invoice { return nil }\n",
			0,
		},
	})
}

// ---------------------------------------------------------------------------
// (b) a receipt is dropped
// ---------------------------------------------------------------------------

func TestDroppedReceipts(t *testing.T) {
	t.Parallel()

	const header = "package a\n\nimport (\n\t\"fixture/internal/domain/invoice\"\n\t\"fixture/null\"\n\t\"fixture/other\"\n)\n\n" +
		"var _ null.Null[int]\nvar _ other.StateChange\n\n" +
		"func maybe() (null.Null[invoice.StateChange], error) { return null.Null[invoice.StateChange]{}, nil }\n\n" +
		"func plain() (invoice.StateChange, error) { return invoice.StateChange{}, nil }\n\n"

	runCases(t, []testCase{
		{
			"assigned to the blank identifier",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n",
			1,
		},
		{
			"assigned with = to the blank identifier",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) (err error) {\n\t_, err = i.Cancel()\n\treturn err\n}\n",
			1,
		},
		{
			"a one-result call assigned to _",
			"internal/app/a/a.go",
			header + "func f() {\n\t_ = invoice.StateChange{}\n}\n",
			1,
		},
		{
			"a nullable receipt",
			"internal/app/a/a.go",
			header + "func f() error {\n\t_, err := maybe()\n\treturn err\n}\n",
			1,
		},
		{
			"a var declaration",
			"internal/app/a/a.go",
			header + "func f() error {\n\tvar _, err = plain()\n\treturn err\n}\n",
			1,
		},
		{
			"a call statement that discards the receipt",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) {\n\ti.Pay()\n}\n",
			1,
		},
		{
			"a receipt dropped later from a variable",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\tchange, err := i.Pay()\n\t_ = change\n\treturn err\n}\n",
			1,
		},
		{
			"in a worker package",
			"internal/workers/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n",
			1,
		},
		{
			"two drops are two findings",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\t_, err = i.Cancel()\n\treturn err\n}\n",
			2,
		},
		{
			"the receipt is kept",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) (invoice.StateChange, error) {\n\tchange, err := i.Pay()\n\treturn change, err\n}\n",
			0,
		},
		{
			"the receipt is kept and the error is dropped",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) invoice.StateChange {\n\tchange, _ := i.Pay()\n\treturn change\n}\n",
			0,
		},
		{
			"another blank in the same assignment",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\tchange, err := i.Pay()\n\t_, _ = change, err\n\treturn nil\n}\n",
			1,
		},
		{"a blank that holds something else", "internal/app/a/a.go", header + "func f() {\n\t_, _ = 1, \"x\"\n}\n", 0},
		{
			"a StateChange of a package outside the domain",
			"internal/app/a/a.go",
			header + "func f() error {\n\t_, err := other.Make()\n\treturn err\n}\n",
			0,
		},
		{
			"a call statement that returns nothing of the kind",
			"internal/app/a/a.go",
			header + "func g() int { return 1 }\n\nfunc f() {\n\tg()\n}\n",
			0,
		},
		{"a function value call statement", "internal/app/a/a.go", header + "func f(fn func()) {\n\tfn()\n}\n", 0},
		{
			"a reason on the line above",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t//lint:receipt the row is rewritten whole under its lock\n\t_, err := i.Pay()\n\treturn err\n}\n",
			0,
		},
		{
			"a reason at the end of the line",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay() //lint:receipt nothing derives from the edge\n\treturn err\n}\n",
			0,
		},
		{
			"a reason on a call statement",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) {\n\t//lint:receipt a version compare-and-set carries it\n\ti.Pay()\n}\n",
			0,
		},
		{
			"a directive without a reason", "internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t//lint:receipt\n\t_, err := i.Pay()\n\treturn err\n}\n",
			1,
		},
		{
			"a trailing reason of the previous statement does not leak down",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay() //lint:receipt the first drop has a reason\n\t_, err = i.Cancel()\n\treturn err\n}\n",
			1,
		},
		{
			"a reason further up than the line above",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t//lint:receipt too far away\n\tx := 1\n\t_, err := i.Pay()\n\t_ = x\n\treturn err\n}\n",
			1,
		},
		{
			"a different directive",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t//lint:absent-is-error because\n\t_, err := i.Pay()\n\treturn err\n}\n",
			1,
		},
		{
			"the domain itself is not read",
			"internal/domain/invoice/more.go",
			"package invoice\n\nfunc (i *Invoice) drop() {\n\t_, _ = i.Pay()\n}\n",
			0,
		},
		{
			"a transport package is not read",
			"internal/transport/a/a.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n",
			0,
		},
		{
			"a test file",
			"internal/app/a/a_test.go",
			header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n",
			0,
		},
		{
			"a generated file",
			"internal/app/a/a.go",
			"// Code generated by hand. DO NOT EDIT.\n\n" + header + "func f(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n",
			0,
		},
	})
}

// ---------------------------------------------------------------------------
// (c) a pointer lookup in a port
// ---------------------------------------------------------------------------

func TestPointerLookups(t *testing.T) {
	t.Parallel()

	const header = "package a\n\nimport (\n\t\"context\"\n\t\"fixture/internal/domain/balance\"\n\t\"fixture/internal/domain/invoice\"\n)\n\n" +
		"var _ context.Context\nvar _ balance.Reading\nvar _ invoice.Invoice\n\ntype Local struct{}\n\n"

	runCases(t, []testCase{
		{
			"Get with a pointer and an error",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context, pid int) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"Lock with a pointer and an error",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tLockNextExpired(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"Lookup with a pointer and an error",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tLookupByName(ctx context.Context, name string) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"the bare verb",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGet(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"a pointer to a fact",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetReading(ctx context.Context) (*balance.Reading, error)\n}\n",
			1,
		},
		{
			"a digit after the verb",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGet2(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"two lookups, two findings",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetA(ctx context.Context) (*invoice.Invoice, error)\n\tGetB(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			2,
		},
		{
			"an interface inside a struct field",
			"internal/app/a/a.go",
			header + "type Holder struct {\n\trepo interface {\n\t\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n\t}\n}\n",
			1,
		},
		{
			"a nested package of the app",
			"internal/app/a/sub/a.go",
			strings.Replace(
				header,
				"package a",
				"package sub",
				1,
			) + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"the found flag",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, bool, error)\n}\n",
			0,
		},
		{
			"a value and a flag",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetReading(ctx context.Context) (balance.Reading, bool, error)\n}\n",
			0,
		},
		{
			"a value and an error",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetReading(ctx context.Context) (balance.Reading, error)\n}\n",
			0,
		},
		{
			"a pointer alone",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) *invoice.Invoice\n}\n",
			0,
		},
		{
			"a pointer to a type outside the domain",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetLocal(ctx context.Context) (*Local, error)\n}\n",
			0,
		},
		{
			"a slice of pointers",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetAll(ctx context.Context) ([]*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"a pointer and something other than error",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, int)\n}\n",
			0,
		},
		{
			"a name that only starts with the letters",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetaway(ctx context.Context) (*invoice.Invoice, error)\n\tLockbox(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"another verb",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tFindByID(ctx context.Context) (*invoice.Invoice, error)\n\tInsert(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"a concrete method is not a port",
			"internal/app/a/a.go",
			header + "type repo struct{}\n\nfunc (repo) GetByPID(ctx context.Context) (*invoice.Invoice, error) { return nil, nil }\n",
			0,
		},
		{
			"a function type is not a port",
			"internal/app/a/a.go",
			header + "type Getter func(ctx context.Context) (*invoice.Invoice, error)\n",
			0,
		},
		{
			"a reason in the doc comment",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\t// GetLockByID keeps the contract the caller maps to its own error.\n\t//\n\t//lint:absent-is-error a missing key is the errorz.KeyNotFound the caller reports\n\tGetLockByID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"a reason at the end of the line",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetLockByID(ctx context.Context) (*invoice.Invoice, error) //lint:absent-is-error a miss is KeyNotFound\n}\n",
			0,
		},
		{
			"a directive without a reason",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\t//lint:absent-is-error\n\tGetLockByID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"a trailing reason of the previous method does not leak down",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\tGetA(ctx context.Context) (*invoice.Invoice, error) //lint:absent-is-error a miss is an error here\n\tGetB(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"the receipt directive is not this one",
			"internal/app/a/a.go",
			header + "type Repo interface {\n\t//lint:receipt not this one\n\tGetA(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			1,
		},
		{
			"a worker port is not read",
			"internal/workers/a/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"an infrastructure repository is not read",
			"internal/infrastructure/postgres/a.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"a test file",
			"internal/app/a/a_test.go",
			header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
		{
			"a generated file",
			"internal/app/a/a.go",
			"// Code generated by hand. DO NOT EDIT.\n\n" + header + "type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
			0,
		},
	})
}

// ---------------------------------------------------------------------------
// the program
// ---------------------------------------------------------------------------

func TestRunWithoutADomain(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	write(t, root, "go.mod", "module fixture\n\ngo 1.26\n")
	write(t, root, "internal/app/a/a.go", "package a\n")

	code, stdout, stderr := runOn(t, root)

	require.Equal(t, exitOK, code, stderr)
	require.Contains(t, stdout, "nothing to check")
}

func TestRunOnABrokenModule(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{"internal/app/a/a.go": "package a\n\nvar x = missing\n"})

	code, _, stderr := runOn(t, root)

	require.Equal(t, exitError, code)
	require.Contains(t, stderr, "missing")
}

func TestRunReportsEveryFindingOnce(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{
		"internal/app/a/a.go": "package a\n\nimport (\n\t\"context\"\n\t\"fixture/internal/domain/invoice\"\n)\n\n" +
			"type Service struct{}\n\n" +
			"func (s *Service) Get() *invoice.Invoice { return nil }\n\n" +
			"func drop(i *invoice.Invoice) error {\n\t_, err := i.Pay()\n\treturn err\n}\n\n" +
			"type Repo interface {\n\tGetByPID(ctx context.Context) (*invoice.Invoice, error)\n}\n",
	})

	code, _, stderr := runOn(t, root)

	require.Equal(t, exitFindings, code)
	require.Contains(t, stderr, "returns the entity invoice.Invoice")
	require.Contains(t, stderr, "a StateChange is assigned to _")
	require.Contains(t, stderr, "port method GetByPID answers (*invoice.Invoice, error)")
	require.Equal(t, 3, strings.Count(stderr, "\n  "))
}

// ---------------------------------------------------------------------------
// shapes a single-file, single-method scan would miss
// ---------------------------------------------------------------------------

const shapesHeader = "package a\n\nimport \"fixture/internal/domain/invoice\"\n\nvar _ invoice.Invoice\n\n"

func TestSurfaceDeclaredInAnotherFileOfThePackage(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{
		"internal/app/a/surface.go": shapesHeader + "// Ceremonies is what the workers call.\n//\n// Kind: worker-facing surface.\ntype Ceremonies struct{}\n",
		"internal/app/a/methods.go": shapesHeader + "func (*Ceremonies) Admit() *invoice.Invoice { return nil }\n",
	})

	code, _, stderr := runOn(t, root)

	require.Equal(t, exitOK, code, stderr)
}

func TestEntityShapesOfAResult(t *testing.T) {
	t.Parallel()

	runCases(t, []testCase{
		{
			"a defined slice of entities",
			"internal/app/a/a.go",
			shapesHeader + "type Invoices []invoice.Invoice\n\ntype Service struct{}\n\nfunc (*Service) List() Invoices { return nil }\n",
			1,
		},
		{
			"a defined map of entities",
			"internal/app/a/a.go",
			shapesHeader + "type ByID map[int]*invoice.Invoice\n\ntype Service struct{}\n\nfunc (*Service) List() ByID { return nil }\n",
			1,
		},
		{
			"a func result returning an entity",
			"internal/app/a/a.go",
			shapesHeader + "type Service struct{}\n\nfunc (*Service) Loader() func() *invoice.Invoice { return nil }\n",
			1,
		},
		{
			"a defined struct is its own type",
			"internal/app/a/a.go",
			shapesHeader + "type Holder struct{ Item *invoice.Invoice }\n\ntype Service struct{}\n\nfunc (*Service) Hold() Holder { return Holder{} }\n",
			0,
		},
		{
			"a defined slice of ints",
			"internal/app/a/a.go",
			shapesHeader + "type IDs []int\n\ntype Service struct{}\n\nfunc (*Service) IDs() IDs { return nil }\n",
			0,
		},
		{
			"a method promoted through an embedded type",
			"internal/app/a/a.go",
			shapesHeader + "type base struct{}\n\nfunc (base) Get() *invoice.Invoice { return nil }\n\ntype Service struct{ base }\n",
			1,
		},
		{
			"a promoted method of a worker-facing surface",
			"internal/app/a/a.go",
			shapesHeader + "type base struct{}\n\nfunc (base) Get() *invoice.Invoice { return nil }\n\n// Kind: worker-facing surface.\ntype Surface struct{ base }\n",
			0,
		},
		{
			"a promoted method of an unexported type",
			"internal/app/a/a.go",
			shapesHeader + "type base struct{}\n\nfunc (base) Get() *invoice.Invoice { return nil }\n\ntype inner struct{ base }\n",
			0,
		},
	})
}

func TestReceiptDroppedByDeferOrGo(t *testing.T) {
	t.Parallel()

	const header = "package a\n\nimport \"fixture/internal/domain/invoice\"\n\n"

	runCases(t, []testCase{
		{"defer", "internal/app/a/a.go", header + "func f(i *invoice.Invoice) {\n\tdefer i.Pay()\n}\n", 1},
		{"go", "internal/app/a/a.go", header + "func f(i *invoice.Invoice) {\n\tgo i.Pay()\n}\n", 1},
		{
			"defer with a reason",
			"internal/app/a/a.go",
			header + "func f(i *invoice.Invoice) {\n\t//lint:receipt a cleanup path nothing reads\n\tdefer i.Pay()\n}\n",
			0,
		},
	})
}
