//nolint:testpackage // shares the package of this composition root's other tests.
package signer

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// relayContract is the generated V1 vocabulary. hubclient (the session) and
// hubsupport (the support policy fetch) are the packages allowed to speak it.
const (
	relayContract = "github.com/vilna-io/vks-proto/vks/relay/v1"
	relayAdapter  = "github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	policyAdapter = "github.com/vilna-io/vks-signer/internal/infrastructure/hubsupport"
	testFixtures  = "github.com/vilna-io/vks-signer/internal/testutil/"
)

// listedPackage is the part of `go list -json` this test reads.
//
//nolint:tagliatelle // the field names are `go list -json`'s own, not this repository's.
type listedPackage struct {
	ImportPath string   `json:"ImportPath"`
	Imports    []string `json:"Imports"`
}

// The rule that keeps the generated contract at the transport adapter, checked
// against the ONE artifact it is a rule about: the binary that ships.
//
// An import-graph test written against a package list can be satisfied by a
// package nothing imports; this one asks the compiler what actually reaches
// cmd/signer. It also holds the other half of the same rule — that the test
// doubles which legitimately DO speak the contract, and the testing machinery
// they carry, never reach a shipped binary.
func TestTheSignerBinarySpeaksTheRelayContractOnlyThroughItsAdapter(t *testing.T) {
	t.Parallel()

	packages := binaryGraph(t)

	var speakers []string

	for _, pkg := range packages {
		require.NotContains(t, pkg.ImportPath, testFixtures,
			"a test double reached the signer binary: %s", pkg.ImportPath)
		require.NotEqual(t, "testing", pkg.ImportPath,
			"the testing package reached the signer binary through %s", pkg.ImportPath)

		for _, imported := range pkg.Imports {
			if imported == relayContract {
				speakers = append(speakers, pkg.ImportPath)
			}
		}
	}

	require.ElementsMatch(t, []string{relayAdapter, policyAdapter}, speakers,
		"the generated relay contract is confined to the relay adapters in production code")
}

// The binary also carries the runtime whose supervisor it composes — a check
// that the graph query is looking at the right binary at all, so the two
// assertions above cannot pass by asking about nothing.
func TestTheSignerBinaryCarriesItsRuntime(t *testing.T) {
	t.Parallel()

	var found bool

	for _, pkg := range binaryGraph(t) {
		if pkg.ImportPath == "github.com/vilna-io/vks-signer/internal/transport/announcementresponder" {
			found = true
		}
	}

	require.True(t, found, "cmd/signer does not reach the session runtime: the graph query names the wrong binary")

	// And the composition root really is this package's.
	require.NotNil(t, announcementresponder.NormativeConfig)
}

// binaryGraph asks the toolchain which packages the signer binary is built
// from. It goes through mise because the CGO environment this module needs
// lives there, and with GOWORK=off because that is the only resolution mode
// this repository supports.
func binaryGraph(t *testing.T) []listedPackage {
	t.Helper()

	command := exec.CommandContext(t.Context(),
		"mise", "x", "--", "go", "list", "-deps", "-json", "./cmd/signer")
	command.Dir = "../../.."
	command.Env = append(command.Environ(), "GOWORK=off")

	out, err := command.Output()
	require.NoError(t, err, "listing the signer binary's dependency graph")

	decoder := json.NewDecoder(strings.NewReader(string(out)))

	var packages []listedPackage

	for decoder.More() {
		var pkg listedPackage

		require.NoError(t, decoder.Decode(&pkg))

		packages = append(packages, pkg)
	}

	require.NotEmpty(t, packages, "the dependency graph came back empty")

	return packages
}

// The two halves of the single-secp256k1 pin, checked on the same artifact
// the rule is about.
//
// vks-core/chain/evm brings go-ethereum, which binds ITS OWN vendored
// libsecp256k1 through CGO; cb-mpc links a second one, and two of them do not
// link into one binary. `-tags=gofuzz` switches go-ethereum onto its pure-Go
// secp256k1 path. The tag is load-bearing rather than decorative: without it
// the CGO package IS in this graph, so the assertion below fails for exactly
// the reason its name claims the moment the pin is dropped.
const ethereumCGOSecp256k1 = "github.com/ethereum/go-ethereum/crypto/secp256k1"

func TestTheSignerBinaryLinksOnlyOneNativeSecp256k1(t *testing.T) {
	t.Parallel()

	for _, pkg := range binaryGraph(t) {
		require.NotEqual(t, ethereumCGOSecp256k1, pkg.ImportPath,
			"go-ethereum's CGO secp256k1 reached the signer binary, where cb-mpc already links one")
	}
}

// And the tag itself is pinned where every go invocation reads it. The test
// above passes vacuously if some other change removed go-ethereum from the
// graph, so the mechanism is asserted separately from its effect.
func TestTheGofuzzTagIsPinnedForEveryGoInvocation(t *testing.T) {
	t.Parallel()

	manifest, err := os.ReadFile("../../../mise.toml")
	require.NoError(t, err)

	require.Contains(t, string(manifest), `GOFLAGS = "-tags=gofuzz"`,
		"mise.toml no longer pins the tag that keeps go-ethereum off its CGO secp256k1 path")

	docker, err := os.ReadFile("../../../Dockerfile")
	require.NoError(t, err)

	require.Contains(t, string(docker), `GOFLAGS="-tags=gofuzz"`,
		"the image builds without the tag the host builds with")
}

// The certificate verification this signer performs needs every family an
// account's address format can name, and the families a process serves are
// stated in exactly one place: the composition root's chain.Set literal.
// Composing it here is what makes its contents a checked fact rather than a
// comment — including the wiring, since a set entry keyed under one family
// whose value reports another id is the mistake chain.Set refuses to resolve.
func TestTheSignerProcessServesTheAddressFamiliesItsCertificatesName(t *testing.T) {
	t.Parallel()

	//nolint:exhaustive // solana is the one declared family no production account format needs as a served implementation; the stub in the set answers for it.
	for family, reason := range map[protocol.Family]string{
		protocol.FamilyEVM:     "the EVM family is not served, so certificate check 7 cannot derive an EVM address",
		protocol.FamilyTron:    "the Tron family is not served, so certificate check 7 cannot derive a Tron address",
		protocol.FamilyBitcoin: "the Bitcoin family is not served, so certificate check 7 cannot derive a SegWit address",
	} {
		served, carried := ProvideChainSet()[family]
		require.True(t, carried, reason)
		require.Equal(t, family, served.ID(),
			"the set entry keyed %s reports another family's id", family)
	}
}

// The chain-family adapters are protocol-bearing code, and the binary links
// them in exactly three places: the composition root that states the set,
// the worker that verifies certificates through it, and the attempt execution
// that prepares and assembles what a plan signs. transactionservice
// deliberately imports only the seam (`chain`): resolving through the set is
// the point, and a family's payload grammar has no business on any other path.
func TestTheSignerBinaryLinksTheChainFamiliesOnlyWhereTheyExecute(t *testing.T) {
	t.Parallel()

	families := []string{
		"github.com/vilna-io/vks-core/chain/evm",
		"github.com/vilna-io/vks-core/chain/tron",
		"github.com/vilna-io/vks-core/chain/bitcoin",
	}

	allowed := map[string]bool{
		"github.com/vilna-io/vks-signer/internal/entrypoints/signer":            true,
		"github.com/vilna-io/vks-signer/internal/workers/announcementresponder": true,
		"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt":     true,
	}

	for _, pkg := range binaryGraph(t) {
		for _, imported := range pkg.Imports {
			if !slices.Contains(families, imported) {
				continue
			}

			require.True(
				t,
				allowed[pkg.ImportPath],
				"%s imports the chain family %s: the families are confined to the composition root, the worker and the attempt execution",
				pkg.ImportPath,
				imported,
			)
		}
	}
}

// What the hello reports, and what the admission gate judges suites by, is
// what this build actually links, field for field.
//
// The Hub composes a vault's protocol block from the descriptor its signers
// reported and later compares that block against their signed DKG
// attestations, so a value invented in either projection — or one field
// dropped on the way — produces a vault whose very first ceremony diverges.
func TestTheReportedBackendDescriptorIsTheOneThisBuildLinks(t *testing.T) {
	t.Parallel()

	backend := cbmpc.New()
	linked := backend.Descriptors()
	require.Len(t, linked, 1, "this build links exactly one MPC backend")

	reported := descriptorsForPairing(backend)
	admitted := ProvideAccountDescriptors(backend).Descriptors()

	require.Len(t, reported, len(linked), "every linked backend is reported to a Hub, and none is invented")
	require.Len(t, admitted, len(linked), "every linked backend is admissible, and none is invented")

	for i, descriptor := range linked {
		require.Equal(t, descriptor.Suite, reported[i].Suite)
		require.Equal(t, descriptor.Curve, reported[i].Curve)
		require.Equal(t, descriptor.Backend, reported[i].Backend)
		require.Equal(t, descriptor.Version, reported[i].Version)
		require.True(t, reported[i].Complete(), "an incomplete descriptor is never reported at all")

		require.Equal(t, descriptor.Suite, admitted[i].Suite)
		require.Equal(t, descriptor.Scheme, admitted[i].Scheme)
		require.Equal(t, descriptor.Curve, admitted[i].Curve)
		require.Equal(t, descriptor.Backend, admitted[i].Backend)
		require.Equal(t, descriptor.Version, admitted[i].Version)
	}
}

// Backend descriptor strings enter attestation hashes and must match protocol
// vectors. Pin the expected literals independently of adapter constants so an
// accidental rename cannot move both sides of the assertion.
func TestTheReportedBackendIsExactlyTheFrozenLiterals(t *testing.T) {
	t.Parallel()

	const (
		suite   = "cb-mpc/ecdsa-mp-ac/v1"
		scheme  = "ecdsa_mpc"
		curve   = "secp256k1"
		backend = "cb-mpc-go"
	)

	linkedList := cbmpc.New().Descriptors()
	require.Len(t, linkedList, 1)

	reported := descriptorsForPairing(cbmpc.New())
	require.Len(t, reported, 1)

	require.Equal(t, suite, string(reported[0].Suite))
	require.Equal(t, curve, string(reported[0].Curve))
	require.Equal(t, backend, reported[0].Backend)
	require.Equal(t, linkedList[0].Version, reported[0].Version,
		"pairing preserves the backend compatibility identity")

	// The admission seam reads one more axis than the wire does: the scheme,
	// which the manifest's own structural validation pins to the suite.
	admitted := ProvideAccountDescriptors(cbmpc.New()).Descriptors()
	require.Len(t, admitted, 1)
	require.Equal(t, suite, string(admitted[0].Suite))
	require.Equal(t, scheme, string(admitted[0].Scheme))
	require.Equal(t, curve, string(admitted[0].Curve))
	require.Equal(t, linkedList[0].Version, admitted[0].Version,
		"admission preserves the backend compatibility identity")
}

// TestTheWorkerGraphHoldsOneBackend pins that the worker builds one cb-mpc
// backend and runs its ceremonies on it. A backend carries the process's one
// library gate, so a second backend in the graph would be a second gate, and
// two library calls could run at once.
//
// It reads the generated graph rather than running it: Wire needs a database,
// a custodian and a Hub, and the property is a property of the wiring.
func TestTheWorkerGraphHoldsOneBackend(t *testing.T) {
	t.Parallel()

	file, err := parser.ParseFile(token.NewFileSet(), "wire_gen.go", nil, 0)
	require.NoError(t, err)

	// Each provider call of the generated graph, by the variable it assigns.
	calls := map[string][]*ast.CallExpr{}
	assigned := map[*ast.CallExpr]string{}

	ast.Inspect(file, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}

		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}

		name, ok := call.Fun.(*ast.Ident)
		if !ok {
			return true
		}

		calls[name.Name] = append(calls[name.Name], call)

		if target, isIdent := assign.Lhs[0].(*ast.Ident); isIdent {
			assigned[call] = target.Name
		}

		return true
	})

	require.Len(t, calls["ProvideBackend"], 1, "the worker graph builds more than one backend")
	backend := assigned[calls["ProvideBackend"][0]]
	require.NotEmpty(t, backend)

	require.Len(t, calls["ProvideMPCBackend"], 1)
	mpcBackend := calls["ProvideMPCBackend"][0]
	require.Equal(t, backend, argument(t, mpcBackend, 0),
		"the ceremony backend is not built from the graph's one backend")

	require.Len(t, calls["ProvideAttemptExecution"], 1)
	require.Equal(t, assigned[mpcBackend], argument(t, calls["ProvideAttemptExecution"][0], 0),
		"the attempt executor runs on another backend than the graph's one")

	// The share backups run on the same backend: the recovery keys and the
	// backup rounds both reach the library through the one port built from it.
	require.Len(t, calls["ProvideBackupLibrary"], 1)
	library := calls["ProvideBackupLibrary"][0]
	require.Equal(t, backend, argument(t, library, 0),
		"the backup library is not built from the graph's one backend")

	for _, params := range []string{"ProvideKeysParams", "ProvideRoundsParams"} {
		require.Len(t, calls[params], 1, "%s is not called once", params)
		require.Contains(t, arguments(calls[params][0]), assigned[library],
			"%s does not take the graph's one backup library", params)
	}
}

// arguments is the name of every variable a call passes.
func arguments(call *ast.CallExpr) []string {
	names := make([]string, 0, len(call.Args))

	for _, arg := range call.Args {
		if ident, ok := arg.(*ast.Ident); ok {
			names = append(names, ident.Name)
		}
	}

	return names
}

// argument is the name of the variable a call passes at position i.
func argument(t *testing.T, call *ast.CallExpr, i int) string {
	t.Helper()

	require.Greater(t, len(call.Args), i)

	ident, ok := call.Args[i].(*ast.Ident)
	require.True(t, ok, "argument %d is not a variable", i)

	return ident.Name
}
