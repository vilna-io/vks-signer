package api_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// What the shipped binaries are allowed to be built from.
//
// These assertions live beside the API composition root because this is
// where a dependency is most easily added by accident — a provider reaches for
// a helper, and the helper drags a whole test tree or the Hub's generated
// client into a process that must not have it. They are stated over
// `./cmd/...` rather than over this package alone, because a binary's graph is
// the only place the question is actually decided: an import three packages
// deep ships just as surely as one written in main.go.
//
// The scan is the real build graph (`go list -deps`), not a text search: a
// blank import, an aliased one and one added by a generated file all look
// different in source and identical here.
const (
	modulePath  = "github.com/vilna-io/vks-signer"
	binaries    = modulePath + "/cmd/..."
	testutilDir = modulePath + "/internal/testutil/"
	hubContract = "github.com/vilna-io/vks-proto/vks/relay/v1"
	hubAdapter  = modulePath + "/internal/infrastructure/hubenrollment"

	signerContract = "github.com/vilna-io/vks-openapi/signer/oas"
	signerAdapter  = modulePath + "/internal/transport/api"

	apiBinary = modulePath + "/cmd/api"
)

// No test scaffolding reaches a shipped binary. internal/testutil holds a
// throwaway-database provisioner and a fake Hub; either one inside cmd/api or
// cmd/signer would mean a released process could create databases or answer as
// a Hub to itself.
func TestNoBinaryDependsOnTestScaffolding(t *testing.T) {
	t.Parallel()

	deps := binaryDependencies(t)

	for _, dependency := range deps {
		require.False(t, strings.HasPrefix(dependency, testutilDir),
			"a shipped binary depends on test scaffolding: %s", dependency)
	}
}

// No shipped binary links the testing package.
//
// It is a stronger statement than the one above and catches a different
// mistake: a production package that imports "testing" for a helper type
// registers testing's own flags on the default flag set and links the whole
// test runtime into a released process.
func TestNoBinaryLinksTheTestingPackage(t *testing.T) {
	t.Parallel()

	require.NotContains(t, binaryDependencies(t), "testing",
		"a shipped binary links the testing package")
}

// The Hub's generated contract is reached only through its adapters.
//
// hubenrollment is the API process's only outbound Hub call; hubclient (the
// session) and hubsupport (the support policy fetch) are the worker's. A
// further importer inside a binary's graph would be another place that speaks
// to a Hub, which is the thing having named adapters exists to prevent. The
// sibling assertion in hubenrollment's own tests covers the whole module
// including test doubles; this one covers what ships.
func TestOnlyTheEnrollmentAdapterReachesTheHubContractInABinary(t *testing.T) {
	t.Parallel()

	importers := binaryImportersOf(t, hubContract)

	require.ElementsMatch(t, []string{
		hubAdapter,
		modulePath + "/internal/infrastructure/hubclient",
		modulePath + "/internal/infrastructure/hubsupport",
	}, importers, "a shipped binary reaches the Hub contract other than through its adapters")
}

// Generated OpenAPI types belong to the transport/api adapter, not the
// composition root or application/domain packages. Check direct importers:
// the binary legitimately depends on the generated contract through the adapter.
// The adapter includes its handlers, decode, encode and problem subpackages;
// requiring at least one importer prevents a vacuous graph check.
func TestOnlyTheTransportAdapterNamesTheGeneratedServerContract(t *testing.T) {
	t.Parallel()

	importers := binaryImportersOf(t, signerContract)

	require.NotEmpty(t, importers, "nothing in the binary names the generated signer contract")

	for _, importer := range importers {
		require.True(t,
			importer == signerAdapter || strings.HasPrefix(importer, signerAdapter+"/"),
			"%s names the generated signer contract and is not the transport adapter", importer)
	}
}

// The API process holds no relay session, and pairing is the one thing it says
// to a Hub.
//
// The division is the architecture's and it is what makes the
// two processes' roles enforceable rather than conventional: the signer process
// owns this signer's identity on the wire and is the only one that opens the
// relay stream, so an API process carrying a relay client would be a second
// place that could answer a Hub as this signer. Pairing is the deliberate
// exception, and it is plain HTTP over one adapter.
//
// Stated over ./cmd/api alone rather than over cmd/... — the sibling assertions
// above cover both binaries, and this one is precisely about what the OTHER
// binary is allowed to have and this one is not.
func TestTheAPIBinaryCarriesNoRelayClient(t *testing.T) {
	t.Parallel()

	deps := dependenciesOf(t, apiBinary)

	require.Contains(t, deps, hubAdapter,
		"the API binary reaches no Hub at all — pairing is supposed to be there")

	for _, forbidden := range []string{
		modulePath + "/internal/infrastructure/hubclient",
		modulePath + "/internal/transport/announcementresponder",
		modulePath + "/internal/workers/announcementresponder",
	} {
		// One assertion per PREFIX, not one per (prefix, dependency) pair: the
		// failure has to name the rule that was broken, and the pair form both
		// hides it and asserts several thousand times to say one thing. The
		// offending dependency is still reported, as the assertion's own actual
		// value.
		require.Empty(t, firstUnderPrefix(deps, forbidden),
			"the API binary can reach %s", forbidden)
	}
}

// The API process links no native MPC backend.
//
// cb-mpc-go is CGO: only the signer entrypoint calls a key-generation or
// signing operation, and only it needs the native library and its linker
// flags. bootstrap is imported by both processes, so a concrete *cbmpc.Backend
// parameter on a shared bootstrap function is enough to drag cbmpc — and with
// it cb-mpc-go's CGO — into this binary's graph even though this binary never
// calls that function. The check is over the module path found in
// vendor/modules.txt rather than a guess at it, for the same reason the Hub
// and signer contract checks above are.
func TestTheAPIBinaryLinksNoNativeMPCBackend(t *testing.T) {
	t.Parallel()

	deps := dependenciesOf(t, apiBinary)

	// The guard that keeps the assertions below honest: bootstrap is the
	// shared package the comment above is about, and it must be in this
	// binary's graph for the forbidden checks to mean anything.
	require.Contains(t, deps, modulePath+"/internal/bootstrap",
		"the API binary does not reach bootstrap at all")

	for _, forbidden := range []string{
		modulePath + "/internal/infrastructure/cbmpc",
		"github.com/coinbase/cb-mpc-go",
	} {
		require.Empty(t, firstUnderPrefix(deps, forbidden),
			"the API binary can reach %s", forbidden)
	}
}

// firstUnderPrefix answers the first dependency under prefix, or "" when the
// graph contains none.
func firstUnderPrefix(deps []string, prefix string) string {
	index := slices.IndexFunc(deps, func(dependency string) bool {
		return strings.HasPrefix(dependency, prefix)
	})

	if index < 0 {
		return ""
	}

	return deps[index]
}

// binaryDependencies is the full transitive dependency set of every cmd/*
// package, deduplicated.
func binaryDependencies(t *testing.T) []string {
	t.Helper()

	deps := dependenciesOf(t, binaries)

	// The guard that keeps every assertion above honest: a `go list` that
	// returned nothing would satisfy every one of them.
	require.Contains(t, deps, modulePath+"/internal/entrypoints/api",
		"the dependency scan returned a list the API entrypoint is not in")

	return deps
}

// dependenciesOf is the transitive dependency set of one package pattern,
// sorted and deduplicated.
func dependenciesOf(t *testing.T, pattern string) []string {
	t.Helper()

	deps := strings.Fields(goList(t, "{{join .Deps \"\\n\"}}", pattern))

	slices.Sort(deps)

	return slices.Compact(deps)
}

// binaryImportersOf lists the packages inside the binaries' graph that import
// target DIRECTLY, sorted and deduplicated.
func binaryImportersOf(t *testing.T, target string) []string {
	t.Helper()

	out := goList(t, "{{.ImportPath}} {{join .Imports \" \"}}", binaries)

	var importers []string

	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if slices.Contains(fields[1:], target) {
			importers = append(importers, fields[0])
		}
	}

	require.NotEmpty(t, importers,
		"nothing in the binaries' graph imports %s — the check would pass for a deleted dependency", target)

	slices.Sort(importers)

	return slices.Compact(importers)
}

// goList runs the real build graph query. GOWORK=off is explicit for the same
// reason every repository command spells it: this module resolves through published
// versions and a stray workspace file must not change what is measured.
func goList(t *testing.T, format, pattern string) string {
	t.Helper()

	command := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", format, pattern)
	command.Env = append(command.Environ(), "GOWORK=off")

	out, err := command.Output()
	require.NoError(t, err, "go list failed: %s", out)

	return string(out)
}

// The manager-decision use cases reach no Hub client, and that is what makes
// "API success means committed locally" a structural fact rather than a
// promise: a decision cannot contact a Hub because there is nothing in its
// dependency graph that could.
//
// Stated over the whole transitive graph of the two application packages, not
// over their own import lists: a Hub client three packages deep would be just
// as reachable.
func TestTheDecisionUseCasesReachNoHubClient(t *testing.T) {
	t.Parallel()

	for _, useCase := range []string{
		modulePath + "/internal/app/vaultservice",
		modulePath + "/internal/app/transactionservice",
	} {
		t.Run(useCase, func(t *testing.T) {
			t.Parallel()

			deps := strings.Fields(goList(t, "{{join .Deps \"\\n\"}}", useCase))

			// The guard that keeps the loop below from passing over an empty
			// list: the artifacts these use cases build come from here.
			require.Contains(t, deps, "github.com/vilna-io/vks-core/artifacts",
				"the dependency scan returned a list this package's own imports are not in")

			for _, forbidden := range []string{
				hubAdapter,
				hubContract,
				"google.golang.org/grpc",
				"github.com/vilna-io/vks-proto",
			} {
				for _, dependency := range deps {
					require.False(t, strings.HasPrefix(dependency, forbidden),
						"a manager decision can reach %s", dependency)
				}
			}
		})
	}
}
