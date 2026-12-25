package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the leak barrier the sibling lint:goleak checks every package for.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// fixture copies testdata/base, a module shaped like the product with every
// guarded object referenced once from its own file, into a fresh directory,
// and the files of testdata/cases/<name> over it.
func fixture(t *testing.T, name string) string {
	t.Helper()

	root := t.TempDir()
	copyTree(t, filepath.Join("testdata", "base"), root)

	if name != "" {
		copyTree(t, filepath.Join("testdata", "cases", name), root)
	}

	return root
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()

	err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}

		target := filepath.Join(to, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o750)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		return os.WriteFile(target, data, 0o600)
	})
	require.NoError(t, err)
}

// findings runs the check on the fixture and returns its exit code and every
// finding with its file made module-relative.
func findings(t *testing.T, name string) (int, []string) {
	t.Helper()

	root := fixture(t, name)

	var out, errs bytes.Buffer

	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "CGO_ENABLED=0")
	code := run([]string{"-dir", root, "./..."}, &out, &errs, env)

	var found []string

	for line := range strings.SplitSeq(errs.String(), "\n") {
		finding, isFinding := strings.CutPrefix(line, "  ")
		if !isFinding {
			continue
		}

		file, rest, _ := strings.Cut(finding, ":")
		rel, err := filepath.Rel(root, file)
		require.NoError(t, err)

		found = append(found, filepath.ToSlash(rel)+":"+rest)
	}

	return code, found
}

// files are the distinct files of findings, sorted.
func files(found []string) []string {
	var out []string

	for _, finding := range found {
		file, _, _ := strings.Cut(finding, ":")
		if !slices.Contains(out, file) {
			out = append(out, file)
		}
	}

	slices.Sort(out)

	return out
}

// requireFindingsIn checks that the fixture fails and that its findings are
// in exactly the files named.
func requireFindingsIn(t *testing.T, name string, want ...string) []string {
	t.Helper()

	code, found := findings(t, name)
	require.Equal(t, exitFindings, code, found)

	slices.Sort(want)
	require.Equal(t, want, files(found), found)

	return found
}

func requireNoFinding(t *testing.T, name string) {
	t.Helper()

	code, found := findings(t, name)
	require.Equal(t, exitOK, code, found)
}

func TestTheProductShapeHasNoFinding(t *testing.T) {
	t.Parallel()

	requireNoFinding(t, "")
}

func TestADecryptingCallOutsideItsFileIsAFinding(t *testing.T) {
	t.Parallel()

	requireFindingsIn(
		t,
		"outside_call",
		"internal/app/transferservice/other.go",
		"internal/infrastructure/cbmpc/other.go",
	)
}

func TestASecondCallerInTheAllowedFileIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "second_caller", "internal/app/transferservice/restore.go")
	require.Len(t, found, 1, "the first reference in its file is allowed")
}

func TestAMethodValueIsAReference(t *testing.T) {
	t.Parallel()

	requireFindingsIn(t, "method_value", "internal/app/transferservice/other.go")
}

func TestAnAliasedImportIsStillFound(t *testing.T) {
	t.Parallel()

	requireFindingsIn(t, "aliased_import", "internal/infrastructure/cbmpc/other.go")
}

func TestTestFilesAreNotRead(t *testing.T) {
	t.Parallel()

	requireNoFinding(t, "test_file")
}

// The table names three binding functions; any other whose name marks a
// decryption or an assembly is guarded by name, and a detachment is not.
func TestAnyDecryptingFunctionOfTheBindingIsGuarded(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "binding_variants", "internal/infrastructure/cbmpc/hsm.go")
	require.Len(t, found, 2)
}

func TestAPortOfAnotherPackageIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "foreign_port", "internal/app/other/port.go")
	require.Len(t, found, 3, "the declaration, the implicit and the explicit conversion")
}

func TestAProviderMayConvertToItsPort(t *testing.T) {
	t.Parallel()

	requireNoFinding(t, "foreign_port_in_provider")
}

// The exemption names the composition root's providers: a function of the
// same name in the transfer service converts like any other.
func TestAProviderNameOutsideTheCompositionRootIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "provider_in_service", "internal/app/transferservice/providers.go")
	require.Len(t, conversions(found), 2, "one per guarded method the port reaches: %v", found)
}

// conversions are the findings of the conversion rule.
func conversions(found []string) []string {
	var out []string

	for _, finding := range found {
		if strings.Contains(finding, " and is converted to ") {
			out = append(out, finding)
		}
	}

	return out
}

// A struct that embeds the custodian carries its methods by promotion.
func TestAnEmbeddingWrapperIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "embedding_wrapper", "internal/app/other/wrap.go")
	converted := conversions(found)
	require.Len(t, converted, 1, found)
	require.True(t, strings.HasPrefix(converted[0], "internal/app/other/wrap.go:9: "), converted)
	require.Contains(t, converted[0], "other.wrapper carries")
	require.Contains(t, converted[0], "RestoreCustodian).OpenRecoveryKey")
}

func TestAPortConvertedToAnotherInterfaceIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "port_converted", "internal/app/transferservice/leak.go")
	require.Len(t, found, 3, "the declaration, the port itself and a struct embedding it")
}

func TestATypeArgumentIsAConversion(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "type_argument", "internal/app/other/generic.go")
	converted := conversions(found)
	require.Len(t, converted, 1, found)
	require.True(t, strings.HasPrefix(converted[0], "internal/app/other/generic.go:9: "), converted)
	require.Contains(t, converted[0], "cbmpc.Backend carries")
}

// The one permitted reference in an allowed file is a direct call: a method
// value kept in a variable or a field, or a method expression, could be
// called from anywhere.
func TestThePermittedReferenceIsADirectCall(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"hook_variable", "hook_field", "hook_method_expression"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := requireFindingsIn(t, name, "internal/app/transferservice/restore.go")
			require.Len(t, found, 1, found)
			require.Contains(t, found[0], "must be called directly")
		})
	}
}

// An instance of a generic interface holds the methods its type arguments
// make, which the generic declaration does not show.
func TestAnInstanceOfAGenericInterfaceIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "generic_interface", "internal/app/backupservice/port.go")
	require.Len(t, found, 1, found)
	require.True(t, strings.HasPrefix(found[0], "internal/app/backupservice/port.go:5: "), found)
}

// A file whose only constraint is a legacy +build line is read under its tag.
func TestAFileBehindALegacyBuildLineIsRead(t *testing.T) {
	t.Parallel()

	tags, err := buildTags(filepath.Join("testdata", "cases", "tagged_legacy"))
	require.NoError(t, err)
	require.Equal(t, []string{"legacy"}, tags)

	requireFindingsIn(t, "tagged_legacy", "internal/app/backupservice/legacy.go")
}

// The test-world package may convert to the ports; a package whose path
// merely starts like it, and its parent, may not; and the reference rule
// holds in it too.
func TestOnlyTheTestWorldPackageIsExempt(t *testing.T) {
	t.Parallel()

	requireFindingsIn(t, "test_world",
		"internal/testutil/leak.go",
		"internal/testutil/transfertestx/leak.go",
		"internal/testutil/transfertest/call.go",
	)
}

// A value kept behind a port that names no guarded method, or kept as any,
// cannot be asserted to a method set that holds one, by an assertion or a
// type switch case; the transfer service's own ports cannot be asserted to
// either; and no interface that holds one can be declared, embedded or
// defined outside the ports.
func TestNoMethodSetThatStandsForAGuardedMethodIsNamed(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"assert_from_port",
		"assert_from_any",
		"assert_to_port",
		"type_switch",
		"local_interface",
		"embedded_interface",
		"defined_interface",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requireFindingsIn(t, name, "internal/app/backupservice/"+fixtureFile(t, name))
		})
	}
}

// fixtureFile is the one file a case adds under internal/app/backupservice.
func fixtureFile(t *testing.T, name string) string {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join("testdata", "cases", name, "internal", "app", "backupservice"))
	require.NoError(t, err)
	require.Len(t, entries, 1)

	return entries[0].Name()
}

// A call through an assertion is a finding of its own, beside the assertion.
func TestACallThroughAnAssertedInterfaceIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "assert_from_port", "internal/app/backupservice/escape.go")
	require.True(t, slices.ContainsFunc(found, func(finding string) bool {
		return strings.Contains(finding, "is called through an interface")
	}), found)
}

func TestTheSameNameWithAnotherSignatureIsNoFinding(t *testing.T) {
	t.Parallel()

	requireNoFinding(t, "other_signature")
}

func TestAFileBehindABuildTagIsRead(t *testing.T) {
	t.Parallel()

	requireFindingsIn(t, "tagged", "internal/app/backupservice/tagged.go")
}

// The repository's own production files name the tags the second passes
// load; the implicit platform tags are left out.
func TestTheTreeBuildTagsAreFound(t *testing.T) {
	t.Parallel()

	tags, err := buildTags(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	require.Contains(t, tags, "qualification")
	require.Contains(t, tags, "wireinject")
	require.NotContains(t, tags, "linux")
	require.NotContains(t, tags, "cgo")
}

func TestABrokenPackageIsAnError(t *testing.T) {
	t.Parallel()

	code, _ := findings(t, "broken")
	require.Equal(t, exitError, code)
}

// A guarded object renamed in the tree leaves the table naming nothing: the
// check fails instead of guarding nothing in silence.
func TestARenamedGuardedObjectIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "renamed_object", "internal/infrastructure/keyprotector/restore.go")
	require.Len(t, found, 1, found)
	require.Contains(t, found[0], "RecoveryCustodian).Open is guarded but declared nowhere")
}

// A guarded object its file no longer references is a finding: the table
// and the tree have parted.
func TestAGuardedObjectItsFileNoLongerNamesIsAFinding(t *testing.T) {
	t.Parallel()

	found := requireFindingsIn(t, "unreferenced_object", "internal/app/transferservice/issue.go")
	require.Len(t, found, 1, found)
	require.Contains(t, found[0], "Custody).OpenRecoveryKey is guarded but not referenced in")
}

// Every object the table says is reached through another is guarded, and so
// is the object it is reached through.
func TestEveryIndirectObjectIsReachedThroughAGuardedOne(t *testing.T) {
	t.Parallel()

	for key, through := range reachedThrough {
		require.Contains(t, guarded, key, "%s is not guarded", key)
		require.Contains(t, guarded, through, "%s is reached through %s, which is not guarded", key, through)
	}
}
