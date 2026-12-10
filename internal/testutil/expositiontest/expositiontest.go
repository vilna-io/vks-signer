// Package expositiontest reduces a Prometheus text exposition to its shape, the
// part a rename changes: every family's name, type and label names. A golden of
// that shape, taken per binary before any metric is renamed, is what lets a
// later diff say which names moved and that nothing else did.
package expositiontest

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// updateEnv, when set to 1, makes Golden rewrite the file instead of comparing.
const updateEnv = "UPDATE_GOLDEN"

// Shape answers one line per family, sorted by name:
//
//	<name> <type> <label names, comma separated, sorted>
//
// The label names are the union over the family's series, without the
// histogram's `le` and the summary's `quantile`. The runtime, process and
// scrape-handler families collapse into one `<prefix>* floor` line each.
func Shape(tb testing.TB, body string) string {
	tb.Helper()

	types := familyTypes(tb, body)
	labels := familyLabels(tb, body, types)

	lines := make([]string, 0, len(types))
	floor := map[string]bool{}

	for name, kind := range types {
		if prefix := floorPrefix(name); prefix != "" {
			floor[prefix] = true

			continue
		}

		names := make([]string, 0, len(labels[name]))
		for label := range labels[name] {
			names = append(names, label)
		}

		slices.Sort(names)
		lines = append(lines, strings.TrimSpace(name+" "+kind+" "+strings.Join(names, ",")))
	}

	for prefix := range floor {
		lines = append(lines, prefix+"* floor")
	}

	slices.Sort(lines)

	return strings.Join(lines, "\n") + "\n"
}

// familyTypes reads the TYPE lines: family name to metric type.
func familyTypes(tb testing.TB, body string) map[string]string {
	tb.Helper()

	types := map[string]string{}

	for line := range strings.SplitSeq(body, "\n") {
		rest, ok := strings.CutPrefix(line, "# TYPE ")
		if !ok {
			continue
		}

		name, kind, found := strings.Cut(rest, " ")
		require.True(tb, found, "malformed TYPE line %q", line)

		types[name] = kind
	}

	return types
}

// familyLabels collects, per family, the label names its samples carry.
func familyLabels(tb testing.TB, body string, types map[string]string) map[string]map[string]struct{} {
	tb.Helper()

	labels := make(map[string]map[string]struct{}, len(types))
	for name := range types {
		labels[name] = map[string]struct{}{}
	}

	for line := range strings.SplitSeq(body, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		name, names := sample(tb, line)
		family := familyOf(types, name)
		require.NotEmpty(tb, family, "sample %q has no TYPE line", line)

		addLabels(labels[family], names)
	}

	return labels
}

// addLabels adds names to set, leaving out the labels a histogram or summary
// series adds to every family of its kind.
func addLabels(set map[string]struct{}, names []string) {
	for _, label := range names {
		if label != "le" && label != "quantile" {
			set[label] = struct{}{}
		}
	}
}

// sample splits one sample line into its metric name and label names.
func sample(tb testing.TB, line string) (string, []string) {
	tb.Helper()

	name, rest, hasLabels := strings.Cut(line, "{")
	if !hasLabels {
		name, _, _ = strings.Cut(line, " ")

		return name, nil
	}

	var names []string

	for rest != "" && rest[0] != '}' {
		label, afterName, found := strings.Cut(rest, `="`)
		require.True(tb, found, "malformed labels in %q", line)

		names = append(names, label)
		rest = skipValue(tb, afterName, line)
	}

	return name, names
}

// skipValue drops a quoted label value, honouring backslash escapes, and the
// comma after it.
func skipValue(tb testing.TB, quoted, line string) string {
	tb.Helper()

	for i := 0; i < len(quoted); i++ {
		if quoted[i] == '\\' {
			i++

			continue
		}

		if quoted[i] == '"' {
			return strings.TrimPrefix(quoted[i+1:], ",")
		}
	}

	require.FailNow(tb, "unterminated label value", "%q", line)

	return ""
}

// familyOf maps a sample name to its family: the name itself, or a histogram or
// summary family whose `_bucket`, `_sum` or `_count` series it is.
func familyOf(types map[string]string, name string) string {
	if _, ok := types[name]; ok {
		return name
	}

	for _, suffix := range []string{"_bucket", "_sum", "_count"} {
		base, ok := strings.CutSuffix(name, suffix)
		if !ok {
			continue
		}

		if kind := types[base]; kind == "histogram" || kind == "summary" {
			return base
		}
	}

	return ""
}

// floorPrefix names the runtime, process or scrape-handler collector a family
// belongs to; their family list moves with the Go version and the platform, so
// each prefix is one line that says the floor is present.
func floorPrefix(name string) string {
	for _, prefix := range [...]string{"go_", "process_", "promhttp_"} {
		if strings.HasPrefix(name, prefix) {
			return prefix
		}
	}

	return ""
}

// Golden compares got with the file at path, or rewrites the file when
// UPDATE_GOLDEN=1.
func Golden(tb testing.TB, path, got string) {
	tb.Helper()

	if os.Getenv(updateEnv) == "1" { // testinfra:allow the golden-file regeneration switch is not an address
		//nolint:forbidigo // a test helper writing the golden file beside the tests, not into a container
		require.NoError(tb, os.WriteFile(path, []byte(got), 0o600))

		return
	}

	want, err := os.ReadFile(path) //nolint:gosec // the path is the caller's own testdata file
	require.NoError(tb, err, "run with %s=1 to create the golden", updateEnv)
	require.Equal(tb, string(want), got,
		"the exposition shape changed; a rename is intended only where it is deliberate (rewrite with %s=1)",
		updateEnv)
}
