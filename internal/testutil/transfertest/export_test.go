package transfertest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// BuildWorldOf makes a world through every ceremony, for t alone.
func BuildWorldOf(t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout) *World {
	t.Helper()

	return realWorldOf(t, parties, rule, layout)
}

// NewWorldBackdated is NewWorldOf of a variant built with its clock moved
// back by by.
func NewWorldBackdated(
	t *testing.T, by time.Duration, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
) *World {
	t.Helper()

	return builtWorldOf(t, parties, rule, layout, pgtest.Backdated(by)).open(t)
}

// KeptWorldOf is what the build of the variant keeps for every test of the
// binary.
func KeptWorldOf(t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout) any {
	t.Helper()

	return builtWorldOf(t, parties, rule, layout)
}

// KeyFilesOfWorld is the master key file of every party the build of the
// variant keeps, in the run directory.
func KeyFilesOfWorld(
	t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
) []string {
	t.Helper()

	kept := builtWorldOf(t, parties, rule, layout)
	files := make([]string, 0, len(kept.parties))

	for _, party := range kept.parties {
		files = append(files, party.party.KeyFile())
	}

	return files
}

// LineageOf is the hash of every version of w's lineage, first to current.
func LineageOf(w *World) []string {
	hashes := make([]string, 0, len(w.lineage))
	for _, entry := range w.lineage {
		hashes = append(hashes, entry.Manifest.Hash())
	}

	return hashes
}

// MintedOf is the time of the last round id w minted.
func MintedOf(w *World) time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.minted
}

func builtWorldOf(
	t *testing.T, parties int, rule func([]backuptest.Party) accessrule.Rule, layout Layout,
	options ...pgtest.BuildOption,
) keptWorld {
	t.Helper()

	kept, built := builtWorld(t, parties, rule, layout, options...)
	require.True(t, built, "the rule is not one a world is built once for")

	return kept
}
