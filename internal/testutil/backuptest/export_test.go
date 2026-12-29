package backuptest

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// AccountWindow and VersionWindow are the windows the fixture's account
// manifests and vault versions stay open for after they are made.
const (
	AccountWindow = accountWindow
	VersionWindow = versionWindow
)

// CertifiedNodeBackdated is CertifiedNode of a variant built with its clock
// moved back by by.
func CertifiedNodeBackdated(t *testing.T, by time.Duration, variant NodeVariant) Node {
	t.Helper()

	return builtNode(t, variant, pgtest.Backdated(by)).open(t)
}

// KeptNodeOf is what the build of variant keeps for every test of the binary.
func KeptNodeOf(t *testing.T, variant NodeVariant) any {
	t.Helper()

	return builtNode(t, variant)
}

// KeyFilesOf is the master key file of every party the build of variant
// keeps, in the run directory.
func KeyFilesOf(t *testing.T, variant NodeVariant) []string {
	t.Helper()

	kept := builtNode(t, variant)
	files := make([]string, 0, len(kept.parties))

	for _, party := range kept.parties {
		files = append(files, party.keyFile)
	}

	return files
}

// KeyFileOf is p's master key file.
func KeyFileOf(p Party) string { return filepath.Join(p.dataDir, masterKeyFile) }

// Invited reports whether p was invited, as a newcomer, to the version with
// vaultHash.
func Invited(p Party, vaultHash string) bool {
	_, ok := p.lineages.invitation(vaultHash)

	return ok
}

// Knows reports whether p holds the version with vaultHash.
func Knows(p Party, vaultHash string) bool {
	_, ok := p.lineages.lineageOf(vaultHash)

	return ok
}
