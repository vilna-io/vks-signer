// Package appinfo holds build-time identity, stamped via -ldflags and read
// only on the composition path (cmd's --version fast path, entrypoints'
// startup logging).
package appinfo

import (
	"fmt"
	"os"
)

// Name identifies this service in its binaries' telemetry and in the
// service catalog.
const Name = "vks-signer"

// Set by -ldflags at build time; the zero values are what a `go run` sees.
//
//nolint:gochecknoglobals // -ldflags -X can only target package-level string variables
var (
	// Version is the release version of this build.
	Version = "dev"

	// Commit is the full git commit of this build.
	Commit = "none"

	// BuildTime is the build timestamp in UTC, RFC 3339.
	BuildTime = "unknown"
)

// Info is build-time identity, read only on the composition path.
type Info struct {
	Name      string
	Version   string
	Commit    string
	BuildTime string
}

// Current returns this build's identity.
func Current() Info { return Info{Name: Name, Version: Version, Commit: Commit, BuildTime: BuildTime} }

// String returns a human-readable summary of this build's identity.
func String() string {
	info := Current()

	return fmt.Sprintf("version=%s commit=%s build_time=%s", info.Version, info.Commit, info.BuildTime)
}

// VersionRequested reports whether the process was invoked for build identity only.
func VersionRequested() bool {
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			return true
		}
	}

	return false
}

// PrintVersion writes the build identity to standard output.
func PrintVersion() {
	_, _ = os.Stdout.WriteString(Current().Name + " " + String() + "\n")
}
