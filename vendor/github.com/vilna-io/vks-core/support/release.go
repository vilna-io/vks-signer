package support

import (
	"fmt"
	"strconv"
	"strings"
)

// MaxReleaseNumber bounds each number of a release version.
const MaxReleaseNumber = 999999

const (
	maxReleaseDigits = 6
	releaseParts     = 3
	maxReleaseLen    = releaseParts*maxReleaseDigits + releaseParts - 1
)

// Release is a software release version. On the wire it is
// MAJOR.MINOR.PATCH in decimal.
type Release struct {
	Major, Minor, Patch uint64
}

// Line is a minor line: the release version without its patch number.
type Line struct {
	Major, Minor uint64
}

// ParseRelease parses MAJOR.MINOR.PATCH written in decimal without leading
// zeros, a "v" prefix, surrounding space, or a pre-release or build suffix.
// Each number is at most 999999, so the longest accepted input is 20 bytes.
func ParseRelease(s string) (Release, error) {
	if len(s) > maxReleaseLen {
		return Release{}, fmt.Errorf("%w: release is %d bytes, longer than %d", ErrInvalid, len(s), maxReleaseLen)
	}

	parts := strings.Split(s, ".")
	if len(parts) != releaseParts {
		return Release{}, fmt.Errorf("%w: release %q must be MAJOR.MINOR.PATCH", ErrInvalid, s)
	}

	var numbers [releaseParts]uint64

	for i, part := range parts {
		value, ok := parseNumber(part)
		if !ok {
			return Release{}, fmt.Errorf(
				"%w: release %q: %q is not a decimal number from 0 to %d without leading zeros",
				ErrInvalid, s, part, MaxReleaseNumber)
		}

		numbers[i] = value
	}

	return Release{Major: numbers[0], Minor: numbers[1], Patch: numbers[2]}, nil
}

// parseNumber reads digits only: strconv would also accept a sign and
// underscores.
func parseNumber(part string) (uint64, bool) {
	if part == "" || len(part) > maxReleaseDigits || (len(part) > 1 && part[0] == '0') {
		return 0, false
	}

	for _, char := range part {
		if char < '0' || char > '9' {
			return 0, false
		}
	}

	value, err := strconv.ParseUint(part, 10, 32)
	if err != nil || value > MaxReleaseNumber {
		return 0, false
	}

	return value, true
}

// Validate refuses a release with a number above MaxReleaseNumber, which has
// no wire form.
func (r Release) Validate() error {
	if r.Major > MaxReleaseNumber || r.Minor > MaxReleaseNumber || r.Patch > MaxReleaseNumber {
		return fmt.Errorf("%w: release %s has a number above %d", ErrInvalid, r, MaxReleaseNumber)
	}

	return nil
}

// String returns the wire form MAJOR.MINOR.PATCH.
func (r Release) String() string {
	return fmt.Sprintf("%d.%d.%d", r.Major, r.Minor, r.Patch)
}

// Compare returns -1, 0 or 1 as r is before, equal to or after other.
func (r Release) Compare(other Release) int {
	if c := compareNumbers(r.Major, other.Major); c != 0 {
		return c
	}
	if c := compareNumbers(r.Minor, other.Minor); c != 0 {
		return c
	}

	return compareNumbers(r.Patch, other.Patch)
}

// Line returns the minor line r belongs to.
func (r Release) Line() Line {
	return Line{Major: r.Major, Minor: r.Minor}
}

// Compare returns -1, 0 or 1 as l is before, equal to or after other.
func (l Line) Compare(other Line) int {
	if c := compareNumbers(l.Major, other.Major); c != 0 {
		return c
	}

	return compareNumbers(l.Minor, other.Minor)
}

// String returns MAJOR.MINOR, for example "0.10".
func (l Line) String() string {
	return fmt.Sprintf("%d.%d", l.Major, l.Minor)
}

func compareNumbers(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
