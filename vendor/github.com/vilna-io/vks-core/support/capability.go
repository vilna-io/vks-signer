package support

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/vilna-io/vks-core/protocol"
)

const (
	// MaxCapabilities is the most capabilities one signer may announce.
	MaxCapabilities = 64

	// MaxCapabilityBytes is the longest capability name in bytes.
	MaxCapabilityBytes = 64
)

// Capabilities both sides of the relay know by name. A peer may announce
// others; a well-formed name this build has never seen is still valid.
const (
	VaultAcceptV1     Capability = "vault.accept.v1"
	AccountDKGV1      Capability = "account.dkg.v1"
	AccountActivateV1 Capability = "account.activate.v1"
	TransactionSignV1 Capability = "transaction.sign.v1"
	VaultReviseV1     Capability = "vault.revise.v1"
	AccountBackupV1   Capability = "account.backup.v1"
	AccountRestoreV1  Capability = "account.restore.v1"
)

var capabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z0-9]+)+\.v[1-9][0-9]*$`)

// Capability names one versioned thing a signer can do, for example
// "transaction.sign.v1". Knowing a name is a compatibility signal only; it
// never grants permission.
type Capability string

// Set is a set of capabilities.
type Set map[Capability]struct{}

// ParseCapability checks the capability format and returns the name. Only a
// malformed name fails; a name this build has never seen is accepted.
func ParseCapability(s string) (Capability, error) {
	if len(s) > MaxCapabilityBytes {
		return "", fmt.Errorf("%w: capability is longer than %d bytes", ErrInvalid, MaxCapabilityBytes)
	}

	if !capabilityPattern.MatchString(s) {
		return "", fmt.Errorf("%w: capability %q is malformed", ErrInvalid, s)
	}

	return Capability(s), nil
}

// NormalizeCapabilities parses every name and returns them sorted in byte
// order. It refuses more than MaxCapabilities entries and any duplicate; it
// never drops an entry. Empty input gives an empty, non-nil slice.
func NormalizeCapabilities(names []string) ([]Capability, error) {
	if len(names) > MaxCapabilities {
		return nil, fmt.Errorf("%w: %d capabilities exceed the limit of %d", ErrInvalid, len(names), MaxCapabilities)
	}

	out := make([]Capability, 0, len(names))

	for _, name := range names {
		parsed, err := ParseCapability(name)
		if err != nil {
			return nil, err
		}

		out = append(out, parsed)
	}

	slices.Sort(out)

	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, fmt.Errorf("%w: duplicate capability %q", ErrInvalid, out[i])
		}
	}

	return out, nil
}

// CapabilitySet returns the set of the given capabilities.
func CapabilitySet(c []Capability) Set {
	set := make(Set, len(c))
	for _, capability := range c {
		set[capability] = struct{}{}
	}

	return set
}

// Has reports whether c is in the set.
func (s Set) Has(c Capability) bool {
	_, ok := s[c]

	return ok
}

// Missing returns the required capabilities that are not in the set, in the
// order asked. It returns an empty, non-nil slice when nothing is missing.
func (s Set) Missing(required ...Capability) []Capability {
	missing := []Capability{}

	for _, capability := range required {
		if !s.Has(capability) {
			missing = append(missing, capability)
		}
	}

	return missing
}

// FamilyV1 returns the capability for a chain family, "family.<id>.v1". It
// does not check that the family is known.
func FamilyV1(f protocol.Family) Capability {
	return Capability("family." + string(f) + ".v1")
}
