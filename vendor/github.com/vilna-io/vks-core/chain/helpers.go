package chain

import (
	"fmt"

	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
)

// ValidateAccount checks an account against the vocabulary it claims: the
// suite must be the one the account's format derives from the protocol
// table, and the public key must be a well-formed key of that suite.
//
// It retires the per-family suite comparisons -- a family stopped receiving
// a suite from its callers the moment Account learned to carry Format,
// because the suite is a fact of the dictionary, not of the family. The
// families' own refusal texts survive as the shared sentinels here.
func ValidateAccount(acc Account) error {
	want, ok := protocol.SuiteOf(acc.Format)
	if !ok {
		return fmt.Errorf("%w: format %q derives no single-key suite", ErrUnsupportedAddressFormat, acc.Format)
	}

	if acc.Suite != want {
		return fmt.Errorf("%w: format %q wants %q, the account carries %q",
			ErrSuiteMismatch, acc.Format, want, acc.Suite)
	}

	err := suiteProfile(acc.Format, want).ValidatePublicKey(acc.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: validating the account's public key: %w", ErrPublicKeyMalformed, err)
	}

	return nil
}

// suiteProfile returns the key profile a format's suite is checked with. The
// panic is unreachable from declared formats: TestEverySuiteTheTableNamesHasAKeyProfile
// walks the whole table and fails if a row ever names a suite keyprofile
// does not know, so the disagreement between the two packages surfaces as a
// test failure rather than as a panic in production. It is a panic, not an
// error, because a caller could do nothing with the answer: the vocabulary
// itself is inconsistent, which is the same class of build-time mistake the
// old registry's duplicate-registration panic named.
func suiteProfile(format protocol.AddressFormat, suite protocol.Suite) keyprofile.Profile {
	profile, ok := keyprofile.For(suite)
	if !ok {
		panic(fmt.Sprintf("chain: format %q names suite %q, which has no key profile", format, suite))
	}

	return profile
}

// AdmitAccount checks the served address format before network admission.
// A foreign format returns ErrUnsupportedAddressFormat; a chain ID outside
// that format's networks, including an empty ID, returns ErrChainGIDUnsupported.
//
// Both Set.Resolve and direct family operations use this gate. It checks only
// format and network; callers must separately validate the account's key.
func AdmitAccount(f Family, acc Account, chainGID string) error {
	nets, ok := f.Networks(acc.Format)
	if !ok {
		return fmt.Errorf("%w: format %q is not a format this family serves",
			ErrUnsupportedAddressFormat, acc.Format)
	}

	if !nets.Contains(chainGID) {
		return fmt.Errorf("%w: %q is not a chain id format %q may be used on",
			ErrChainGIDUnsupported, chainGID, acc.Format)
	}

	return nil
}
