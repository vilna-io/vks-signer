package settings

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Name is the display name this signer announces to a Hub in its SignerHello
// and the manager sets before pairing. It is a label the Hub's catalogue
// keeps, never an identity and never a basis for a decision.
type Name string

// nameMaxRunes matches the contract's maxLength on UpdateSettingsRequest.name
// and the Hub's own rule; the length is counted in runes,
// not bytes, on both sides.
const nameMaxRunes = 64

// ParseName trims surrounding whitespace and requires valid UTF-8 and 1–64 runes.
// Control and format characters, line/paragraph separators and non-ASCII space
// separators are refused: invisible or reordering characters make names ambiguous
// to an operator. Ordinary inner spaces remain valid.
// Case and normalization are preserved so stored and announced names match.
// Check UTF-8 explicitly because range replaces invalid bytes with U+FFFD.
func ParseName(raw string) (Name, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", werr.Wrapf(
			errorz.SignerNameInvalid,
			"the signer name is empty once surrounding whitespace is trimmed",
		)
	}

	if !utf8.ValidString(trimmed) {
		return "", werr.Wrapf(errorz.SignerNameInvalid, "the signer name is not valid UTF-8")
	}

	if count := utf8.RuneCountInString(trimmed); count > nameMaxRunes {
		return "", werr.Wrapf(errorz.SignerNameInvalid, "the signer name must be at most 64 characters, got %d", count)
	}

	for _, r := range trimmed {
		if isRefusedNameRune(r) {
			return "", werr.Wrapf(
				errorz.SignerNameInvalid,
				"the signer name must not contain control, format or non-space separator characters",
			)
		}
	}

	return Name(trimmed), nil
}

// isRefusedNameRune rejects controls, formatting and separator characters except
// the ordinary space permitted inside a name.
func isRefusedNameRune(r rune) bool {
	if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
		return true
	}

	return r != ' ' && unicode.Is(unicode.Zs, r)
}
