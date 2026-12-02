package settings_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The rule is byte-for-byte the Hub's own: trim surrounding
// whitespace, 1–64 runes, none of them a control, format, line/paragraph
// separator or non-space separator character. Anything either side accepts
// and the other refuses is a name the manager sets here and the Hub silently
// mangles, so the table spells every edge both ways.
func TestParseName(t *testing.T) {
	t.Parallel()

	// The non-ASCII prefix below is nine runes; seven repeats plus one rune is the
	// boundary value — measured in runes, not bytes, like the rule itself.
	sixtyFour := strings.Repeat("операции-", 7) + "я"

	valid := []struct {
		name string
		raw  string
		want settings.Name
	}{
		{name: "plain", raw: "signer-01", want: "signer-01"},
		{name: "surrounding whitespace is trimmed", raw: " \t signer-01 \n ", want: "signer-01"},
		{name: "non-ASCII passes through unchanged", raw: "Вилна-операционист", want: "Вилна-операционист"},
		{name: "exactly sixty-four runes", raw: sixtyFour, want: settings.Name(sixtyFour)},
		{name: "an ordinary inner space is accepted", raw: "owner node", want: "owner node"},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := settings.ParseName(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "only whitespace", raw: " \t\n "},
		{name: "sixty-five runes", raw: sixtyFour + "a"},
		{name: "a NUL byte", raw: "signer-\x00 01"},
		{name: "an escape byte", raw: "signer-\x1b01"},
		{name: "a control byte between letters", raw: "signer\x0101"},
		// range would decode the bad byte as U+FFFD, which is not a control
		// character; only an explicit validity check refuses it.
		{name: "bytes that are not UTF-8", raw: "signer-\xff01"},
		// Reject invisible or reordering characters that make names ambiguous.
		{name: "a zero-width space (U+200B)", raw: "owner\u200bnode"},
		{name: "a byte order mark (U+FEFF)", raw: "owner\ufeffnode"},
		{name: "a right-to-left override (U+202E)", raw: "owner\u202enode"},
		{name: "a no-break space (U+00A0) inside the name", raw: "owner\u00a0node"},
		{name: "a line separator (U+2028)", raw: "owner\u2028node"},
		{name: "a soft hyphen (U+00AD)", raw: "owner\u00adnode"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := settings.ParseName(tc.raw)
			require.Error(t, err)

			require.ErrorIs(t, err, errorz.SignerNameInvalid,
				"the refusal must carry the registry's classification")
			require.Empty(t, got)
		})
	}
}
