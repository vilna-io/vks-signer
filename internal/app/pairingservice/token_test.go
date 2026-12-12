//nolint:testpackage // exercises the unexported parseToken and the redactedToken placeholder, so a malformed token's text is shown never to reach an error.
package pairingservice

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// mintTestToken builds a well-formed vksenroll:v1 token the same way the Hub
// does, without depending on the external test package's own mintTokenFor
// (this file's package is pairingservice, not pairingservice_test, because
// it reaches enrollmentToken's unexported fields).
func mintTestToken(t *testing.T, endpoint, secret string) string {
	t.Helper()

	payload, err := json.Marshal(map[string]string{
		"endpoint": endpoint,
		"secret":   base64.RawURLEncoding.EncodeToString([]byte(secret)),
	})
	require.NoError(t, err)

	return pairing.TokenPrefix + base64.RawURLEncoding.EncodeToString(payload)
}

// Secret tokens must redact every intercepted formatting verb and refuse JSON
// serialization. Check exact redaction text rather than absence of a substring,
// which could miss a truncated or re-encoded leak. Formatter also covers numeric
// verbs that Stringer and GoStringer do not. fmt handles %T and %p before custom
// formatting methods, so those are outside this assertion.
func TestEnrollmentTokenDoesNotLeakThroughFormattingOrJSON(t *testing.T) {
	t.Parallel()

	const secret = "HOSTILE-ENROLLMENT-SECRET-32BYTE"
	raw := mintTestToken(t, "hub.internal:9443", secret)
	token, err := parseToken(raw)
	require.NoError(t, err)

	rendered := map[string]string{
		"%v":  fmt.Sprintf("%v", token),
		"%s":  fmt.Sprintf("%s", token),
		"%#v": fmt.Sprintf("%#v", token),
		"%+v": fmt.Sprintf("%+v", token),
		"%q":  fmt.Sprintf("%q", token),
		"%d":  fmt.Sprintf("%d", token),
		"%x":  fmt.Sprintf("%x", token),
		"%X":  fmt.Sprintf("%X", token),
		"%b":  fmt.Sprintf("%b", token),
		"%o":  fmt.Sprintf("%o", token),
		"%c":  fmt.Sprintf("%c", token),
		"%U":  fmt.Sprintf("%U", token),
	}
	for verb, got := range rendered {
		if got != redactedToken {
			require.Fail(t, "assertion failed", "%s on enrollmentToken rendered %q, want %q", verb, got, redactedToken)
		}
	}

	_, err = json.Marshal(token)
	require.Error(t, err, "json.Marshal(enrollmentToken) succeeded; it must fail loudly instead of emitting the token")
}
