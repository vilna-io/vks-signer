package pairingservice

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// enrollmentToken keeps the raw credential and its single Hub endpoint.
// Rendering methods redact the credential, and MarshalJSON refuses it.
// fmt can still expose an unexported field without invoking its methods;
// callers must keep this value private, as they do secret.Buf.
type enrollmentToken struct {
	raw      string
	endpoint string
}

// redactedToken is what every rendering of an enrollmentToken produces in
// place of the credential.
const redactedToken = "pairing_service.enrollmentToken(redacted)"

// String implements fmt.Stringer with a fixed redaction, so %v and %s never
// print the raw token.
func (enrollmentToken) String() string { return redactedToken }

// GoString implements fmt.GoStringer with the same redaction, so %#v is safe too.
func (enrollmentToken) GoString() string { return redactedToken }

// Format implements fmt.Formatter, which is what makes the redaction cover
// every verb fmt dispatches to a method for — %+v included — rather than
// only the few Stringer alone would reach.
func (enrollmentToken) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redactedToken)
}

// MarshalJSON refuses accidental credential serialization.
func (enrollmentToken) MarshalJSON() ([]byte, error) {
	// backend.failure, not a pairing code: this is a programming error in
	// whatever tried to marshal, never a state of the pairing itself.
	return nil, werr.Wrapf(errorz.BackendFailure, "enrollment tokens must not be serialized")
}

// tokenPayload is the canonical issuer shape: one endpoint and one secret.
// Any other field, a list of endpoints among them, is refused.
type tokenPayload struct {
	Endpoint string `json:"endpoint"`
	Secret   string `json:"secret"`
}

// parseToken reads a self-describing enrollment token.
//
// Every refusal is the same coded error carrying the same fixed message, and
// none of them names what was parsed: the input IS the credential, so a
// message that explained which field was wrong would be a message that quoted
// part of it. What the manager needs to know is that the token is malformed;
// which byte of it is not a fact this API may repeat.
func parseToken(raw string) (enrollmentToken, error) {
	body, found := strings.CutPrefix(raw, pairing.TokenPrefix)
	if !found || body == "" {
		return enrollmentToken{}, malformedToken()
	}

	decoded, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != body {
		return enrollmentToken{}, malformedToken()
	}

	var payload tokenPayload

	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&payload)
	if err != nil {
		return enrollmentToken{}, malformedToken()
	}

	reencoded, encodeErr := json.Marshal(payload) //nolint:gosec // the canonical token contains its credential
	if encodeErr != nil || !bytes.Equal(reencoded, decoded) {
		return enrollmentToken{}, malformedToken()
	}

	err = validateTokenPayload(payload)
	if err != nil {
		return enrollmentToken{}, err
	}

	return enrollmentToken{
		raw:      raw,
		endpoint: payload.Endpoint,
	}, nil
}

// secretBytes is the enrollment secret's ruled size: 32 random bytes, carried
// as 43 unpadded base64url characters.
//
// The size is what is checked, and the character count is not checked beside
// it, because for unpadded base64url they are the same statement: 32 bytes
// encode to exactly 43 characters and 43 characters decode to exactly 32
// bytes. A second spelling of one rule is a line no change can make wrong.
const secretBytes = 32

// validateTokenPayload follows the issuer's strict endpoint and secret rules.
func validateTokenPayload(payload tokenPayload) error {
	host, port, err := net.SplitHostPort(payload.Endpoint)
	if err != nil || host == "" || port == "" || strings.ContainsAny(payload.Endpoint, "/\\ \t\r\n?#@,;") {
		return malformedToken()
	}
	if strings.HasPrefix(payload.Endpoint, "[") && net.ParseIP(host) == nil {
		return malformedToken()
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return malformedToken()
	}

	return validateSecret(payload.Secret)
}

// validateSecret enforces the ruled shape. This process never interprets the
// secret — it forwards the whole token, and the Hub looks it up — so the shape
// is the only thing it can check, and checking it is what turns a truncated or
// re-encoded credential into a local refusal instead of a Hub round trip.
func validateSecret(value string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != secretBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return malformedToken()
	}

	return nil
}

// malformedToken is the one refusal parsing produces. It wraps the sentinel
// and nothing else — no cause, no input — because the cause of a parse failure
// is a description of the credential that failed.
func malformedToken() error {
	return werr.Wrapf(
		errors.Join(errorz.PairingTokenMalformed, pairing.ErrTokenMalformed),
		"the enrollment token is not a valid vksenroll:v1 credential",
	)
}
