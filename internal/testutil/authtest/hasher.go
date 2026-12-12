package authtest

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

// CheapHasher is a password hasher for tests about something other than the
// password hash: an HTTP flow that signs in a dozen times, a policy matrix.
// The production hasher is memory-hard on purpose, about a second a call under
// the race detector, and a test that does not depend on that cost should not
// pay it. It keeps the production contract a caller can observe: the same input
// checks, a verifier that is not the password, a mismatch that is an answer and
// a malformed verifier that is an error. What it does not keep is the cost, so
// the profile, the bounds on a verifier's parameters and the timing work for an
// absent user stay with the tests of the production hasher.
type CheapHasher struct{}

var _ authservice.PasswordHasher = CheapHasher{}

const cheapPrefix = "cheap$sha256$"

// Hash returns a verifier of password under the production input rules.
func (CheapHasher) Hash(ctx context.Context, password []byte) (string, error) {
	err := ctx.Err()
	if err != nil {
		return "", werr.Wrapf(err, "hashing password")
	}

	err = auth.ValidateNewPassword(password)
	if err != nil {
		return "", werr.Wrapf(err, "hashing password")
	}

	return cheapVerifier(password), nil
}

// Verify checks password against a verifier Hash produced.
func (CheapHasher) Verify(ctx context.Context, verifier string, password []byte) (bool, error) {
	err := ctx.Err()
	if err != nil {
		return false, werr.Wrapf(err, "verifying password")
	}

	err = auth.ValidatePasswordInput(password)
	if err != nil {
		return false, werr.Wrapf(err, "verifying password")
	}

	if !strings.HasPrefix(verifier, cheapPrefix) {
		return false, auth.ErrUnauthorized
	}

	return subtle.ConstantTimeCompare([]byte(verifier), []byte(cheapVerifier(password))) == 1, nil
}

// VerifyDummy has no work to equalize: it applies the input rules and stops.
func (CheapHasher) VerifyDummy(ctx context.Context, password []byte) error {
	_, err := CheapHasher{}.Verify(ctx, cheapPrefix, password)

	return err
}

func cheapVerifier(password []byte) string {
	digest := sha256.Sum256(password)

	return cheapPrefix + hex.EncodeToString(digest[:])
}
