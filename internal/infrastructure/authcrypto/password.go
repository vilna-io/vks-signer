package authcrypto

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/alexedwards/argon2id"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

// dummyPHC is a fixed, valid absent-user verifier with the same cost as a
// real password. Its key is synthetic; it carries no user's credential.
const dummyPHC = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type PasswordHasher struct {
	verify func(string, string) (bool, error)
}

func NewPasswordHasher() *PasswordHasher {
	return &PasswordHasher{verify: argon2id.ComparePasswordAndHash}
}

func (*PasswordHasher) Hash(ctx context.Context, password []byte) (string, error) {
	contextErr := ctx.Err()
	if contextErr != nil {
		return "", werr.Wrapf(contextErr, "hashing password")
	}
	validationErr := auth.ValidateNewPassword(password)
	if validationErr != nil {
		return "", werr.Wrapf(validationErr, "hashing password")
	}
	encoded, err := argon2id.CreateHash(
		string(password),
		&argon2id.Params{
			Memory:      passwordMemory,
			Iterations:  passwordIterations,
			Parallelism: passwordParallelism,
			SaltLength:  passwordSaltBytes,
			KeyLength:   passwordKeyBytes,
		},
	)
	if err != nil {
		return "", werr.Wrapf(err, "hashing password")
	}
	err = ctx.Err()
	if err != nil {
		return "", werr.Wrapf(err, "hashing password")
	}

	return encoded, nil
}
func (h *PasswordHasher) Verify(ctx context.Context, phc string, password []byte) (bool, error) {
	contextErr := ctx.Err()
	if contextErr != nil {
		return false, werr.Wrapf(contextErr, "verifying password")
	}
	validationErr := auth.ValidatePasswordInput(password)
	if validationErr != nil {
		return false, werr.Wrapf(validationErr, "verifying password")
	}
	if !validPHC(phc) {
		return false, auth.ErrUnauthorized
	}
	ok, err := h.verify(string(password), phc)
	if err != nil {
		return false, auth.ErrUnauthorized
	}
	err = ctx.Err()
	if err != nil {
		return false, werr.Wrapf(err, "verifying password")
	}

	return ok, nil
}

// Check every allocation-driving parameter before the wrapper decodes or
// derives anything. Canonical raw base64 also refuses ambiguous encodings.
func validPHC(phc string) bool {
	if len(phc) > maxPHCBytes {
		return false
	}
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" ||
		parts[3] != "m=65536,t=3,p=1" {
		return false
	}

	return validEncodedSize(parts[4], passwordSaltBytes, maxPasswordSaltBytes) &&
		validEncodedSize(parts[5], passwordKeyBytes, passwordKeyBytes)
}

// VerifyDummy performs absent-user timing work without returning a credential
// decision. Applications always return unauthorized after successful work.
func (h *PasswordHasher) VerifyDummy(ctx context.Context, password []byte) error {
	_, err := h.Verify(ctx, dummyPHC, password)

	return err
}

const maxPHCBytes = 512

func validEncodedSize(encoded string, minSize, maxSize int) bool {
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(encoded)

	return err == nil && len(decoded) >= minSize && len(decoded) <= maxSize &&
		base64.RawStdEncoding.EncodeToString(decoded) == encoded
}

const (
	passwordMemory       = 65536
	passwordIterations   = 3
	passwordParallelism  = 1
	passwordSaltBytes    = 16
	maxPasswordSaltBytes = 32
	passwordKeyBytes     = 32
)
