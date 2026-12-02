package authcrypto

import "github.com/vilna-io/vks-signer/internal/domain/auth"

var _ auth.PasswordHasher = (*PasswordHasher)(nil)
var _ auth.TOTPCodes = (*TOTPCodes)(nil)

// ProvidePasswordHasher binds the crypto adapter to the domain port.
func ProvidePasswordHasher(hasher *PasswordHasher) auth.PasswordHasher { return hasher }

// ProvideTOTPCodes binds the crypto adapter to the domain port.
func ProvideTOTPCodes(codes *TOTPCodes) auth.TOTPCodes { return codes }
