package authcrypto

import "github.com/vilna-io/vks-signer/internal/app/authservice"

var _ authservice.PasswordHasher = (*PasswordHasher)(nil)
var _ authservice.TOTPCodes = (*TOTPCodes)(nil)

// ProvidePasswordHasher binds the crypto adapter to the port the auth service calls.
func ProvidePasswordHasher(hasher *PasswordHasher) authservice.PasswordHasher { return hasher }

// ProvideTOTPCodes binds the crypto adapter to the port the auth service calls.
func ProvideTOTPCodes(codes *TOTPCodes) authservice.TOTPCodes { return codes }
