package auth

import "errors"

// These typed sentinels carry no credential-specific diagnostic. The HTTP
// boundary maps them to its curated public problem vocabulary.
var (
	ErrNotFound        = errors.New("auth: user not found")
	ErrOwnerProtected  = errors.New("auth: owner protected")
	ErrLoginConflict   = errors.New("auth: login conflict")
	ErrInvalidInput    = errors.New("auth: invalid input")
	ErrUnauthorized    = errors.New("auth: unauthorized")
	ErrForbidden       = errors.New("auth: forbidden")
	ErrStateConflict   = errors.New("auth: state conflict")
	ErrPolicyInvalid   = errors.New("auth: invalid policy")
	ErrPasswordInvalid = errors.New("auth: invalid password")
)
