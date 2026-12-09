package authservice

import (
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// publicDefinitions maps the domain's refusals onto the public vocabulary, in
// the order the first match wins. auth.ErrStateConflict is the one sentinel with
// two meanings, and the operation says which: it is AuthStateConflict here and
// UserStateInvalid for the two operations on another user (userOperationError).
//
//nolint:gochecknoglobals // a read-only table of sentinels, the reason this file exists.
var publicDefinitions = []struct {
	domain error
	public *errorz.Error
}{
	{auth.ErrUnauthorized, errorz.AuthUnauthorized},
	{auth.ErrForbidden, errorz.AuthForbidden},
	{auth.ErrInvalidInput, errorz.RequestInvalid},
	{auth.ErrStateConflict, errorz.AuthStateConflict},
	{auth.ErrPolicyInvalid, errorz.AuthPolicyInvalid},
	{auth.ErrPasswordInvalid, errorz.AuthPasswordInvalid},
	{auth.ErrLoginConflict, errorz.UserLoginConflict},
	{auth.ErrNotFound, errorz.UserNotFound},
	{auth.ErrOwnerProtected, errorz.UserOwnerProtected},
}

// publicError adds the public classification of a domain refusal in front of
// the error, keeping the chain behind it. An error no definition names is
// returned as it is: it is unclassified, and the boundary reports it.
func publicError(err error) error {
	if err == nil {
		return nil
	}

	for _, definition := range publicDefinitions {
		if errors.Is(err, definition.domain) {
			return werr.Wrap(errors.Join(definition.public, err))
		}
	}

	return err
}

// userOperationError is publicError for an operation on another user, where a
// state conflict is the user's state (UserStateInvalid) and takes precedence
// over every other refusal in the chain.
func userOperationError(err error) error {
	if errors.Is(err, auth.ErrStateConflict) {
		return werr.Wrap(errors.Join(errorz.UserStateInvalid, err))
	}

	return publicError(err)
}
