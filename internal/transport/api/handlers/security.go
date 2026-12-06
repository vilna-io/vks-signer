package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gokern/werr/v2"
	"github.com/ogen-go/ogen/ogenerrors"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

type principalKey struct{}
type activityKey struct{}

func principal(ctx context.Context) auth.Principal {
	value, ok := ctx.Value(principalKey{}).(auth.Principal)
	if !ok {
		return auth.Principal{}
	}

	return value
}
func parseActivity(header http.Header) (bool, error) {
	values := header.Values("X-Signer-Activity")
	if len(values) == 0 {
		return false, nil
	}
	if len(values) != 1 || values[0] != "active" {
		return false, auth.ErrInvalidInput
	}

	return true, nil
}

// CaptureActivity validates before the generated security hook can renew idle.
func (*Handler) CaptureActivity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active, err := parseActivity(r.Header)
		if err != nil {
			problem.Write(w, http.StatusBadRequest, "request.invalid", "the request could not be decoded")

			return
		}
		next.ServeHTTP(authResponseWriter{w}, r.WithContext(context.WithValue(r.Context(), activityKey{}, active)))
	})
}
func (h *Handler) HandleAuth(ctx context.Context, _ oas.OperationName, t oas.Auth) (context.Context, error) {
	active, ok := ctx.Value(activityKey{}).(bool)
	if !ok {
		return ctx, auth.ErrUnauthorized
	}
	p, err := h.auth.Authenticate(ctx, t.Token, active)
	if err != nil {
		return ctx, werr.Wrapf(err, "authenticating bearer")
	}

	return context.WithValue(ctx, principalKey{}, p), nil
}

type authResponseWriter struct{ http.ResponseWriter }

func (w authResponseWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w authResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func authError(err error) error {
	definitions := []struct {
		domain error
		public error
	}{
		{ogenerrors.ErrSecurityRequirementIsNotSatisfied, errorz.AuthUnauthorized},
		{auth.ErrUnauthorized, errorz.AuthUnauthorized}, {auth.ErrForbidden, errorz.AuthForbidden},
		{auth.ErrInvalidInput, errorz.RequestInvalid}, {auth.ErrStateConflict, errorz.AuthStateConflict},
		{auth.ErrPolicyInvalid, errorz.AuthPolicyInvalid}, {auth.ErrPasswordInvalid, errorz.AuthPasswordInvalid},
		{auth.ErrLoginConflict, errorz.UserLoginConflict}, {auth.ErrNotFound, errorz.UserNotFound},
		{auth.ErrOwnerProtected, errorz.UserOwnerProtected},
	}
	for _, definition := range definitions {
		if errors.Is(err, definition.domain) {
			return definition.public
		}
	}

	return err
}
