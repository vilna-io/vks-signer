package decode

import (
	"context"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

type (
	principalKey struct{}
	activityKey  struct{}
)

// WithPrincipal stores the authenticated principal the generated security hook
// accepted, for the handler of the request to read through [Principal].
func WithPrincipal(ctx context.Context, principal auth.Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

// Principal is the authenticated principal of the request: the zero principal
// when none was stored, which no use case authorizes.
func Principal(ctx context.Context) auth.Principal {
	value, ok := ctx.Value(principalKey{}).(auth.Principal)
	if !ok {
		return auth.Principal{}
	}

	return value
}

// WithActivity records whether the request declared itself manager activity, as
// validated by the middleware that read the header.
func WithActivity(ctx context.Context, active bool) context.Context {
	return context.WithValue(ctx, activityKey{}, active)
}

// Activity is the activity the middleware recorded; it is not Valid when no
// middleware ran, which the security hook answers as unauthorized.
func Activity(ctx context.Context) null.Null[bool] {
	active, ok := ctx.Value(activityKey{}).(bool)
	if !ok {
		return null.Null[bool]{}
	}

	return null.From(active)
}
