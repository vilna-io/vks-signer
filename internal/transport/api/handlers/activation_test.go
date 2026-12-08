package handlers_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

// activatingService answers Activate with the result a test sets.
type activatingService struct {
	*authProjectionService

	err error
}

func (s *activatingService) Activate(
	ctx context.Context,
	p auth.Principal,
	dto authservice.ActivateDTO,
) (view.AuthIssuedSessionView, error) {
	if s.err != nil {
		return view.AuthIssuedSessionView{}, s.err
	}

	return s.authProjectionService.Activate(ctx, p, dto)
}

// TestActivateCurrentSessionAnnouncesTheOwnerAfterSuccessOnly pins that the
// callback that retires the initial owner's credentials file fires once when an
// owner's activation committed, and never when it failed.
func TestActivateCurrentSessionAnnouncesTheOwnerAfterSuccessOnly(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"an activation that committed", nil, 1},
		{"an activation that was refused", werr.Wrap(auth.ErrStateConflict), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, principal, _ := authtest.NewRows(t, time.Now)
			announced := 0
			handler, ctx := authenticatedHandler(
				t,
				&activatingService{
					authProjectionService: &authProjectionService{t: t, principal: principal},
					err:                   tc.err,
				},
				func(auth.UserID, int64) { announced++ },
			)

			_, err := handler.ActivateCurrentSession(
				ctx,
				&oas.ActivateCurrentSessionRequest{Password: "new-password"},
				oas.ActivateCurrentSessionParams{},
			)

			if tc.err != nil {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, tc.want, announced)
		})
	}
}
