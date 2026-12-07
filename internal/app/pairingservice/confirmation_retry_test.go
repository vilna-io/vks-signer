package pairingservice_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

type lostCompletion struct {
	delegate    *stubEnrollment
	submissions []pairing.EnrollmentSubmission
}

func (e *lostCompletion) Begin(ctx context.Context, endpoint, token string) (pairing.EnrollmentBegin, error) {
	return e.delegate.Begin(ctx, endpoint, token)
}

func (e *lostCompletion) Complete(
	ctx context.Context,
	endpoint string,
	submission pairing.EnrollmentSubmission,
) (pairing.EnrollmentCompletion, error) {
	e.submissions = append(e.submissions, submission)
	completed, err := e.delegate.Complete(ctx, endpoint, submission)
	if err != nil {
		return completed, err
	}
	if len(e.submissions) == 1 {
		return pairing.EnrollmentCompletion{}, werr.Wrapf(
			errors.Join(pairing.ErrHubUnavailable, pairing.ErrEnrollmentTransient),
			"completion acknowledgement lost",
		)
	}

	return completed, nil
}
func TestCompleteRetriesLostResponseInCurrentConfirmation(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	remote := &lostCompletion{delegate: fixture.enrollment}
	service := testNew(t, testDeps{
		attempt:    fixture.attempt,
		auditor:    fixture.auditor,
		enrollment: remote,
		identity:   fixture.identity,
		manager:    fixture.manager,
		repo:       fixture.repo,
		respMapper: pairingservice.NewRespMapper(),
		ttl:        attemptTTL,
		now:        fixture.clock.Now,
	})
	_, err := service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	_, err = service.Confirm(t.Context())
	require.NoError(t, err)
	require.Len(t, remote.submissions, 2)
	require.Equal(t, remote.submissions[0], remote.submissions[1], "retry must reuse the same signed proof")
	require.Len(t, fixture.repo.inserted, 1)
	require.Len(t, fixture.auditor.events, 1)
	require.Nil(t, service.Pending().Item)
}

func TestConfirmationPreparationCannotExtendLocalApprovalDeadline(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	fixture.identity.onSign = func() { fixture.clock.advance(attemptTTL + time.Second) }
	_, err = fixture.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrEnrollmentExpired)
	require.Zero(t, fixture.enrollment.completeCalls, "an expired local approval cannot start Complete")
	require.Empty(t, fixture.repo.inserted)
	require.Nil(t, fixture.service.Pending().Item)
}

func TestCompletedBeginUsesBoundedLocalWindowAndStillRequiresApproval(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	fixture.enrollment.completed = true
	fixture.enrollment.expiresAt = fixture.clock.now.Add(-time.Hour)
	begin, err := fixture.service.Begin(t.Context(), fixture.token)
	require.NoError(t, err)
	require.Equal(t, fixture.clock.now.Add(attemptTTL), begin.Item.ExpiresAt)
	require.Empty(t, fixture.repo.inserted, "completed remote registration must not auto-adopt local trust")
	_, err = fixture.service.Confirm(t.Context())
	require.NoError(t, err)
	require.Len(t, fixture.repo.inserted, 1)
}

func TestBeginRechecksFirstUseExpiryAfterExchange(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	fixture.enrollment.expiresAt = fixture.clock.now.Add(time.Second)
	fixture.enrollment.onBegin = func() { fixture.clock.advance(2 * time.Second) }
	_, err := fixture.service.Begin(t.Context(), fixture.token)
	require.ErrorIs(t, err, pairing.ErrEnrollmentExpired)
	require.Nil(t, fixture.service.Pending().Item)
}
