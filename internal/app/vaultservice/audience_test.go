package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type refusingAuthorizer struct{}

func (refusingAuthorizer) Authorize(
	context.Context, auth.Principal, auth.Action, []auth.UserID,
) (auth.Actor, error) {
	return auth.Actor{}, errTestDouble
}

// The management surface is built only with an authorizer and with an auditor
// that can attribute a human actor.
func TestManagementServiceNeedsAnAuthorizerAndAHumanAuditor(t *testing.T) {
	t.Parallel()

	_, err := vaultservice.NewAuthenticated(
		nil, &testAuditor{}, vaultservice.NewDomainMapper(), nil, nil, nil, vaultservice.NewRespMapper(), testNow,
	)
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = vaultservice.NewAuthenticated(
		refusingAuthorizer{}, onlyAppends{}, vaultservice.NewDomainMapper(), nil, nil, nil,
		vaultservice.NewRespMapper(), testNow,
	)
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// The service the signer process builds for announcements has no authorizer,
// and every management call on it fails closed before it touches anything.
func TestServiceWithoutAnAuthorizerRefusesEveryManagementCall(t *testing.T) {
	t.Parallel()

	automatic := vaultservice.New(
		&testAuditor{}, vaultservice.NewDomainMapper(), nil, nil, nil, vaultservice.NewRespMapper(), testNow,
	)
	vaultID := ids.VaultID(uuid.New())

	_, err := automatic.Find(t.Context(), auth.Principal{}, vaultID)
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = automatic.ListAndCount(t.Context(), auth.Principal{}, vaultservice.ListDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = automatic.FindInvitation(t.Context(), auth.Principal{}, vaultID)
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = automatic.ListInvitations(t.Context(), auth.Principal{}, vaultservice.ListDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = automatic.DecideAuthenticated(t.Context(), auth.Principal{}, vaultservice.DecideDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// onlyAppends can append a link but cannot attribute it to a human.
type onlyAppends struct{}

func (onlyAppends) Append(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return nil, errTestDouble
}
