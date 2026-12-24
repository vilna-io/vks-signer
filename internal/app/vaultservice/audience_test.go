package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type refusingAuthorizer struct{}

func (refusingAuthorizer) Authorize(
	context.Context, auth.Principal, auth.Action, []auth.UserID,
) (auth.Actor, error) {
	return auth.Actor{}, errTestDouble
}

type humanAuditor struct{}

func (humanAuditor) AppendWithActor(
	context.Context, audit.Subject, audit.EventType, string, time.Time, audit.Actor,
) (*audit.Event, error) {
	return nil, errTestDouble
}

// The management surface is built only with an authorizer and with an auditor
// that attributes a human actor; the announcement ingress is a type of its own
// that needs neither.
func TestManagementServiceNeedsAnAuthorizerAndAHumanAuditor(t *testing.T) {
	t.Parallel()

	_, err := vaultservice.New(vaultservice.Params{
		Authorizer:   nil,
		Auditor:      humanAuditor{},
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = vaultservice.New(vaultservice.Params{
		Authorizer:   refusingAuthorizer{},
		Auditor:      nil,
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = vaultservice.New(vaultservice.Params{
		Authorizer:   refusingAuthorizer{},
		Auditor:      humanAuditor{},
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		Invitations:  nil,
		Accounts:     nil,
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure, "a vault read needs the invitation store and the accounts")

	_, err = vaultservice.New(vaultservice.Params{
		Authorizer:   refusingAuthorizer{},
		Auditor:      humanAuditor{},
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		Invitations:  repoInvitations{},
		Accounts:     noAccounts{},
		BackupFacts:  nil,
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure, "an invitation read needs the backup facts")
}
