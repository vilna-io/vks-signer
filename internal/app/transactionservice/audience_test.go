package transactionservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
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

	_, err := transactionservice.New(transactionservice.Params{
		Authorizer:   nil,
		Auditor:      humanAuditor{},
		DomainMapper: transactionservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		RespMapper:   transactionservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure)

	_, err = transactionservice.New(transactionservice.Params{
		Authorizer:   refusingAuthorizer{},
		Auditor:      nil,
		DomainMapper: transactionservice.NewDomainMapper(),
		Identity:     nil,
		Manager:      nil,
		Repo:         nil,
		RespMapper:   transactionservice.NewRespMapper(),
		Now:          testNow,
	})
	require.ErrorIs(t, err, errorz.BackendFailure)
}
