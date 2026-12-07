package responder

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The announcement responder owns the request and result types of the ports it
// reaches the application through, and the application services own theirs.
// The adapters below are the one place the two vocabularies meet: each method
// copies fields and calls through, with no decision of its own.

// admissionsAdapter translates the responder's admission request.
type admissionsAdapter struct{ admissions *accountservice.Admissions }

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a admissionsAdapter) Start(
	ctx context.Context,
	foundation workersannouncementresponder.Foundation,
	adoption workersannouncementresponder.Adoption,
) (*account.Attempt, error) {
	return a.admissions.Start(
		ctx,
		accountservice.Foundation(foundation),
		accountservice.Adoption(adoption),
	)
}

// ceremoniesAdapter translates the four ceremony calls whose request types
// differ; every other method is the service's own.
type ceremoniesAdapter struct{ *accountservice.Ceremonies }

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a ceremoniesAdapter) Adopt(
	ctx context.Context,
	adoption workersannouncementresponder.Adoption,
) (*account.Attempt, error) {
	return a.Ceremonies.Adopt(
		ctx,
		accountservice.Adoption(adoption),
	)
}

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a ceremoniesAdapter) Succeed(
	ctx context.Context,
	outcome workersannouncementresponder.Outcome,
) (*account.Attempt, error) {
	return a.Ceremonies.Succeed(
		ctx,
		accountservice.Outcome(outcome),
	)
}

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a ceremoniesAdapter) Accept(
	ctx context.Context,
	acceptance workersannouncementresponder.CertificateAcceptance,
) (*account.Certificate, error) {
	return a.Ceremonies.Accept(
		ctx,
		accountservice.Certification(acceptance),
	)
}

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a ceremoniesAdapter) Activate(ctx context.Context, activation workersannouncementresponder.Activation) error {
	return a.Ceremonies.Activate(
		ctx,
		accountservice.Activation(activation),
	)
}

// closerAdapter translates the closure the account service answers.
type closerAdapter struct{ service *accountservice.Lifecycle }

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a closerAdapter) Close(
	ctx context.Context,
	accountID ids.AccountID,
	manifestHash string,
	reason string,
) (workersannouncementresponder.Closure, error) {
	closure, err := a.service.Close(ctx, accountID, manifestHash, reason)

	return workersannouncementresponder.Closure{
		Outcome: workersannouncementresponder.ClosureOutcome(closure.Outcome),
		Account: closure.Account,
	}, err
}

// transactionsAdapter translates the two signing calls whose request types
// differ; the announcement and attempt calls are the service's own.
type transactionsAdapter struct {
	*transactionservice.Announcements
}

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a transactionsAdapter) AdoptSigning(
	ctx context.Context,
	adoption workersannouncementresponder.SigningAdoption,
) (*account.Attempt, error) {
	return a.Announcements.AdoptSigning(
		ctx,
		transactionservice.AdoptionDTO(adoption),
	)
}

//nolint:wrapcheck // the service's own wrapped error, passed through unchanged.
func (a transactionsAdapter) CompleteSigning(
	ctx context.Context,
	completion workersannouncementresponder.SigningCompletion,
) error {
	return a.Announcements.CompleteSigning(
		ctx,
		transactionservice.ResultDTO(completion),
	)
}
