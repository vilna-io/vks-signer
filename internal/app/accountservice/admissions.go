package accountservice

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Admission is the admission door as the ceremony path uses it, in two
// halves.
//
// The split is what keeps a refused admission's evidence. AdmitInTransaction
// writes the account and records nothing about a refusal; RecordAdmissionRefusal
// appends that evidence afterwards, outside the transaction the refusal rolled
// back. *Lifecycle implements both, and Lifecycle.Admit is the same two halves
// composed for a caller that holds no transaction of its own.
type Admission interface {
	AdmitInTransaction(
		ctx context.Context, manifest artifacts.AccountManifest,
	) (*account.Account, *vault.Version, error)
	RecordAdmissionRefusal(
		ctx context.Context, owner *vault.Version, manifest artifacts.AccountManifest, cause error,
	) error
}

// Admissions is the whole local commitment of one account-manifest
// announcement: the account, its first epoch and the Hub-minted attempt over
// them, in ONE transaction.
//
// It is a type of its own rather than a method on Ceremonies because of what
// each of them stands on. Ceremonies is also the startup reconciler's whole
// graph — the storage adapters, the audit chain, the certificate identity —
// and admission needs three things beyond that set: the settings singleton,
// the vault version the manifest names and the backend descriptors this build
// announces. Folding those into Ceremonies would drag the crypto backend into
// a graph that exists to be small.
//
// Kind: worker-facing surface.
type Admissions struct {
	manager    Manager
	admission  Admission
	ceremonies *Ceremonies
}

func NewAdmissions(manager Manager, admission Admission, ceremonies *Ceremonies) *Admissions {
	return &Admissions{manager: manager, admission: admission, ceremonies: ceremonies}
}

// Start admits the announced account and adopts the Hub-minted attempt over
// it, in ONE transaction.
//
// One transaction because the order matters and the failure matters more. The
// conflict and remint checks run FIRST, before a single row is written, so a
// Hub that reused an attempt identifier for different input touches neither
// the account nor the epoch on its way to being refused; and the admission is
// inside the same transaction, so a refusal further down takes the account and
// the epoch with it. Committed separately — admission first, adoption after —
// a refused attempt would leave a PROVISIONING account holding the vault's one
// key-generation slot and a place under the manager's ceiling that nothing
// would ever release.
//
// The admission is not repeated for an account this signer already holds: the
// door converges on the stored row, so a re-announcement of the same manifest
// reaches the foundation check exactly as it did before.
//
// A refused ADMISSION still leaves its evidence, and it cannot leave it inside
// this transaction: the refusal is what rolls the transaction back. So the
// append happens after it, in one of its own, and only for the two refusals
// that have an event at all.
func (a *Admissions) Start(
	ctx context.Context,
	foundation Foundation,
	adoption Adoption,
) (*account.Attempt, error) {
	candidate, err := attemptOf(adoption, a.ceremonies.now())
	if err != nil {
		return nil, werr.Wrapf(err, "adopting the ceremony attempt")
	}

	var (
		adopted *account.Attempt
		owner   *vault.Version
	)

	err = a.manager.Do(ctx, func(ctx context.Context) error {
		lockErr := a.ceremonies.existingAccountIsLive(ctx, candidate.AccountID)
		if lockErr != nil {
			return lockErr
		}

		refusal := a.ceremonies.settleConflict(ctx, candidate, adoption.LiveDeadline, adoption.ParentExpiry)
		if refusal != nil {
			return refusal
		}

		var admitErr error
		_, owner, admitErr = a.admission.AdmitInTransaction(ctx, foundation.Manifest)
		if admitErr != nil {
			return werr.Wrapf(admitErr, "admitting the announced account")
		}

		prepareErr := a.ceremonies.verifyFoundation(ctx, foundation)
		if prepareErr != nil {
			return prepareErr
		}

		var adoptErr error
		adopted, adoptErr = a.ceremonies.adoptAttempt(ctx, candidate)

		return adoptErr
	})
	if err != nil {
		return nil, werr.Wrapf(
			a.admission.RecordAdmissionRefusal(ctx, owner, foundation.Manifest, err),
			"starting the ceremony",
		)
	}

	return adopted, nil
}
