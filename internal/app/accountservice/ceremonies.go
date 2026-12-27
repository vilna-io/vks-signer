package accountservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Ceremonies is the signer process's half of this package: everything a Hub
// control announcement about an account commits.
//
// It is a second type beside Service rather than more methods on it because
// the two answer to different processes. Service serves the manager's HTTP
// surface; Ceremonies is driven by the Hub session and owns writes the API
// never makes — adopting a Hub-minted attempt, recording what an attempt
// produced, accepting a certificate and activating an epoch. Each is one short
// transaction that persists the response and the transition it belongs to
// together.

// Accounts is the account projection, read and written.
type Accounts interface {
	Create(ctx context.Context, value *account.Account, epoch *account.Epoch) (created, vaultHeld bool, err error)
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	UpdateProjection(ctx context.Context, value *account.Account) (int64, error)
}

// Epochs is the lifecycle of each generation of shares.
type Epochs interface {
	Insert(ctx context.Context, value *account.Epoch) (bool, error)
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Epoch, bool, error)
	GetLockByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Epoch, bool, error)
	UpdateState(ctx context.Context, value *account.Epoch) (int64, error)
	QuarantineWithQuarantinedMaterial(ctx context.Context, updatedAt time.Time) (int64, error)
}

// Attempts is the adopted-attempt table.
type Attempts interface {
	Insert(ctx context.Context, value *account.Attempt) (bool, error)
	GetByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	GetLockByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	UpdateOutcome(ctx context.Context, value *account.Attempt) (int64, error)
	MarkNonTerminalNativeStateLost(ctx context.Context, endedAt time.Time) (int64, error)
	SelectOthersForKind(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
		kind account.AttemptKind,
		attemptID ids.AttemptID,
	) ([]*account.Attempt, error)
}

// SelfTestLoss is the self-tests of transfer tries, as a restart sees them:
// MarkNonTerminalNativeStateLost moves every pending or running one to
// native_state_lost in the caller's unit and reports how many it moved. The
// tries, their key attestations, the counts and the restored shares are not
// touched.
type SelfTestLoss interface {
	MarkNonTerminalNativeStateLost(ctx context.Context, at time.Time) (int64, error)
}

// SigningLeftBehind is the transactions table as a restart sees it:
// FailSigningLeftBehind fails, in the caller's unit and under the code, every
// signing transaction bound to a key epoch its account left whose signing
// attempt is still pending or running, and reports how many it failed.
type SigningLeftBehind interface {
	FailSigningLeftBehind(ctx context.Context, code string, now time.Time) (int64, error)
}

// Materials is the sealed local share of one account epoch.
type Materials interface {
	Insert(ctx context.Context, value *account.Material) (bool, error)
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Material, bool, error)
	GetLockByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Material, bool, error)
	UpdateState(ctx context.Context, value *account.Material) (int64, error)
	QuarantinePending(ctx context.Context, updatedAt time.Time) (int64, error)
}

// Certificates is the append-only certificate of one account epoch,
// stored with this signer's own acceptance of it.
type Certificates interface {
	Insert(ctx context.Context, value *account.Certificate) (bool, error)
	GetByAccountIDAndKeyEpoch(
		ctx context.Context,
		accountID ids.AccountID,
		keyEpoch int64,
	) (*account.Certificate, bool, error)
}

// OutermostManager opens a read-write unit of its own and refuses a context
// that already carries one: an acceptance is answered to the Hub once the unit
// that stores it committed.
type OutermostManager interface {
	DoOutermost(ctx context.Context, fn func(ctx context.Context) error) error
}

// VaultLocker takes a vault's row lock inside the open unit; false when the
// node holds no row of the vault.
type VaultLocker interface {
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
}

// Acceptances is the node's acceptance of each account at its mark, one row
// per account. GetLock and Raise run inside the unit that holds the account's
// vault row.
type Acceptances interface {
	Get(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error)
	GetLock(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error)
	Raise(ctx context.Context, a account.Acceptance) (bool, error)
}

// CertificateIdentity is the narrowest identity capability accepting a
// certificate needs: who this signer is, and one signature over the canonical
// acceptance body. It cannot sign any other domain.
type CertificateIdentity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignCertificateAcceptance(
		ctx context.Context,
		value domainsigner.CertificateAcceptanceCanonical,
	) ([]byte, error)
}

// Ceremonies owns the signer-side account ceremony writes.
//
// Kind: worker-facing surface.
type Ceremonies struct {
	manager      Manager
	outermost    OutermostManager
	vaults       VaultLocker
	acceptances  Acceptances
	accounts     Accounts
	epochs       Epochs
	attempts     Attempts
	materials    Materials
	certificates Certificates
	auditor      AuditAppender
	identity     CertificateIdentity
	selfTests    SelfTestLoss
	leftBehind   SigningLeftBehind
	now          func() time.Time
}

// CeremoniesParams is Ceremonies' constructor argument. It is a struct
// because a long list of positional parameters, most of them repositories,
// is a call nobody can read, and a transposed pair of them would compile.
type CeremoniesParams struct {
	Manager Manager
	// Outermost, Vaults and Acceptances are what accepting a certificate
	// stores under: a unit of its own, the account's vault row and its
	// acceptance row.
	Outermost    OutermostManager
	Vaults       VaultLocker
	Acceptances  Acceptances
	Accounts     Accounts
	Epochs       Epochs
	Attempts     Attempts
	Materials    Materials
	Certificates Certificates
	Auditor      AuditAppender
	Identity     CertificateIdentity
	// SelfTests are the self-tests of transfer tries, whose live ones the
	// restart marks lost beside the ceremony attempts. Required by
	// ReconcileNativeState.
	SelfTests SelfTestLoss
	// LeftBehind are the signing transactions of a key epoch their account
	// left, which the restart closes before it ends the attempts they sign
	// under. Required by ReconcileNativeState.
	LeftBehind SigningLeftBehind
	Now        func() time.Time
}

func NewCeremonies(params CeremoniesParams) *Ceremonies {
	return &Ceremonies{
		manager:      params.Manager,
		outermost:    params.Outermost,
		vaults:       params.Vaults,
		acceptances:  params.Acceptances,
		accounts:     params.Accounts,
		epochs:       params.Epochs,
		attempts:     params.Attempts,
		materials:    params.Materials,
		certificates: params.Certificates,
		auditor:      params.Auditor,
		identity:     params.Identity,
		selfTests:    params.SelfTests,
		leftBehind:   params.LeftBehind,
		now:          params.Now,
	}
}

// Account reads the account projection a ceremony runs against.
//
// It is the signer process's own read of the row, sitting beside the other
// three below rather than on the manager's Service: the caller is the Hub
// session's worker, and what it needs is the aggregate — the state it may
// still act on, the manifest axes to compare — not the projection a manager
// receives. The manager's own read is Service.Find, which answers with a view
// and turns absence into the public NotFound sentinel.
func (c *Ceremonies) Account(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	value, found, err := c.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account projection")
	}

	return value, found, nil
}

// Attempt reads one adopted attempt.
func (c *Ceremonies) Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	value, found, err := c.attempts.GetByAttemptID(ctx, attemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the ceremony attempt")
	}

	return value, found, nil
}

// Epoch reads one account epoch.
func (c *Ceremonies) Epoch(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Epoch, bool, error) {
	value, found, err := c.epochs.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account epoch")
	}

	return value, found, nil
}

// Material reads the sealed local share of one account epoch.
func (c *Ceremonies) Material(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, bool, error) {
	value, found, err := c.materials.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the key material")
	}

	return value, found, nil
}

// Certificate reads the stored certificate of one account epoch, together with
// this signer's own acceptance of it.
func (c *Ceremonies) Certificate(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Certificate, bool, error) {
	value, found, err := c.certificates.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account certificate")
	}

	return value, found, nil
}
