package handlers

import (
	"context"

	"github.com/vilna-io/vks-openapi/signer/oas"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	rpcsourceservice "github.com/vilna-io/vks-signer/internal/app/rpcsource_service"
	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontext_service"
	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
	"github.com/vilna-io/vks-signer/internal/view"
)

//nolint:interfacebloat // One cohesive application service owns local credential and session transitions.
type AuthService interface {
	Authenticate(ctx context.Context, token string, activity bool) (auth.Principal, error)
	CreateSession(ctx context.Context, dto auth_service.CreateSessionDTO) (view.AuthIssuedSession, error)
	Current(ctx context.Context, principal auth.Principal) (view.AuthSession, error)
	Logout(ctx context.Context, principal auth.Principal) error
	VerifyTOTP(ctx context.Context, principal auth.Principal, code string) (view.AuthIssuedSession, error)
	Activate(
		ctx context.Context,
		principal auth.Principal,
		dto auth_service.ActivateDTO,
	) (view.AuthIssuedSession, error)
	CreateTOTPSetup(ctx context.Context, principal auth.Principal) (view.AuthTOTPSetup, error)
	ConfirmTOTPSetup(
		ctx context.Context,
		principal auth.Principal,
		dto auth_service.ConfirmSetupDTO,
	) (*view.AuthIssuedSession, error)
	ChangePassword(ctx context.Context, principal auth.Principal, dto auth_service.ChangePasswordDTO) error
	DisableTOTP(ctx context.Context, principal auth.Principal, confirmation auth.Confirmation) error
	ListUsers(ctx context.Context, principal auth.Principal, dto auth_service.ListUsersDTO) (view.AuthUsers, error)
	GetUser(ctx context.Context, principal auth.Principal, userID auth.UserID) (view.AuthUser, error)
	CreateUser(
		ctx context.Context,
		principal auth.Principal,
		dto auth_service.CreateUserDTO,
	) (view.AuthCredentialsIssued, error)
	ResetUser(
		ctx context.Context,
		principal auth.Principal,
		userID auth.UserID,
		confirmation auth.Confirmation,
	) (view.AuthCredentialsIssued, error)
	DeleteUser(ctx context.Context, principal auth.Principal, userID auth.UserID, confirmation auth.Confirmation) error
	GetSettings(ctx context.Context, principal auth.Principal) (view.AuthSettings, error)
	UpdatePolicy(
		ctx context.Context,
		principal auth.Principal,
		policy auth.Policy,
		confirmation *auth.Confirmation,
	) (view.AuthSettings, error)
}
type OwnerActivated func(auth.UserID, int64)

// IdentityReader is the identity surface this package reads. It is
// deliberately the public half only: transport never holds, and cannot ask
// for, a private key.
type IdentityReader interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// PairingService is the whole Hub relationship as this package sees it: the
// committed singleton with the state it stands for, the one in-memory attempt,
// and the three manager actions that move between them. Absence is
// StateUnpaired with a nil projection throughout — an unpaired signer is a
// state, not a failure, and the state is an explicit value rather than
// something this package infers from a nil row.
type PairingService interface {
	Status(ctx context.Context, principal auth.Principal) (pairingservice.StatusResp, error)
	Get(ctx context.Context, principal auth.Principal) (pairingservice.GetResp, error)
	Pending(ctx context.Context, principal auth.Principal) (pairingservice.PendingResp, error)
	BeginAuthenticated(ctx context.Context, principal auth.Principal, token string) (pairingservice.BeginResp, error)
	ConfirmAuthenticated(ctx context.Context, principal auth.Principal) (pairingservice.ConfirmResp, error)
	CancelAuthenticated(ctx context.Context, principal auth.Principal) error
}

// VaultService is the vault half of the manager's surface: the two reads and
// the one action that commits a decision.
//
// Decide takes a verdict rather than a request body. The route fixes which
// verdict it is, and everything else the artifact is built from comes from the
// aggregate the application service loads — there is nothing a caller could
// send that this boundary would be allowed to pass through.
//
// The list takes a state filter rather than carrying a second method for the
// invitation collection: an invitation IS a vault in `invited`,
// and the filter is applied in the database so the page and the
// total are both decided over that slice.
type VaultService interface {
	FindInvitation(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (vaultservice.FindResp, error)
	ListInvitations(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.ListDTO,
	) (vaultservice.ListAndCountResp, error)
	Find(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (vaultservice.FindResp, error)
	ListAndCount(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.ListDTO,
	) (vaultservice.ListAndCountResp, error)
	DecideAuthenticated(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.DecideDTO,
	) (vaultservice.DecideResp, error)
}

// SettingsService is the manager's own settings surface: the name this signer
// announces to a Hub and the ceiling on its accounts. Absence is a nil Item on
// the read — an unwritten row is a state, not a failure, and the one place the
// missing NAME is refused is pairing (a row written with max_accounts alone is
// a perfectly good settings resource).
type SettingsService interface {
	Status(ctx context.Context, principal auth.Principal) (settingsservice.StatusResp, error)
	Get(ctx context.Context, principal auth.Principal) (settingsservice.GetResp, error)
	SetNameAuthenticated(ctx context.Context, principal auth.Principal, raw string) (settingsservice.SetNameResp, error)
	SetMaxAccountsAuthenticated(
		ctx context.Context,
		principal auth.Principal,
		maxAccounts int,
	) (settingsservice.SetMaxAccountsResp, error)
}

// AccountReader is the account half. Accounts have no manager action on this
// surface — the contract's account routes are both reads.
type AccountReader interface {
	Find(ctx context.Context, principal auth.Principal, accountID ids.AccountID) (accountservice.FindResp, error)
	ListAndCount(
		ctx context.Context,
		principal auth.Principal,
		dto accountservice.ListDTO,
	) (accountservice.ListAndCountResp, error)
}

// TransactionService is the signing-intent half, on the same shape as the
// vault surface: two reads and the one action that commits a decision.
type TransactionService interface {
	Find(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (transactionservice.FindResp, error)
	ListAndCount(
		ctx context.Context,
		principal auth.Principal,
		dto transactionservice.ListDTO,
	) (transactionservice.ListAndCountResp, error)
	DecideAuthenticated(
		ctx context.Context,
		principal auth.Principal,
		dto transactionservice.DecideDTO,
	) (transactionservice.DecideResp, error)
}

// AuditEventReader is the append-only evidence half.
type AuditEventReader interface {
	ListAndCount(
		ctx context.Context,
		principal auth.Principal,
		dto auditservice.ListDTO,
	) (auditservice.ListAndCountResp, error)
}

type RPCSourceService interface {
	List(ctx context.Context, principal auth.Principal) ([]rpcsource.Metadata, error)
	Replace(ctx context.Context, principal auth.Principal, dto rpcsourceservice.ReplaceDTO) (rpcsource.Metadata, error)
	Delete(ctx context.Context, principal auth.Principal, chain string) error
}
type TransactionContextService interface {
	Get(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (contextservice.GetResp, error)
}

// Dependencies is what the handler is composed from. It is a struct rather
// than a parameter list because every entry is an interface of the same shape:
// positional arguments there are a swap waiting to type-check.
type Dependencies struct {
	Auth               AuthService
	OwnerActivated     OwnerActivated
	Identity           IdentityReader
	Pairing            PairingService
	Settings           SettingsService
	Vaults             VaultService
	Accounts           AccountReader
	Transactions       TransactionService
	AuditEvents        AuditEventReader
	RPCSources         RPCSourceService
	TransactionContext TransactionContextService
	Lifecycle          *Lifecycle
}

// Handler adapts the generated server interface to this service's application
// calls.
//
// It does NOT embed oas.UnimplementedHandler, and that absence is the design:
// every operation this contract declares is implemented here, so the compiler
// is what enforces completeness. Embedding the fallback would make an
// operation added to the contract compile into a silent 501 instead of a build
// failure naming the method nobody wrote.
type Handler struct {
	auth               AuthService
	ownerActivated     OwnerActivated
	identity           IdentityReader
	pairing            PairingService
	settings           SettingsService
	vaults             VaultService
	accounts           AccountReader
	transactions       TransactionService
	auditEvents        AuditEventReader
	rpcSources         RPCSourceService
	transactionContext TransactionContextService
	lifecycle          *Lifecycle
}

// The compile-time proof of the paragraph above: this assertion is what turns
// a contract operation nobody implemented into a build failure naming it.
var _ oas.Handler = (*Handler)(nil)

func NewHandler(deps Dependencies) *Handler {
	return &Handler{
		auth: deps.Auth, ownerActivated: deps.OwnerActivated,
		identity:           deps.Identity,
		pairing:            deps.Pairing,
		settings:           deps.Settings,
		vaults:             deps.Vaults,
		accounts:           deps.Accounts,
		transactions:       deps.Transactions,
		auditEvents:        deps.AuditEvents,
		rpcSources:         deps.RPCSources,
		transactionContext: deps.TransactionContext,
		lifecycle:          deps.Lifecycle,
	}
}

// NewError converts an error a handler returned into the contract's default
// Problem response. The classification itself belongs to problem, which owns
// every shape this API writes; what belongs here is the generated interface's
// method, so ogen has one to call.
func (*Handler) NewError(_ context.Context, err error) *oas.ProblemStatusCode {
	return problem.ResolveDefault(authError(err))
}
