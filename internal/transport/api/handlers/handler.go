package handlers

import (
	"context"

	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/hubsupportservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
	"github.com/vilna-io/vks-signer/internal/view"
)

//nolint:interfacebloat // One cohesive application service owns local credential and session transitions.
type AuthService interface {
	Authenticate(ctx context.Context, token string, activity bool) (auth.Principal, error)
	CreateSession(ctx context.Context, dto authservice.CreateSessionDTO) (view.AuthIssuedSessionView, error)
	Current(ctx context.Context, principal auth.Principal) (view.AuthSessionView, error)
	Logout(ctx context.Context, principal auth.Principal) error
	VerifyTOTP(ctx context.Context, principal auth.Principal, code string) (view.AuthIssuedSessionView, error)
	Activate(
		ctx context.Context,
		principal auth.Principal,
		dto authservice.ActivateDTO,
	) (view.AuthIssuedSessionView, error)
	CreateTOTPSetup(ctx context.Context, principal auth.Principal) (view.AuthTOTPSetupView, error)
	ConfirmTOTPSetup(
		ctx context.Context,
		principal auth.Principal,
		dto authservice.ConfirmSetupDTO,
	) (*view.AuthIssuedSessionView, error)
	ChangePassword(ctx context.Context, principal auth.Principal, dto authservice.ChangePasswordDTO) error
	DisableTOTP(ctx context.Context, principal auth.Principal, confirmation auth.Confirmation) error
	ListUsers(
		ctx context.Context, principal auth.Principal, dto authservice.ListUsersDTO,
	) (authservice.ListUsersResp, error)
	GetUser(ctx context.Context, principal auth.Principal, userID auth.UserID) (view.AuthUserView, error)
	CreateUser(
		ctx context.Context,
		principal auth.Principal,
		dto authservice.CreateUserDTO,
	) (view.AuthCredentialsIssuedView, error)
	ResetUser(
		ctx context.Context,
		principal auth.Principal,
		userID auth.UserID,
		confirmation auth.Confirmation,
	) (view.AuthCredentialsIssuedView, error)
	DeleteUser(ctx context.Context, principal auth.Principal, userID auth.UserID, confirmation auth.Confirmation) error
	GetSettings(ctx context.Context, principal auth.Principal) (view.AuthSettingsView, error)
	UpdatePolicy(
		ctx context.Context,
		principal auth.Principal,
		policy auth.Policy,
		confirmation *auth.Confirmation,
	) (view.AuthSettingsView, error)
}

// StatusService is the manager's status read: one call that assembles
// everything the status shows, so transport only spells it.
type StatusService interface {
	Get(ctx context.Context, principal auth.Principal) (statusservice.StatusResp, error)
}

// HubSupportService is the Hub support read: what this signer announced, the
// paired Hub's answer and the latest verified policy, in one call.
type HubSupportService interface {
	Get(ctx context.Context, principal auth.Principal) (hubsupportservice.GetResp, error)
}

// PairingService is the whole Hub relationship as this package sees it: the
// committed singleton with the state it stands for, the one in-memory attempt,
// and the three manager actions that move between them. Absence is
// StateUnpaired with a nil projection throughout — an unpaired signer is a
// state, not a failure, and the state is an explicit value rather than
// something this package infers from a nil row.
type PairingService interface {
	Hub(ctx context.Context, principal auth.Principal) (pairingservice.HubResp, error)
	BeginAuthenticated(ctx context.Context, principal auth.Principal, token string) (pairingservice.BeginResp, error)
	ConfirmAuthenticated(ctx context.Context, principal auth.Principal) (pairingservice.ConfirmResp, error)
	CancelAuthenticated(ctx context.Context, principal auth.Principal) error
}

// VaultService is the vault half of the manager's surface: the vault reads,
// the invitation reads, the two decisions on an invitation, the revocation
// of an acceptance and the confirmation of this signer's own removal.
//
// Each decision is its own route, so the route fixes the verdict, and
// everything the signed artifact is built from comes from what the
// application service loads. What a caller sends is what the managers
// confirmed -- before they accept a later version, that a participant did
// not accept the version they revoke, the hash of the version they leave
// the vault with -- which the service compares with what the node stored
// itself; for a vault's first version it reads none of it.
//
// The invitation list is its own read, over the first versions of vaults and
// the later versions' invitations, filtered by the shown state in the
// database so the page and the total are both decided over that slice.
type VaultService interface {
	FindInvitation(
		ctx context.Context,
		principal auth.Principal,
		invitationID ids.InvitationID,
	) (vaultservice.InvitationResp, error)
	ListInvitations(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.ListDTO,
	) (vaultservice.ListInvitationsResp, error)
	Find(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (vaultservice.FindResp, error)
	ListAndCount(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.ListDTO,
	) (vaultservice.ListAndCountResp, error)
	AcceptInvitation(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.AcceptDTO,
	) (vaultservice.InvitationResp, error)
	RejectInvitation(
		ctx context.Context,
		principal auth.Principal,
		invitationID ids.InvitationID,
	) (vaultservice.InvitationResp, error)
	RevokeInvitation(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.RevokeDTO,
	) (vaultservice.InvitationResp, error)
	ConfirmRemoval(
		ctx context.Context,
		principal auth.Principal,
		dto vaultservice.ConfirmRemovalDTO,
	) (vaultservice.FindResp, error)
}

// SettingsService is the manager's own settings surface: the name this signer
// announces to a Hub and the ceiling on its accounts. The Hub's half of the
// row reaches the manager through the status, not through here. Absence is a nil Item on
// the read — an unwritten row is a state, not a failure, and the one place the
// missing NAME is refused is pairing (a row written with max_accounts alone is
// a perfectly good settings resource).
type SettingsService interface {
	Get(ctx context.Context, principal auth.Principal) (settingsservice.GetResp, error)
	Update(
		ctx context.Context,
		principal auth.Principal,
		dto settingsservice.UpdateDTO,
	) (settingsservice.UpdateResp, error)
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
	Status             StatusService
	HubSupport         HubSupportService
	Pairing            PairingService
	Settings           SettingsService
	Vaults             VaultService
	Accounts           AccountReader
	Transactions       TransactionService
	AuditEvents        AuditEventReader
	RPCSources         RPCSourceService
	TransactionContext TransactionContextService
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
	status             StatusService
	hubSupport         HubSupportService
	pairing            PairingService
	settings           SettingsService
	vaults             VaultService
	accounts           AccountReader
	transactions       TransactionService
	auditEvents        AuditEventReader
	rpcSources         RPCSourceService
	transactionContext TransactionContextService
}

// The compile-time proof of the paragraph above: this assertion is what turns
// a contract operation nobody implemented into a build failure naming it.
var _ oas.Handler = (*Handler)(nil)

// New composes the handler from the application ports in deps.
func New(deps Dependencies) *Handler {
	return &Handler{
		auth:               deps.Auth,
		status:             deps.Status,
		hubSupport:         deps.HubSupport,
		pairing:            deps.Pairing,
		settings:           deps.Settings,
		vaults:             deps.Vaults,
		accounts:           deps.Accounts,
		transactions:       deps.Transactions,
		auditEvents:        deps.AuditEvents,
		rpcSources:         deps.RPCSources,
		transactionContext: deps.TransactionContext,
	}
}

// NewError converts an error a handler returned into the contract's default
// Problem response. The classification itself belongs to problem, which owns
// every shape this API writes; what belongs here is the generated interface's
// method, so ogen has one to call.
func (*Handler) NewError(ctx context.Context, err error) *oas.ProblemStatusCode {
	return problem.ResolveDefault(ctx, err)
}
