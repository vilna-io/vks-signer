package auth

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

type UserID = ids.UserID
type SessionID = ids.SessionID
type GenerationID = ids.GenerationID

type Role string

const (
	RoleOwner    Role = "owner"
	RoleOperator Role = "operator"
)

func (r Role) Valid() bool { return r == RoleOwner || r == RoleOperator }

type UserState string

const (
	UserPending UserState = "pending"
	UserActive  UserState = "active"
	UserDeleted UserState = "deleted"
)

func (s UserState) Valid() bool { return s == UserPending || s == UserActive || s == UserDeleted }

type SessionState string

const (
	SessionActivationRequired SessionState = "activation_required"
	SessionTOTPRequired       SessionState = "totp_required"
	SessionTOTPSetupRequired  SessionState = "totp_setup_required"
	SessionAuthenticated      SessionState = "authenticated"
)

func (s SessionState) Valid() bool {
	return s == SessionActivationRequired || s == SessionTOTPRequired || s == SessionTOTPSetupRequired ||
		s == SessionAuthenticated
}

type Policy string

const (
	PolicyDisabled Policy = "disabled"
	PolicyOptional Policy = "optional"
	PolicyRequired Policy = "required"
)

func (p Policy) Valid() bool {
	return p == PolicyDisabled || p == PolicyOptional || p == PolicyRequired
}

// Action names fixed application operations, not configurable permissions.
type Action string

const (
	ActionReadWork          Action = "read_work"
	ActionDecideTransaction Action = "decide_transaction"
	ActionManageNode        Action = "manage_node"
	ActionManageUsers       Action = "manage_users"
	ActionReadAudit         Action = "read_audit"
	ActionManageCredentials Action = "manage_credentials"
)

func (a Action) Valid() bool {
	switch a {
	case ActionReadWork,
		ActionDecideTransaction,
		ActionManageNode,
		ActionManageUsers,
		ActionReadAudit,
		ActionManageCredentials:
		return true
	default:
		return false
	}
}

type User struct {
	// HasTOTP is a derived read projection, never factor verification authority.
	HasTOTP            bool
	ID                 UserID
	Login              string
	Role               Role
	State              UserState
	PasswordPHC        string
	TemporaryExpiresAt null.Null[time.Time]
	CredentialsVersion int64
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type Session struct {
	ID                 SessionID
	UserID             UserID
	TokenVerifier      [32]byte
	State              SessionState
	CredentialsVersion int64
	CreatedAt          time.Time
	ExpiresAt          time.Time
	IdleExpiresAt      time.Time
}

type InitializationState string

const (
	InitializationFreshPending  InitializationState = "fresh_pending"
	InitializationLegacyPending InitializationState = "legacy_pending"
	InitializationProvisioned   InitializationState = "provisioned"
)

type UserOrderBy string

const (
	UserOrderByCreatedAt UserOrderBy = "created_at"
	UserOrderByLogin     UserOrderBy = "login"
)

type Settings struct {
	InitializationState InitializationState
	InitialOwnerID      UserID
	ProvisionedAt       null.Null[time.Time]
	Policy              Policy
	PolicyVersion       int64
}

// TOTP is an encrypted active generation or a session-bound draft. A zero
// SessionID denotes active; persistence enforces exclusive active/draft shape.
type TOTP struct {
	GenerationID     GenerationID
	UserID           UserID
	SessionID        SessionID
	Ciphertext       []byte
	ExpiresAt        null.Null[time.Time]
	LastAcceptedStep null.Null[int64]
}

type ConfirmationKind string

const (
	ConfirmationPassword ConfirmationKind = "password"
	ConfirmationTOTP     ConfirmationKind = "totp"
)

type Confirmation struct {
	Kind     ConfirmationKind
	Password []byte
	Code     string
}
type Actor struct {
	UserID        UserID
	LoginSnapshot string
}
type TOTPBinding struct {
	SignerID     ids.SignerID
	UserID       UserID
	GenerationID GenerationID
}

// Principal is a verified snapshot. Only the auth application constructs it
// after checking credentials; every protected operation reauthorizes it.
type Principal struct {
	sessionID          SessionID
	userID             UserID
	credentialsVersion int64
	role               Role
	state              SessionState
	login              string
}

func NewPrincipal(session Session, user User) (Principal, error) {
	if !validPrincipalUser(user) || !validPrincipalSession(session, user) {
		return Principal{}, ErrUnauthorized
	}
	if (user.State == UserPending) != (session.State == SessionActivationRequired) {
		return Principal{}, ErrUnauthorized
	}
	_, err := NormalizeLogin(user.Login)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}

	return Principal{
		sessionID:          session.ID,
		userID:             user.ID,
		credentialsVersion: session.CredentialsVersion,
		role:               user.Role,
		state:              session.State,
		login:              user.Login,
	}, nil
}
func (p Principal) SessionID() SessionID      { return p.sessionID }
func (p Principal) UserID() UserID            { return p.userID }
func (p Principal) CredentialsVersion() int64 { return p.credentialsVersion }
func (p Principal) Role() Role                { return p.role }
func (p Principal) State() SessionState       { return p.state }
func (p Principal) Login() string             { return p.login }

// NormalizeLogin preserves the display login at its caller and returns only
// the ASCII comparison key. Whitespace is refused, never trimmed.
func NormalizeLogin(login string) (string, error) {
	if len(login) < 1 || len(login) > 64 {
		return "", ErrInvalidInput
	}
	for i := range len(login) {
		c := login[i]
		if asciiAlphanumeric(c) {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}

		return "", ErrInvalidInput
	}

	return strings.ToLower(login), nil
}

// ValidatePasswordInput bounds any credential before KDF work. Login of an
// existing credential deliberately has no new-password minimum.
func ValidatePasswordInput(password []byte) error {
	if len(password) > 4096 || !utf8.Valid(password) || utf8.RuneCount(password) > 1024 {
		return ErrInvalidInput
	}

	return nil
}
func ValidateNewPassword(password []byte) error {
	err := ValidatePasswordInput(password)
	if err != nil {
		return err
	}
	if utf8.RuneCount(password) < minPasswordRunes {
		return ErrInvalidInput
	}

	return nil
}

const minPasswordRunes = 8

func asciiAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
func validPrincipalUser(user User) bool {
	return user.State != UserDeleted && user.Role.Valid() && user.State.Valid() && !user.ID.IsZero()
}
func validPrincipalSession(session Session, user User) bool {
	return session.UserID == user.ID && session.CredentialsVersion > 0 &&
		session.CredentialsVersion == user.CredentialsVersion &&
		session.State.Valid() &&
		!session.ID.IsZero()
}
