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

// Role is what a local user may do: the owner manages users and the node, an
// operator works within what the owner grants.
//
// ENUM(owner, operator)
//
//go:generate go tool go-enum --values
type Role string

// UserState is a user's lifecycle: pending until the temporary password is
// replaced, active afterwards, deleted for good. The moves between them are the
// commands of User.
//
// ENUM(pending, active, deleted)
type UserState string

// SessionState is how far a session got: a limited session carries a user to
// the factor or password step it still owes, and only an authenticated one
// reaches the protected operations.
//
// ENUM(activation_required, TOTPRequired=totp_required, TOTPSetupRequired=totp_setup_required, authenticated)
type SessionState string

// Policy is whether a second factor is off, allowed or demanded of every user.
//
// ENUM(disabled, optional, required)
type Policy string

// Action names fixed application operations, not configurable permissions.
//
// ENUM(read_work, decide_transaction, manage_node, manage_users, read_audit, manage_credentials)
type Action string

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

// InitializationState is how far this signer's local access got: no owner yet,
// an owner provisioned over an older install, or the initial owner in place.
//
// ENUM(fresh_pending, legacy_pending, provisioned)
type InitializationState string

// UserOrderBy is the closed storage-order vocabulary for the user list.
//
// ENUM(created_at, login)
type UserOrderBy string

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

// ConfirmationKind is the factor a sensitive operation is confirmed with.
//
// ENUM(password, TOTP=totp)
type ConfirmationKind string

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
	if (user.State == UserStatePending) != (session.State == SessionStateActivationRequired) {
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
	return user.State != UserStateDeleted && user.Role.IsValid() && user.State.IsValid() && !user.ID.IsZero()
}
func validPrincipalSession(session Session, user User) bool {
	return session.UserID == user.ID && session.CredentialsVersion > 0 &&
		session.CredentialsVersion == user.CredentialsVersion &&
		session.State.IsValid() &&
		!session.ID.IsZero()
}
