package authservice

import (
	"context"
	"time"

	"github.com/gokern/paging"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

type PasswordHasher interface {
	Hash(ctx context.Context, password []byte) (string, error)
	Verify(ctx context.Context, phc string, password []byte) (bool, error)
	// VerifyDummy performs the same bounded work for absent or deleted users.
	VerifyDummy(ctx context.Context, password []byte) error
}
type TOTPCodes interface {
	GenerateSecret() ([]byte, error)
	EnrollmentURI(seed []byte, signerID ids.SignerID, login string) (string, error)
	MatchStep(seed []byte, code string, now time.Time) (int64, error)
}
type TOTPProtector interface {
	SealTOTP(ctx context.Context, binding auth.TOTPBinding, plaintext []byte) ([]byte, error)
	OpenTOTP(ctx context.Context, binding auth.TOTPBinding, ciphertext []byte) (*secret.Buf, error)
}

// The four auth tables are four ports, not one: a use case names the table it
// reads or writes. Each participates in the existing ambient transaction: every
// lock and mutation requires Manager.Do; listing and count share
// DoConsistentRead.

// SettingsRepository is the auth_settings singleton.
type SettingsRepository interface {
	GetSettings(ctx context.Context) (auth.Settings, error)
	LockSettings(ctx context.Context, exclusive bool) (auth.Settings, error)
	UpdateSettings(ctx context.Context, settings auth.Settings) error
}

// UserRepository is the auth_users table.
type UserRepository interface {
	GetUser(ctx context.Context, userID auth.UserID) (*auth.User, bool, error)
	GetUserByLogin(ctx context.Context, login string) (*auth.User, bool, error)
	LockUsers(ctx context.Context, userIDs []auth.UserID) ([]auth.User, error)
	InsertUser(ctx context.Context, user auth.User) error
	UpdateUser(ctx context.Context, user auth.User) error
	ListUsers(ctx context.Context, pager paging.Pager[auth.UserOrderBy]) ([]auth.User, error)
	CountUsers(ctx context.Context) (int64, error)
}

// SessionRepository is the auth_sessions table. CleanupExpired is its one
// wider method: one sweep also locks the owning users without waiting and
// deletes their expired TOTP drafts.
type SessionRepository interface {
	GetSessionByVerifier(ctx context.Context, verifier [32]byte) (*auth.Session, bool, error)
	LockSession(ctx context.Context, sessionID auth.SessionID) (*auth.Session, bool, error)
	InsertSession(ctx context.Context, session auth.Session) error
	TouchSession(
		ctx context.Context,
		sessionID auth.SessionID,
		version int64,
		now time.Time,
		idleExpiresAt time.Time,
	) error
	DeleteSession(ctx context.Context, sessionID auth.SessionID) error
	DeleteUserSessions(ctx context.Context, userID auth.UserID) error
	DeleteAllSessions(ctx context.Context) error
	CleanupExpired(ctx context.Context, now time.Time, limit int32) error
}

// TOTPRepository is the auth_totp table: the active factor and the draft that
// precedes it.
type TOTPRepository interface {
	GetActiveTOTP(ctx context.Context, userID auth.UserID) (*auth.TOTP, bool, error)
	GetDraft(ctx context.Context, sessionID auth.SessionID, generationID auth.GenerationID) (*auth.TOTP, bool, error)
	ReplaceDraft(ctx context.Context, totp auth.TOTP) error
	PutActiveTOTP(ctx context.Context, totp auth.TOTP) error
	DeleteUserTOTP(ctx context.Context, userID auth.UserID) error
	DeleteAllTOTP(ctx context.Context) error
	AdvanceTOTPStep(ctx context.Context, generationID auth.GenerationID, step int64) error
}
