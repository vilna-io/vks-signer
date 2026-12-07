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

// Repository participates in the existing ambient transaction. Every lock and
// mutation requires Manager.Do; listing and count share DoConsistentRead.
//
//nolint:interfacebloat // One transaction-bound persistence port owns the four auth tables.
type Repository interface {
	GetSettings(ctx context.Context) (auth.Settings, error)
	LockSettings(ctx context.Context, exclusive bool) (auth.Settings, error)
	GetUser(ctx context.Context, userID auth.UserID) (*auth.User, error)
	GetUserByLogin(ctx context.Context, login string) (*auth.User, error)
	LockUsers(ctx context.Context, userIDs []auth.UserID) ([]auth.User, error)
	GetSessionByVerifier(ctx context.Context, verifier [32]byte) (*auth.Session, error)
	LockSession(ctx context.Context, sessionID auth.SessionID) (*auth.Session, error)
	InsertUser(ctx context.Context, user auth.User) error
	UpdateUser(ctx context.Context, user auth.User) error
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
	GetActiveTOTP(ctx context.Context, userID auth.UserID) (*auth.TOTP, error)
	GetDraft(ctx context.Context, sessionID auth.SessionID, generationID auth.GenerationID) (*auth.TOTP, error)
	ReplaceDraft(ctx context.Context, totp auth.TOTP) error
	PutActiveTOTP(ctx context.Context, totp auth.TOTP) error
	DeleteUserTOTP(ctx context.Context, userID auth.UserID) error
	DeleteAllTOTP(ctx context.Context) error
	AdvanceTOTPStep(ctx context.Context, generationID auth.GenerationID, step int64) error
	UpdateSettings(ctx context.Context, settings auth.Settings) error
	CleanupExpired(ctx context.Context, now time.Time, limit int32) error
	ListUsers(ctx context.Context, pager paging.Pager[auth.UserOrderBy]) ([]auth.User, error)
	CountUsers(ctx context.Context) (int64, error)
}
