package auth

import (
	"context"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

type PasswordHasher interface {
	Hash(ctx context.Context, password []byte) (string, error)
	Verify(ctx context.Context, phc string, password []byte) (bool, error)
	// VerifyDummy performs the same bounded work for absent or deleted users.
	VerifyDummy(ctx context.Context, password []byte) error
}
type TOTPCodes interface {
	GenerateSecret() ([]byte, error)
	EnrollmentURI(secret []byte, signerID ids.SignerID, login string) (string, error)
	MatchStep(secret []byte, code string, now time.Time) (int64, error)
}
type TOTPProtector interface {
	SealTOTP(ctx context.Context, binding TOTPBinding, plaintext []byte) ([]byte, error)
	OpenTOTP(ctx context.Context, binding TOTPBinding, ciphertext []byte) (*secretbuf.Buf, error)
}

// Repository participates in the existing ambient transaction. Every lock and
// mutation requires Manager.Do; listing and count share DoConsistentRead.
//
//nolint:interfacebloat // One transaction-bound persistence port owns the four auth tables.
type Repository interface {
	GetSettings(ctx context.Context) (Settings, error)
	LockSettings(ctx context.Context, exclusive bool) (Settings, error)
	GetUser(ctx context.Context, userID UserID) (*User, error)
	GetUserByLogin(ctx context.Context, login string) (*User, error)
	LockUsers(ctx context.Context, userIDs []UserID) ([]User, error)
	GetSessionByVerifier(ctx context.Context, verifier [32]byte) (*Session, error)
	LockSession(ctx context.Context, sessionID SessionID) (*Session, error)
	InsertUser(ctx context.Context, user User) error
	UpdateUser(ctx context.Context, user User) error
	InsertSession(ctx context.Context, session Session) error
	TouchSession(ctx context.Context, sessionID SessionID, version int64, now time.Time, idleExpiresAt time.Time) error
	DeleteSession(ctx context.Context, sessionID SessionID) error
	DeleteUserSessions(ctx context.Context, userID UserID) error
	DeleteAllSessions(ctx context.Context) error
	GetActiveTOTP(ctx context.Context, userID UserID) (*TOTP, error)
	GetDraft(ctx context.Context, sessionID SessionID, generationID GenerationID) (*TOTP, error)
	ReplaceDraft(ctx context.Context, totp TOTP) error
	PutActiveTOTP(ctx context.Context, totp TOTP) error
	DeleteUserTOTP(ctx context.Context, userID UserID) error
	DeleteAllTOTP(ctx context.Context) error
	AdvanceTOTPStep(ctx context.Context, generationID GenerationID, step int64) error
	UpdateSettings(ctx context.Context, settings Settings) error
	CleanupExpired(ctx context.Context, now time.Time, limit int32) error
	ListUsers(ctx context.Context, pager paging.Pager[UserOrderBy]) ([]User, error)
	CountUsers(ctx context.Context) (int64, error)
}
