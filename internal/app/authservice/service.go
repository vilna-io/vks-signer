package authservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

type Manager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(context.Context) error) error
}
type Config struct{ TempPasswordTTL, SessionTTL, SessionIdleTTL, LimitedSessionTTL, TOTPDraftTTL time.Duration }

func (c Config) Validate() error {
	if c.TempPasswordTTL <= 0 || c.SessionTTL <= 0 || c.SessionIdleTTL <= 0 || c.SessionIdleTTL > c.SessionTTL ||
		c.LimitedSessionTTL <= 0 ||
		c.LimitedSessionTTL > c.SessionTTL ||
		c.LimitedSessionTTL > c.TempPasswordTTL ||
		c.TOTPDraftTTL <= 0 ||
		c.TOTPDraftTTL > c.LimitedSessionTTL {
		return auth.ErrInvalidInput
	}

	return nil
}

type Service struct {
	repo      auth.Repository
	manager   Manager
	hasher    auth.PasswordHasher
	codes     auth.TOTPCodes
	protector auth.TOTPProtector
	signerID  ids.SignerID
	now       func() time.Time
	config    Config
}

func New(
	repo auth.Repository,
	manager Manager,
	hasher auth.PasswordHasher,
	codes auth.TOTPCodes,
	protector auth.TOTPProtector,
	signerID ids.SignerID,
	now func() time.Time,
	config Config,
) *Service {
	return &Service{
		repo:      repo,
		manager:   manager,
		hasher:    hasher,
		codes:     codes,
		protector: protector,
		signerID:  signerID,
		now:       now,
		config:    config,
	}
}

const (
	cleanupBatchSize int32 = 100
	tokenBytes       int   = 32
)

func operationError(operation string, err error) error {
	if err == nil {
		return nil
	}

	return werr.Wrapf(err, "auth %s", operation)
}
