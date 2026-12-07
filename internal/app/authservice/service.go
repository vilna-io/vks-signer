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
	settings  SettingsRepository
	users     UserRepository
	sessions  SessionRepository
	totp      TOTPRepository
	manager   Manager
	hasher    PasswordHasher
	codes     TOTPCodes
	protector TOTPProtector
	signerID  ids.SignerID
	now       func() time.Time
	config    Config
}

// Params is New's argument. It is a struct because eleven positional parameters
// of port types is a call nobody can read, and a transposed pair of them would
// compile.
type Params struct {
	Settings  SettingsRepository
	Users     UserRepository
	Sessions  SessionRepository
	TOTP      TOTPRepository
	Manager   Manager
	Hasher    PasswordHasher
	Codes     TOTPCodes
	Protector TOTPProtector
	SignerID  ids.SignerID
	Now       func() time.Time
	Config    Config
}

func New(params Params) *Service {
	return &Service{
		settings:  params.Settings,
		users:     params.Users,
		sessions:  params.Sessions,
		totp:      params.TOTP,
		manager:   params.Manager,
		hasher:    params.Hasher,
		codes:     params.Codes,
		protector: params.Protector,
		signerID:  params.SignerID,
		now:       params.Now,
		config:    params.Config,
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
