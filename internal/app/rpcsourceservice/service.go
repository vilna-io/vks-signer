package rpcsourceservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type Manager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
}
type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}
type Repository interface {
	List(ctx context.Context) ([]rpcsource.Metadata, error)
	Replace(ctx context.Context, source rpcsource.Source) error
	Delete(ctx context.Context, chain string) error
}
type Auditor interface {
	AppendWithActor(ctx context.Context, subject audit.Subject, eventType audit.EventType, payloadHash string,
		occurredAt time.Time, actor audit.Actor) (*audit.Event, error)
}
type Service struct {
	manager    Manager
	authorizer Authorizer
	repo       Repository
	protector  Protector
	auditor    Auditor
	signerID   ids.SignerID
	now        func() time.Time
}

// Protector is the local RPC configuration purpose of the key custodian, never
// root custody.
type Protector interface {
	SealRPCSource(ctx context.Context, binding rpcsource.Binding, config rpcsource.Config) ([]byte, error)
	OpenRPCSource(ctx context.Context, binding rpcsource.Binding, ciphertext []byte) (rpcsource.Config, error)
}

// Params is New's argument. It is a struct because seven positional parameters
// of port types is a call nobody can read, and a transposed pair of them would
// compile.
type Params struct {
	Manager    Manager
	Authorizer Authorizer
	Repo       Repository
	Protector  Protector
	Auditor    Auditor
	SignerID   ids.SignerID
	Now        func() time.Time
}

func New(params Params) *Service {
	return &Service{
		manager:    params.Manager,
		authorizer: params.Authorizer,
		repo:       params.Repo,
		protector:  params.Protector,
		auditor:    params.Auditor,
		signerID:   params.SignerID,
		now:        params.Now,
	}
}

func (s *Service) List(ctx context.Context, principal auth.Principal) ([]rpcsource.Metadata, error) {
	var out []rpcsource.Metadata
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return werr.Wrapf(authorizeErr, "authorizing RPC metadata read")
		}
		var readErr error
		out, readErr = s.repo.List(ctx)
		if readErr != nil {
			return werr.Wrapf(readErr, "reading RPC metadata")
		}

		return nil
	})
	if err != nil {
		return nil, werr.Wrapf(err, "listing RPC sources")
	}

	return out, nil
}
func (s *Service) Replace(ctx context.Context, principal auth.Principal, dto ReplaceDTO) (rpcsource.Metadata, error) {
	var result rpcsource.Metadata
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var replaceErr error
		result, replaceErr = s.storeReplacement(ctx, principal, dto)

		return replaceErr
	})
	if err != nil {
		return rpcsource.Metadata{}, werr.Wrapf(err, "replacing RPC source")
	}

	return result, nil
}

func (s *Service) Delete(ctx context.Context, principal auth.Principal, chain string) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		actor, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return werr.Wrapf(authorizeErr, "authorizing RPC deletion")
		}
		if !rpcsource.ValidChain(chain) {
			return werr.Wrapf(errorz.RequestInvalid, "invalid chain identifier")
		}
		writeErr := s.repo.Delete(ctx, chain)
		if writeErr != nil {
			return werr.Wrapf(writeErr, "deleting RPC source")
		}
		_, auditErr := s.auditor.AppendWithActor(ctx, audit.NoSubject(), audit.EventTypeRPCSourceDeleted, "", s.now(),
			audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot})
		if auditErr != nil {
			return werr.Wrapf(auditErr, "auditing RPC deletion")
		}

		return nil
	})
	if err != nil {
		return werr.Wrapf(err, "deleting RPC source")
	}

	return nil
}

// storeReplacement runs inside Replace's authorization/storage/audit transaction.
func (s *Service) storeReplacement(
	ctx context.Context,
	principal auth.Principal,
	dto ReplaceDTO,
) (rpcsource.Metadata, error) {
	actor, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
	if authorizeErr != nil {
		return rpcsource.Metadata{}, werr.Wrapf(authorizeErr, "authorizing RPC replacement")
	}
	config, mapErr := replacementConfig(dto)
	if mapErr != nil {
		return rpcsource.Metadata{}, mapErr
	}
	sourceID := ids.NewRPCSourceID()
	sealed, sealErr := s.protector.SealRPCSource(ctx, rpcsource.Binding{
		SignerID: s.signerID, ChainGID: dto.ChainGID, SourceID: sourceID,
	}, config)
	if sealErr != nil {
		return rpcsource.Metadata{}, werr.Wrapf(errorz.BackendFailure, "sealing RPC configuration")
	}
	result := rpcsource.Metadata{ChainGID: dto.ChainGID, SourceID: sourceID}
	writeErr := s.repo.Replace(ctx, rpcsource.Source{Metadata: result, ConfigCiphertext: sealed})
	if writeErr != nil {
		return rpcsource.Metadata{}, werr.Wrapf(writeErr, "storing RPC replacement")
	}
	_, auditErr := s.auditor.AppendWithActor(ctx, audit.NoSubject(), audit.EventTypeRPCSourceReplaced, "", s.now(),
		audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot})
	if auditErr != nil {
		return rpcsource.Metadata{}, werr.Wrapf(auditErr, "auditing RPC replacement")
	}

	return result, nil
}
