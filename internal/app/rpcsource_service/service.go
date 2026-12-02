package rpcsource_service

import (
	"context"
	"fmt"
	"time"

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
type Clock func() time.Time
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
	protector  rpcsource.Protector
	auditor    Auditor
	signerID   ids.SignerID
	now        Clock
}

func New(manager Manager, authorizer Authorizer, repo Repository, protector rpcsource.Protector,
	auditor Auditor, signerID ids.SignerID, now Clock) *Service {
	return &Service{manager: manager, authorizer: authorizer, repo: repo, protector: protector,
		auditor: auditor, signerID: signerID, now: now}
}
func (s *Service) List(ctx context.Context, principal auth.Principal) ([]rpcsource.Metadata, error) {
	var out []rpcsource.Metadata
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return fmt.Errorf("authorizing RPC metadata read: %w", authorizeErr)
		}
		var readErr error
		out, readErr = s.repo.List(ctx)
		if readErr != nil {
			return fmt.Errorf("reading RPC metadata: %w", readErr)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing RPC sources: %w", err)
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
		return rpcsource.Metadata{}, fmt.Errorf("replacing RPC source: %w", err)
	}

	return result, nil
}

func (s *Service) Delete(ctx context.Context, principal auth.Principal, chain string) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		actor, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return fmt.Errorf("authorizing RPC deletion: %w", authorizeErr)
		}
		if !rpcsource.ValidChain(chain) {
			return fmt.Errorf("invalid chain identifier: %w", errorz.RequestInvalid)
		}
		writeErr := s.repo.Delete(ctx, chain)
		if writeErr != nil {
			return fmt.Errorf("deleting RPC source: %w", writeErr)
		}
		_, auditErr := s.auditor.AppendWithActor(ctx, audit.NoSubject(), audit.EventRPCSourceDeleted, "", s.now(),
			audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot})
		if auditErr != nil {
			return fmt.Errorf("auditing RPC deletion: %w", auditErr)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("deleting RPC source: %w", err)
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
		return rpcsource.Metadata{}, fmt.Errorf("authorizing RPC replacement: %w", authorizeErr)
	}
	config, mapErr := replacementConfig(dto)
	if mapErr != nil {
		return rpcsource.Metadata{}, mapErr
	}
	sourceID, idErr := ids.NewRPCSourceID()
	if idErr != nil {
		return rpcsource.Metadata{}, fmt.Errorf("creating RPC source identity: %w", idErr)
	}
	sealed, sealErr := s.protector.SealRPCSource(ctx, rpcsource.Binding{
		SignerID: s.signerID, ChainGID: dto.ChainGID, SourceID: sourceID,
	}, config)
	if sealErr != nil {
		return rpcsource.Metadata{}, fmt.Errorf("sealing RPC configuration: %w", errorz.BackendFailure)
	}
	result := rpcsource.Metadata{ChainGID: dto.ChainGID, SourceID: sourceID}
	writeErr := s.repo.Replace(ctx, rpcsource.Source{Metadata: result, ConfigCiphertext: sealed})
	if writeErr != nil {
		return rpcsource.Metadata{}, fmt.Errorf("storing RPC replacement: %w", writeErr)
	}
	_, auditErr := s.auditor.AppendWithActor(ctx, audit.NoSubject(), audit.EventRPCSourceReplaced, "", s.now(),
		audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot})
	if auditErr != nil {
		return rpcsource.Metadata{}, fmt.Errorf("auditing RPC replacement: %w", auditErr)
	}

	return result, nil
}
