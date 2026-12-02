package vault_service

import (
	"fmt"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// RespMapper is the domain→view direction : pure projection,
// so no method here can fail. It exposes only what Service calls; the
// per-vault conversion stays unexported.
type RespMapper interface {
	ToOneResp(value *vault.Vault) OneResp
	ToListAndCountResp(values []*vault.Vault, pager paging.PagerParams, total int64) ListAndCountResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToOneResp(value *vault.Vault) OneResp {
	return OneResp{Item: view.NewVault(value)}
}

func (*respMapper) ToListAndCountResp(
	values []*vault.Vault,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	return ListAndCountResp{
		Items: mix.SliceConvert(values, view.NewVault),
		Pager: view.NewPager(pager, total),
	}
}

// DomainMapper validates filters and decisions through the domain parsers
// at the DTO→domain boundary.
type DomainMapper interface {
	ToDecision(dto DecideDTO) (vault.Decision, error)
	ToFilter(dto Filter) ([]vault.State, error)
}

type domainMapper struct{}

func NewDomainMapper() DomainMapper { return &domainMapper{} }

// ToDecision refuses a verdict this service does not know BEFORE the vault is
// read. An unknown verdict compared against a stored one would read as
// "different", so a manager's typo would come back as a conflict on a decision
// nobody made.
func (*domainMapper) ToDecision(dto DecideDTO) (vault.Decision, error) {
	decision, err := vault.ParseDecision(dto.Decision)
	if err != nil {
		return decision, fmt.Errorf(
			"a vault decision is either an acceptance or a rejection: %w: %w",
			errorz.VaultDecisionInvalid, err)
	}

	return decision, nil
}

// ToFilter validates each raw state through the domain parser.
func (*domainMapper) ToFilter(dto Filter) ([]vault.State, error) {
	states := make([]vault.State, 0, len(dto.States))
	for _, raw := range dto.States {
		state, err := vault.ParseState(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid collection state: %w: %w", errorz.VaultStateInvalid, err)
		}
		states = append(states, state)
	}

	return states, nil
}
