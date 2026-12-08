package vaultservice

import (
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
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
	return OneResp{Item: view.ToVaultView(value)}
}

func (*respMapper) ToListAndCountResp(
	values []*vault.Vault,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	return ListAndCountResp{
		Items: view.ToVaultViews(values),
		Pager: pager,
		Total: int(total),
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
		return decision, werr.Wrapf(
			errors.Join(errorz.VaultDecisionInvalid, err),
			"a vault decision is either an acceptance or a rejection",
		)
	}

	return decision, nil
}

// ToFilter validates each raw state through the domain parser.
func (*domainMapper) ToFilter(dto Filter) ([]vault.State, error) {
	states := make([]vault.State, 0, len(dto.States))
	for _, raw := range dto.States {
		state, err := vault.ParseState(raw)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.VaultStateInvalid, err), "invalid collection state")
		}
		states = append(states, state)
	}

	return states, nil
}
