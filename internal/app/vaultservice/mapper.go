package vaultservice

import (
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// RespMapper is the domain→view direction : pure projection,
// so no method here can fail. It exposes only what Service calls; the
// per-vault conversion stays unexported.
type RespMapper interface {
	ToOneResp(standing VaultStanding) OneResp
	ToListAndCountResp(standings []VaultStanding, pager paging.PagerParams, total int64) ListAndCountResp
}

// VaultStanding is a vault as one consistent read holds it: the node's memory
// of it, this signer's id, and whether one of its later versions is open or
// accepted by the invitation list's own rule.
type VaultStanding struct {
	Memory          vault.Memory
	Self            ids.SignerID
	ReplacementOpen bool
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToOneResp(standing VaultStanding) OneResp {
	return OneResp{Item: toVaultView(standing)}
}

func (*respMapper) ToListAndCountResp(
	standings []VaultStanding,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	items := make([]view.VaultView, len(standings))
	for index, standing := range standings {
		items[index] = toVaultView(standing)
	}

	return ListAndCountResp{
		Items: items,
		Pager: pager,
		Total: int(total),
	}
}

func toVaultView(standing VaultStanding) view.VaultView {
	return view.ToVaultView(view.VaultStandingInput{
		Memory: standing.Memory, Self: standing.Self, ReplacementOpen: standing.ReplacementOpen,
	})
}

// DomainMapper validates filters and decisions through the domain parsers
// at the DTO→domain boundary.
type DomainMapper interface {
	ToDecision(dto DecideDTO) (vault.Decision, error)
	ToFilter(dto Filter) ([]vault.State, error)
	ToShownFilter(dto Filter) ([]vault.ShownState, error)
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

// ToShownFilter validates each raw state as a state the invitation list
// shows. The transport refuses an unknown one first; one that reaches here
// anyway is the request's fault.
func (*domainMapper) ToShownFilter(dto Filter) ([]vault.ShownState, error) {
	states := make([]vault.ShownState, 0, len(dto.States))
	for _, raw := range dto.States {
		state, err := vault.ParseShownState(raw)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.RequestInvalid, err), "invalid invitation state")
		}
		states = append(states, state)
	}

	return states, nil
}
