package decode

import (
	"slices"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
)

// ToAcceptDTO reads an acceptance: the invitation the route names and, when
// a body was sent, the confirmations in it as the managers sent them. A list
// or a hash they left out stays unset rather than becoming an empty one,
// because "not confirmed" and "confirmed that there are none" are different
// answers. The generated decoder has already refused a body the contract
// cannot have.
func ToAcceptDTO(invitationID uuid.UUID, req oas.OptAcceptInvitationRequest) vaultservice.AcceptDTO {
	body, sent := req.Get()
	if !sent {
		return vaultservice.AcceptDTO{InvitationID: invitationID, Body: nil}
	}

	return vaultservice.AcceptDTO{
		InvitationID: invitationID,
		Body: &vaultservice.AcceptBody{
			VersionHashConfirmed: string(body.VersionHashConfirmed.Or("")),
			NewHoldersConfirmed:  body.NewHoldersConfirmed.Or(false),
			RemovedConfirmed:     confirmedList(body.RemovedParticipantsConfirmed),
			AtRiskHash:           confirmedHash(body.AccountsAtRiskHash),
		},
	}
}

// confirmedList is a list the managers sent, set and possibly empty, or
// unset when they sent none: the generated decoder leaves a list it did not
// see nil and makes one it saw non-nil.
func confirmedList(values []uuid.UUID) null.Null[[]uuid.UUID] {
	if values == nil {
		return null.Null[[]uuid.UUID]{}
	}

	return null.From(slices.Clone(values))
}

// confirmedHash is a hash the managers sent, or unset when they sent none.
func confirmedHash(value oas.OptHash) null.Null[string] {
	hash, sent := value.Get()
	if !sent {
		return null.Null[string]{}
	}

	return null.From(string(hash))
}

// ToRevokeDTO reads a revocation: the invitation the route names and whether
// the managers confirmed that a participant did not accept the version, as
// they sent it. The generated decoder has already refused a body without it.
func ToRevokeDTO(invitationID uuid.UUID, req *oas.RevokeInvitationRequest) vaultservice.RevokeDTO {
	return vaultservice.RevokeDTO{InvitationID: invitationID, ParticipantsChecked: req.ParticipantsChecked}
}

// ToConfirmRemovalDTO reads a removal record: the vault the route names and
// the hash the managers entered, as they sent it. The generated decoder has
// already refused a hash the contract cannot have.
func ToConfirmRemovalDTO(vaultID uuid.UUID, req *oas.ConfirmRemovalRequest) vaultservice.ConfirmRemovalDTO {
	return vaultservice.ConfirmRemovalDTO{VaultID: vaultID, VaultHash: string(req.VaultHash)}
}
