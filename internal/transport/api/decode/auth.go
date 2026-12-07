package decode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

func ToConfirmation(v oas.Confirmation) auth.Confirmation {
	switch v.Type {
	case oas.PasswordConfirmationConfirmation:
		return auth.Confirmation{
			Kind:     auth.ConfirmationKindPassword,
			Password: []byte(v.PasswordConfirmation.Password),
			Code:     "",
		}
	case oas.TOTPConfirmationConfirmation:
		return auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: string(v.TOTPConfirmation.Code), Password: nil}
	default:
		return auth.Confirmation{Kind: "", Password: nil, Code: ""}
	}
}
func ToOptionalConfirmation(v oas.OptConfirmation) *auth.Confirmation {
	if !v.Set {
		return nil
	}
	confirmation := ToConfirmation(v.Value)

	return &confirmation
}
