package decode

import (
	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

// ToCreateSession reads the login request.
func ToCreateSession(req *oas.CreateSessionRequest) authservice.CreateSessionDTO {
	return authservice.CreateSessionDTO{Login: string(req.Login), Password: []byte(req.Password)}
}

// ToActivate reads the activation request: the login and the TOTP proof are
// present only when the body carried them.
func ToActivate(req *oas.ActivateCurrentSessionRequest) authservice.ActivateDTO {
	dto := authservice.ActivateDTO{Password: []byte(req.Password), Login: null.Null[string]{}, TOTP: nil}

	if req.Login.Set {
		dto.Login = null.From(string(req.Login.Value))
	}

	if req.Totp.Set {
		dto.TOTP = &authservice.SetupProof{
			SetupID: ids.GenerationID(req.Totp.Value.SetupID),
			Code:    string(req.Totp.Value.Code),
		}
	}

	return dto
}

// ToConfirmSetup reads the TOTP setup confirmation.
func ToConfirmSetup(req *oas.ConfirmMeTOTPSetupRequest) authservice.ConfirmSetupDTO {
	return authservice.ConfirmSetupDTO{
		SetupProof: authservice.SetupProof{
			SetupID: ids.GenerationID(req.SetupID),
			Code:    string(req.Code),
		},
		Confirmation: ToOptionalConfirmation(req.Confirmation),
	}
}

// ToChangePassword reads the password change.
func ToChangePassword(req *oas.ChangeMePasswordRequest) authservice.ChangePasswordDTO {
	return authservice.ChangePasswordDTO{
		Password:     []byte(req.Password),
		Confirmation: ToConfirmation(req.Confirmation),
	}
}

// ToCreateUser reads the user creation.
func ToCreateUser(req *oas.CreateUserRequest) authservice.CreateUserDTO {
	return authservice.CreateUserDTO{Login: string(req.Login), Confirmation: ToConfirmation(req.Confirmation)}
}

// ToListUsers reads the user page request.
func ToListUsers(params oas.ListUsersParams) authservice.ListUsersDTO {
	return authservice.ListUsersDTO{
		Pagination: paging.Pagination{
			Limit:  int(params.Limit.Or(0)),
			Page:   int(params.Page.Or(0)),
			SortBy: paging.SortField(params.Sort.Or("")),
		},
	}
}
