package auth_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

type CreateSessionDTO struct {
	Login    string
	Password []byte
}
type SetupProof struct {
	SetupID auth.GenerationID
	Code    string
}
type ActivateDTO struct {
	Login    *string
	Password []byte
	TOTP     *SetupProof
}
type ConfirmSetupDTO struct {
	SetupProof

	Confirmation *auth.Confirmation
}
type ChangePasswordDTO struct {
	Password     []byte
	Confirmation auth.Confirmation
}

type CreateUserDTO struct {
	Login        string
	Confirmation auth.Confirmation
}
type ListUsersDTO struct{ Pagination paging.Pagination }
