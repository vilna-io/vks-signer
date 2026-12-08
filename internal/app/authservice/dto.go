package authservice

import (
	"github.com/gokern/null"
	"github.com/gokern/paging"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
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
	Login    null.Null[string]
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

// ListUsersResp is one page of users: the RESOLVED page and the whole
// collection's total.
type ListUsersResp struct {
	Items []view.AuthUserView
	Pager paging.PagerParams
	Total int
}
