package vaultservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/paging"
)

var listSpec = paging.NewSpec(
	"vault", vault.OrderByReceivedAt, vault.OrderByValues(), errorz.VaultSortInvalid,
)

// Pagination is the vault list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[vault.OrderBy], error) {
	return listSpec.Build(paging.Pagination(p))
}
