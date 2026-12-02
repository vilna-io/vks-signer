package paging_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// errListInvalid stands in for one service's own list sentinel.
var errListInvalid = errors.New("the sort field is not one this collection accepts")

// A usable spec still refuses an unknown sort field with the service's own
// sentinel reachable through the wrap: the guards below must refuse the
// unusable specs without narrowing what a valid one does.
func TestSpecRefusesAnUnknownSortFieldWithItsOwnSentinel(t *testing.T) {
	t.Parallel()

	spec := paging.NewSpec("vault", "created_at", []string{"created_at"}, errListInvalid)

	_, err := spec.Build(paging.Pagination{SortBy: "-name", Limit: 0, Page: 0})

	require.ErrorIs(t, err, errListInvalid)
	require.Contains(t, err.Error(), "vault", "the refusal does not name the collection it is about")
}

// The two ways a spec is unusable, both a startup panic. The sentinel is the
// costly one: a refusal wrapping nothing is a refusal no transport can
// classify, so a 400 the contract declares would be answered 500 instead.
func TestNewSpecPanicsOnAnUnusableSpec(t *testing.T) {
	t.Parallel()

	require.Panics(t, func() {
		paging.NewSpec("", "created_at", []string{"created_at"}, errListInvalid)
	}, "a spec whose refusals name no collection was accepted")

	require.Panics(t, func() {
		paging.NewSpec("vault", "created_at", []string{"created_at"}, nil)
	}, "a spec whose refusals wrap no sentinel was accepted")
}
