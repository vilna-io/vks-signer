package vaultservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	service "github.com/vilna-io/vks-signer/internal/app/vaultservice"
	domain "github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestListValidatesRawStatesBeforeReading(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"", "unknown"} {
		manager := &testManager{}
		repo := &testRepository{}
		svc := testNew(t, testDeps{
			auditor:      nil,
			domainMapper: service.NewDomainMapper(),
			identity:     nil,
			manager:      manager,
			repo:         repo,
			respMapper:   service.NewRespMapper(),
			now:          testNow,
		})
		_, err := svc.ListAndCount(t.Context(), service.ListDTO{Filter: service.Filter{States: []string{state}}})
		require.ErrorIs(t, err, errorz.VaultStateInvalid)
		require.Zero(t, manager.consistentReadCalls)
		require.Zero(t, repo.selectCalls)
	}
}

func TestListPassesIdenticalParsedStatesToPageAndCount(t *testing.T) {
	t.Parallel()
	manager := &testManager{}
	repo := &testRepository{}
	svc := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: service.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   service.NewRespMapper(),
		now:          testNow,
	})
	for _, states := range [][]string{nil, {}, {"invited", "expired"}, {"invited", "invited"}} {
		got, err := svc.ListAndCount(t.Context(), service.ListDTO{Filter: service.Filter{States: states}})
		require.NoError(t, err)
		expected := make([]domain.State, 0, len(states))
		for _, raw := range states {
			state, parseErr := domain.ParseState(raw)
			require.NoError(t, parseErr)
			expected = append(expected, state)
		}
		require.Equal(t, expected, repo.selectedStates)
		require.Equal(t, expected, repo.countedStates)
		require.Equal(t, int64(0), got.Pager.Total)
		require.Equal(t, int64(1), got.Pager.TotalPages)
	}
	require.Equal(t, 4, manager.consistentReadCalls)
}
