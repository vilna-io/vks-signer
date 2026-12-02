package postgres_test

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestTransactionStateFiltersCountAndPageTheSameEightStateCollection(t *testing.T) {
	t.Parallel()
	testDB := newRepositoryTestDatabase(t)
	database := postgres.NewDatabase(testDB.owner)
	manager := postgres.NewManager(database)
	repo := postgres.NewTransactionRepo(database)
	empty, err := repo.SelectAll(
		t.Context(),
		collectionPager(t, transactiondomain.OrderByValues(), transactiondomain.OrderByReceivedAt, false, 1, 1),
		transactiondomain.StateParticipationCompleted,
	)
	require.NoError(t, err)
	require.Empty(t, empty)
	count, err := repo.Count(t.Context(), transactiondomain.StateParticipationCompleted)
	require.NoError(t, err)
	require.Zero(t, count)
	_, parent := repositoryTestSeededAccount(t, database)
	states := transactiondomain.StateValues()
	require.Len(t, states, 8)
	for index, state := range states {
		item := repositoryTestTransaction(testUUID(1800+index), parent.AccountID, []byte{byte(index + 1)})
		inserted, err := repo.Insert(t.Context(), item)
		require.NoError(t, err)
		require.True(t, inserted)
		switch state {
		case transactiondomain.StatePendingDecision:
		case transactiondomain.StateFailed, transactiondomain.StateExpired:
			_, err = testDB.owner.Exec(
				t.Context(),
				"UPDATE transactions SET state=$2, failure_code='filter_fixture' WHERE intent_id=$1",
				item.IntentID.UUID(),
				string(state),
			)
		case transactiondomain.StateApproved,
			transactiondomain.StateRejected,
			transactiondomain.StateSigning,
			transactiondomain.StateParticipationCompleted,
			transactiondomain.StateSigned:
			decision := "approved"
			if state == transactiondomain.StateRejected {
				decision = "rejected"
			}
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state=$2, decision=$2, decision_source='manager', decision_artifact_bytes=$3, decision_artifact_hash=$4, decided_at=received_at WHERE intent_id=$1`,
				item.IntentID.UUID(),
				decision,
				[]byte{1},
				repositoryTestHash('a'),
			)
			require.NoError(t, err)
			if state == transactiondomain.StateApproved || state == transactiondomain.StateRejected {
				break
			}
			attempt := repositoryTestAttempt(testUUID(1900+index), parent, []byte{byte(index + 1)})
			inserted, err = postgres.NewCeremonyAttemptRepo(database).Insert(t.Context(), attempt)
			require.NoError(t, err)
			require.True(t, inserted)
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state=$2, signing_attempt_id=$3, signing_attempt_kind='signing' WHERE intent_id=$1`,
				item.IntentID.UUID(),
				string(transactiondomain.StateSigning),
				attempt.AttemptID.UUID(),
			)
			require.NoError(t, err)
			if state == transactiondomain.StateParticipationCompleted {
				_, err = testDB.owner.Exec(
					t.Context(),
					"UPDATE transactions SET state=$2 WHERE intent_id=$1",
					item.IntentID.UUID(),
					string(state),
				)
			}
			if state == transactiondomain.StateSigned {
				_, err = testDB.owner.Exec(
					t.Context(),
					`UPDATE transactions SET state='signed', raw_transaction=$2, transaction_hash='0x01', result_payload_bytes=$2, result_payload_hash=$3, result_form='transaction' WHERE intent_id=$1`,
					item.IntentID.UUID(),
					[]byte{1},
					repositoryTestHash('b'),
				)
			}
		default:
			t.Fatalf("unexpected transaction state %q", state)
		}
		require.NoError(t, err)
	}
	filters := make([][]transactiondomain.State, 0, 5+len(states))
	filters = append(
		filters,
		nil,
		[]transactiondomain.State{},
		[]transactiondomain.State{
			transactiondomain.StatePendingDecision,
			transactiondomain.StateParticipationCompleted,
		},
		[]transactiondomain.State{transactiondomain.StatePendingDecision, transactiondomain.StatePendingDecision},
		states,
	)
	for _, state := range states {
		filters = append(filters, []transactiondomain.State{state})
	}
	for _, filter := range filters {
		expected := 0
		for _, state := range states {
			if len(filter) == 0 || slices.Contains(filter, state) {
				expected++
			}
		}
		for _, desc := range []bool{false, true} {
			var seen []transactiondomain.State
			require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
				count, err := repo.Count(ctx, filter...)
				require.NoError(t, err)
				require.Equal(t, int64(expected), count)
				for page := 1; page <= expected+1; page++ {
					rows, queryErr := repo.SelectAll(
						ctx,
						collectionPager(
							t,
							transactiondomain.OrderByValues(),
							transactiondomain.OrderByReceivedAt,
							desc,
							1,
							page,
						),
						filter...)
					require.NoError(t, queryErr)
					if page > expected {
						require.Empty(t, rows)

						continue
					}
					require.Len(t, rows, 1)
					seen = append(seen, rows[0].State)
				}

				return nil
			}))
			want := make([]transactiondomain.State, 0, expected)
			for _, state := range states {
				if len(filter) == 0 || slices.Contains(filter, state) {
					want = append(want, state)
				}
			}
			if desc {
				slices.Reverse(want)
			}
			require.Equal(t, want, seen, "tied received_at must order by unique intent ID")
		}
	}
}

func TestVaultStateFiltersPreserveORCountsEmptyPagesAndTiedOrder(t *testing.T) {
	t.Parallel()
	testDB := newRepositoryTestDatabase(t)
	database := postgres.NewDatabase(testDB.owner)
	manager := postgres.NewManager(database)
	repo := postgres.NewVaultRepo(database)
	for index, state := range []vault.State{vault.StateInvited, vault.StateExpired, vault.StateInvited, vault.StateExpired} {
		item := repositoryTestVault(testUUID(2000 + index))
		item.State = state
		inserted, err := repo.Insert(t.Context(), item)
		require.NoError(t, err)
		require.True(t, inserted)
	}
	for _, filter := range [][]vault.State{nil, {}, {vault.StateInvited}, {vault.StateInvited, vault.StateExpired}, {vault.StateInvited, vault.StateInvited}, {vault.StateAccepted}} {
		expected := 4
		if len(filter) > 0 && !slices.Contains(filter, vault.StateExpired) {
			expected = 2
		}
		if slices.Contains(filter, vault.StateAccepted) {
			expected = 0
		}
		for _, desc := range []bool{false, true} {
			require.NoError(t, manager.DoConsistentRead(t.Context(), func(ctx context.Context) error {
				count, err := repo.Count(ctx, filter...)
				require.NoError(t, err)
				require.Equal(t, int64(expected), count)
				all, err := repo.SelectAll(
					ctx,
					collectionPager(t, vault.OrderByValues(), vault.OrderByReceivedAt, desc, 100, 1),
					filter...)
				require.NoError(t, err)
				require.Len(t, all, expected)
				for index, item := range all {
					rows, queryErr := repo.SelectAll(
						ctx,
						collectionPager(t, vault.OrderByValues(), vault.OrderByReceivedAt, desc, 1, index+1),
						filter...)
					require.NoError(t, queryErr)
					require.Len(t, rows, 1)
					require.Equal(t, item.VaultID, rows[0].VaultID)
					if len(filter) > 0 {
						require.Contains(t, filter, item.State)
					}
				}
				empty, err := repo.SelectAll(
					ctx,
					collectionPager(t, vault.OrderByValues(), vault.OrderByReceivedAt, desc, 1, expected+1),
					filter...)
				require.NoError(t, err)
				require.Empty(t, empty)

				return nil
			}))
		}
	}
}
