package postgres_test

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestVaultRepoImplementsEveryPublishedOrderAndStablePages(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	base := repositoryTestTime()
	rows := make([]*vault.Vault, 0, 4)
	for index := range 4 {
		item := repositoryTestVault(testUUID(1000 + index))
		item.ReceivedAt = base
		item.ExpiresAt = base.Add(time.Duration(8-index) * time.Hour)
		insertVaultInState(t, testDB, repo, item, []vault.State{vault.StateExpired, vault.StateInvited}[index%2])
		rows = append(rows, item)
	}

	for _, orderBy := range vault.OrderByValues() {
		assertVaultOrder(t, repo, rows, orderBy)
	}
	assertVaultPagePartition(t, repo)
}

// The managers are shown a vault the node joined through a later version as
// accepted, so the list's filter and its order by state read it as accepted
// too. A vault the node is still joining is not listed.
func TestTheVaultListTakesAJoinedVaultAsAccepted(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewVaultRepo(postgres.NewHandle(testDB.owner))
	accepted, joined := testUUID(1500), testUUID(1501)
	invited, rejected := testUUID(1502), testUUID(1503)

	for _, row := range []struct {
		id    uuid.UUID
		state string
	}{
		{accepted, "accepted"}, {joined, "joined"}, {invited, "invited"}, {rejected, "rejected"},
		{testUUID(1504), "joining"},
	} {
		insertStoredVault(t, testDB, row.id, row.state)
	}

	listed, err := repo.SelectAll(t.Context(),
		collectionPager(t, vault.OrderByValues(), vault.OrderByState, false, 100, 1), vault.StateAccepted)
	require.NoError(t, err)
	require.Equal(t, []ids.VaultID{ids.VaultID(accepted), ids.VaultID(joined)}, vaultIDs(listed))

	count, err := repo.Count(t.Context(), vault.StateAccepted)
	require.NoError(t, err)
	require.Equal(t, int64(2), count)

	ordered, err := repo.SelectAll(t.Context(),
		collectionPager(t, vault.OrderByValues(), vault.OrderByState, false, 100, 1))
	require.NoError(t, err)
	require.Equal(t, []ids.VaultID{
		ids.VaultID(accepted), ids.VaultID(joined), ids.VaultID(invited), ids.VaultID(rejected),
	}, vaultIDs(ordered))
}

func TestAccountRepoImplementsEveryPublishedOrderAndStablePages(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewAccountRepo(database)
	manager := postgres.NewManager(database)
	vaults := postgres.NewVaultRepo(database)

	base := repositoryTestTime()
	rows := make([]*account.Account, 0, 4)
	for index := range 4 {
		// One vault per account: accounts_one_provisioning_per_vault_key
		// admits a single unfinished account per vault, and the page these
		// four rows make has nothing to do with that rule.
		parent := repositoryTestVault(testUUID(1200 + index))
		inserted, err := vaults.Insert(t.Context(), parent)
		require.NoError(t, err)
		require.True(t, inserted)

		value, epoch := repositoryTestAccount(parent)
		value.CreatedAt = base
		value.UpdatedAt = base
		created := false
		require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
			var createErr error
			created, _, createErr = repo.Create(ctx, value, epoch)

			return createErr
		}))
		require.True(t, created)
		if index%2 == 0 {
			failureCode := "SELF_TEST_FAILED"
			value.State = account.StateFailed
			value.FailureCode = null.From(failureCode)
			require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
				_, updateErr := repo.UpdateProjection(ctx, value)

				return updateErr
			}))
		}
		rows = append(rows, value)
	}

	for _, orderBy := range account.OrderByValues() {
		assertAccountOrder(t, repo, rows, orderBy)
	}
	assertAccountPagePartition(t, repo)
}

func TestTransactionRepoImplementsEveryPublishedOrderAndStablePages(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewTransactionRepo(database)
	base := repositoryTestTime()
	_, value := repositoryTestSeededAccount(t, database)
	rows := make([]*transactiondomain.Transaction, 0, 4)
	for index := range 4 {
		item := repositoryTestTransaction(
			testUUID(1310+index), value.AccountID, []byte{byte(index + 1)})
		item.ReceivedAt = base
		item.ExpiresAt = base.Add(time.Duration(8-index) * time.Hour)
		// Half the page is terminal, so ordering by state has two values to
		// order. The row is stored in that state rather than aged into it:
		// the insert writes the row the entity holds, terminal included.
		if index%2 == 0 {
			failureCode := "INTENT_EXPIRED"
			item.State = transactiondomain.StateExpired
			item.FailureCode = null.From(failureCode)
		}
		inserted, err := repo.Insert(t.Context(), item)
		require.NoError(t, err)
		require.True(t, inserted)
		rows = append(rows, item)
	}

	for _, orderBy := range transactiondomain.OrderByValues() {
		assertTransactionOrder(t, repo, rows, orderBy)
	}
	assertTransactionPagePartition(t, repo)
}

func TestAuditRepoImplementsEveryPublishedOrderAndStablePages(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewAuditEventRepo(postgres.NewHandle(testDB.owner))
	base := repositoryTestTime()
	rawSignerID := testUUID(1400)
	signerID := ids.SignerID(rawSignerID)
	repositoryTestSignerIdentity(t, testDB.owner, rawSignerID, base)
	rows := make([]*audit.Event, 0, 4)
	var previousHash null.Null[string]
	for index := range 4 {
		canonicalHash := repositoryTestHash(byte('a' + index))
		item := &audit.Event{
			ActorKind: audit.ActorKindSystem,
			EventID:   testEventID(1410 + index), SignerID: signerID, Sequence: int64(index),
			PreviousEventHash: previousHash, EventType: "pagination_test", EventPayloadHash: "",
			CanonicalBytes: []byte{byte(index + 1)}, CanonicalHash: canonicalHash,
			IdentitySignature: []byte{byte(index + 10)}, CreatedAt: base, UpdatedAt: base,
		}
		require.NoError(t, repo.Insert(t.Context(), item))
		rows = append(rows, item)
		previousHash = null.From(canonicalHash)
	}

	for _, orderBy := range audit.OrderByValues() {
		assertAuditOrder(t, repo, rows, orderBy)
	}
	assertAuditPagePartition(t, repo)
}

func assertVaultOrder(
	t *testing.T,
	repo *postgres.VaultRepo,
	inserted []*vault.Vault,
	orderBy vault.OrderBy,
) {
	t.Helper()
	want := slices.Clone(inserted)
	slices.SortFunc(want, func(left, right *vault.Vault) int {
		var result int
		switch orderBy {
		case vault.OrderByReceivedAt:
			result = left.ReceivedAt.Compare(right.ReceivedAt)
		case vault.OrderByExpiresAt:
			result = left.ExpiresAt.Compare(right.ExpiresAt)
		case vault.OrderByState:
			result = strings.Compare(string(left.State), string(right.State))
		default:
			t.Fatalf("unexpected vault order %q", orderBy)
		}

		return cmp.Or(result, strings.Compare(left.VaultID.String(), right.VaultID.String()))
	})
	asc, err := repo.SelectAll(t.Context(), collectionPager(t, vault.OrderByValues(), orderBy, false, 100, 1))
	require.NoError(t, err)
	desc, err := repo.SelectAll(t.Context(), collectionPager(t, vault.OrderByValues(), orderBy, true, 100, 1))
	require.NoError(t, err)
	require.Equal(t, vaultIDs(want), vaultIDs(asc))
	require.Equal(t, reversed(vaultIDs(want)), vaultIDs(desc))
}

func assertAccountOrder(
	t *testing.T,
	repo *postgres.AccountRepo,
	inserted []*account.Account,
	orderBy account.OrderBy,
) {
	t.Helper()
	want := slices.Clone(inserted)
	slices.SortFunc(want, func(left, right *account.Account) int {
		var result int
		switch orderBy {
		case account.OrderByCreatedAt:
			result = left.CreatedAt.Compare(right.CreatedAt)
		case account.OrderByState:
			result = strings.Compare(string(left.State), string(right.State))
		default:
			t.Fatalf("unexpected account order %q", orderBy)
		}

		return cmp.Or(result, strings.Compare(left.AccountID.String(), right.AccountID.String()))
	})
	asc, err := repo.SelectAll(t.Context(), collectionPager(t, account.OrderByValues(), orderBy, false, 100, 1))
	require.NoError(t, err)
	desc, err := repo.SelectAll(t.Context(), collectionPager(t, account.OrderByValues(), orderBy, true, 100, 1))
	require.NoError(t, err)
	require.Equal(t, accountIDs(want), accountIDs(asc))
	require.Equal(t, reversed(accountIDs(want)), accountIDs(desc))
}

func assertTransactionOrder(
	t *testing.T,
	repo *postgres.TransactionRepo,
	inserted []*transactiondomain.Transaction,
	orderBy transactiondomain.OrderBy,
) {
	t.Helper()
	want := slices.Clone(inserted)
	slices.SortFunc(want, func(left, right *transactiondomain.Transaction) int {
		var result int
		switch orderBy {
		case transactiondomain.OrderByReceivedAt:
			result = left.ReceivedAt.Compare(right.ReceivedAt)
		case transactiondomain.OrderByExpiresAt:
			result = left.ExpiresAt.Compare(right.ExpiresAt)
		case transactiondomain.OrderByState:
			result = strings.Compare(string(left.State), string(right.State))
		default:
			t.Fatalf("unexpected transaction order %q", orderBy)
		}

		return cmp.Or(result, strings.Compare(left.IntentID.String(), right.IntentID.String()))
	})
	asc, err := repo.SelectAll(
		t.Context(),
		collectionPager(t, transactiondomain.OrderByValues(), orderBy, false, 100, 1),
	)
	require.NoError(t, err)
	desc, err := repo.SelectAll(
		t.Context(),
		collectionPager(t, transactiondomain.OrderByValues(), orderBy, true, 100, 1),
	)
	require.NoError(t, err)
	require.Equal(t, intentIDs(want), intentIDs(asc))
	require.Equal(t, reversed(intentIDs(want)), intentIDs(desc))
}

func assertAuditOrder(t *testing.T, repo *postgres.AuditEventRepo, inserted []*audit.Event, orderBy audit.OrderBy) {
	t.Helper()
	want := slices.Clone(inserted)
	slices.SortFunc(want, func(left, right *audit.Event) int {
		var result int
		switch orderBy {
		case audit.OrderByCreatedAt:
			result = left.CreatedAt.Compare(right.CreatedAt)
		case audit.OrderBySequence:
			result = cmp.Compare(left.Sequence, right.Sequence)
		default:
			t.Fatalf("unexpected audit order %q", orderBy)
		}

		return cmp.Or(result, strings.Compare(left.EventID.String(), right.EventID.String()))
	})
	asc, err := repo.SelectAll(t.Context(), collectionPager(t, audit.OrderByValues(), orderBy, false, 100, 1))
	require.NoError(t, err)
	desc, err := repo.SelectAll(t.Context(), collectionPager(t, audit.OrderByValues(), orderBy, true, 100, 1))
	require.NoError(t, err)
	require.Equal(t, eventIDs(want), eventIDs(asc))
	require.Equal(t, reversed(eventIDs(want)), eventIDs(desc))
}

func assertVaultPagePartition(t *testing.T, repo *postgres.VaultRepo) {
	t.Helper()
	collect := func() []ids.VaultID {
		var result []ids.VaultID
		for page := 1; page <= 2; page++ {
			items, err := repo.SelectAll(
				t.Context(),
				collectionPager(t, vault.OrderByValues(), vault.OrderByReceivedAt, true, 2, page),
			)
			require.NoError(t, err)
			result = append(result, vaultIDs(items)...)
		}

		return result
	}
	assertStablePartition(t, collect(), collect())
}

func assertAccountPagePartition(t *testing.T, repo *postgres.AccountRepo) {
	t.Helper()
	collect := func() []ids.AccountID {
		var result []ids.AccountID
		for page := 1; page <= 2; page++ {
			items, err := repo.SelectAll(
				t.Context(),
				collectionPager(t, account.OrderByValues(), account.OrderByCreatedAt, true, 2, page),
			)
			require.NoError(t, err)
			result = append(result, accountIDs(items)...)
		}

		return result
	}
	assertStablePartition(t, collect(), collect())
}

func assertTransactionPagePartition(t *testing.T, repo *postgres.TransactionRepo) {
	t.Helper()
	collect := func() []ids.IntentID {
		var result []ids.IntentID
		for page := 1; page <= 2; page++ {
			items, err := repo.SelectAll(
				t.Context(),
				collectionPager(
					t,
					transactiondomain.OrderByValues(),
					transactiondomain.OrderByReceivedAt,
					true,
					2,
					page,
				),
			)
			require.NoError(t, err)
			result = append(result, intentIDs(items)...)
		}

		return result
	}
	assertStablePartition(t, collect(), collect())
}

func assertAuditPagePartition(t *testing.T, repo *postgres.AuditEventRepo) {
	t.Helper()
	collect := func() []ids.EventID {
		var result []ids.EventID
		for page := 1; page <= 2; page++ {
			items, err := repo.SelectAll(
				t.Context(),
				collectionPager(t, audit.OrderByValues(), audit.OrderByCreatedAt, true, 2, page),
			)
			require.NoError(t, err)
			result = append(result, eventIDs(items)...)
		}

		return result
	}
	assertStablePartition(t, collect(), collect())
}

func collectionPager[T ~string](
	t *testing.T,
	allowed []T,
	orderBy T,
	desc bool,
	limit int,
	page int,
) paging.PagerSQL {
	t.Helper()
	rules := paging.Rules[T]{
		MaxLimit:     100,
		DefaultLimit: 30,
		DefaultOrder: allowed[0],
		AllowedOrder: allowed,
	}.MustValid()
	pager, err := rules.New(limit, page, string(orderBy), desc)
	require.NoError(t, err)

	return pager.ToPagerSQL()
}

func assertStablePartition[T comparable](t *testing.T, first, repeated []T) {
	t.Helper()
	require.Equal(t, first, repeated)
	require.Len(t, first, 4)
	seen := make(map[T]struct{}, len(first))
	for _, value := range first {
		_, duplicated := seen[value]
		require.False(t, duplicated, "pages must contain each row exactly once")
		seen[value] = struct{}{}
	}
}

func testUUID(value int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("01993c3c-0000-7000-8000-%012d", value))
}

func testEventID(value int) ids.EventID { return ids.EventID(testUUID(value)) }

func vaultIDs(items []*vault.Vault) []ids.VaultID {
	result := make([]ids.VaultID, 0, len(items))
	for _, item := range items {
		result = append(result, item.VaultID)
	}

	return result
}

func accountIDs(items []*account.Account) []ids.AccountID {
	result := make([]ids.AccountID, 0, len(items))
	for _, item := range items {
		result = append(result, item.AccountID)
	}

	return result
}

func intentIDs(items []*transactiondomain.Transaction) []ids.IntentID {
	result := make([]ids.IntentID, 0, len(items))
	for _, item := range items {
		result = append(result, item.IntentID)
	}

	return result
}

func eventIDs(items []*audit.Event) []ids.EventID {
	result := make([]ids.EventID, 0, len(items))
	for _, item := range items {
		result = append(result, item.EventID)
	}

	return result
}

func reversed[T any](values []T) []T {
	result := slices.Clone(values)
	slices.Reverse(result)

	return result
}

// A limit above the driver's integer range is clamped rather than wrapped into
// a negative LIMIT, which PostgreSQL refuses: a pager whose default is the
// largest limit a uint64 holds lists every row.
func TestListMethodsClampALimitAboveTheDriverRange(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	repo := postgres.NewVaultRepo(database)

	for index := range 3 {
		inserted, err := repo.Insert(t.Context(), repositoryTestVault(testUUID(900+index)))
		require.NoError(t, err)
		require.True(t, inserted)
	}

	rules := paging.Rules[vault.OrderBy]{
		MaxLimit:     math.MaxUint64,
		DefaultLimit: math.MaxUint64,
		DefaultOrder: vault.OrderByReceivedAt,
		AllowedOrder: []vault.OrderBy{vault.OrderByReceivedAt},
	}.MustValid()

	vaults, err := repo.SelectAll(t.Context(), rules.Default().ToPagerSQL())

	require.NoError(t, err)
	require.Len(t, vaults, 3)
}

// insertStoredVault stores a vault row in the given state as a data-only
// restore by the table owner does, with the columns that state requires: the
// guards do not run on insert.
func insertStoredVault(t *testing.T, testDB *testDatabase, vaultID uuid.UUID, state string) {
	t.Helper()

	manifest := repositoryTestVaultManifest(vaultID)
	now := repositoryTestTime()

	var decision, artifactHash *string

	var artifact []byte

	var decidedAt *time.Time

	finalSequence := 0

	switch state {
	case "accepted", "rejected":
		decision, artifactHash, decidedAt = new(state), new(repositoryTestHash('d')), new(now)
		artifact = []byte("manager decision artifact")
	case "joined":
		finalSequence = 1
	default:
	}

	_, err := testDB.owner.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, decision, decision_artifact_bytes,
			decision_artifact_hash, decided_at, final_sequence, received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10, $10)`,
		vaultID, manifest.Hash(), state, manifest.Canonical(), decision, artifact, artifactHash, decidedAt,
		finalSequence, now, now.Add(time.Hour))
	require.NoError(t, err)
}

// insertVaultInState stores an invited vault and, for an expired one, retires
// it the way the expiry sweep does: a vault is created only as an invitation,
// and reaches every other state by an update.
func insertVaultInState(
	t *testing.T, testDB *testDatabase, repo *postgres.VaultRepo, item *vault.Vault, state vault.State,
) {
	t.Helper()

	item.State = vault.StateInvited
	inserted, err := repo.Insert(t.Context(), item)
	require.NoError(t, err)
	require.True(t, inserted)

	if state == vault.StateInvited {
		return
	}

	require.Equal(t, vault.StateExpired, state, "this helper retires an invitation, it does not decide one")
	_, err = testDB.owner.Exec(t.Context(),
		`UPDATE vaults SET state = 'expired' WHERE vault_id = $1`, item.VaultID.UUID())
	require.NoError(t, err)
	item.State = state
}
