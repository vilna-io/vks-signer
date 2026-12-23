package api_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

// The state projections cast a domain value straight into the generated enum
// type with no translation, so the two vocabularies must agree member for
// member. A state added to the domain but not to the contract would serialize
// as an undeclared string; one added to the contract but not the domain would
// be a value no handler can ever produce. The same discipline as
// internal/infrastructure/postgres/enum_check_test.go's TestEnumCheckConstraints,
// with the generated contract where that test has a SQL CHECK constraint.
func TestTheDomainStateVocabulariesMatchTheContract(t *testing.T) {
	t.Parallel()

	// The vault state is not cast: encode.ToVaultState maps each domain
	// state to a declared contract value or refuses it, and every contract
	// value is the image of some domain state.
	shown := make([]oas.VaultState, 0, len(vault.StateValues()))
	for _, state := range vault.StateValues() {
		mapped, err := encode.ToVaultState(string(state))
		if err != nil {
			require.ErrorIs(t, err, errorz.BackendFailure, "state %s", state)

			continue
		}
		require.Contains(t, oas.VaultState("").AllValues(), mapped, "state %s", state)
		shown = append(shown, mapped)
	}
	require.ElementsMatch(t, oas.VaultState("").AllValues(), slices.Compact(sortedStates(shown)))

	require.ElementsMatch(t,
		stringValues(account.StateValues()),
		stringValues(oas.AccountState("").AllValues()))

	require.ElementsMatch(t,
		stringValues(transactiondomain.StateValues()),
		stringValues(oas.TransactionState("").AllValues()))
}

// TestHubNameStatusMatchesContract pins domainsettings.HubNameStatusValues() to
// oas.HubNameStatus's own AllValues(), the same discipline
// internal/infrastructure/postgres/enum_check_test.go's
// TestEnumCheckConstraints applies to every domain enum against its SQL
// CHECK constraint -- here the counterpart on the other side of the domain
// type is the generated contract, not a database column.
//
// GetStatus (status.go) casts settings.HubNameStatus straight into
// oas.HubNameStatus with no validation, and ogen does not validate a
// server's own response body against the schema it generates -- so a fourth
// domain value, added to the CHECK constraint and to HubNameStatusValues() but
// never to the OpenAPI contract's enum, would reach a client of
// GET /v1/status as a string outside oas.HubNameStatus's own declared
// vocabulary, and the SPA would render it as undefined. Nothing today
// produces a fourth value (parseHubNameStatus refuses anything outside the
// three on read from storage), so this closes a gap in what would happen if
// one were ever added, not a reachable one today.
func TestHubNameStatusMatchesContract(t *testing.T) {
	t.Parallel()

	require.ElementsMatch(t,
		stringValues(domainsettings.HubNameStatusValues()),
		stringValues(oas.HubNameStatus("").AllValues()),
	)
}

// stringValues converts a slice of any string-backed enum type to plain
// strings, the same helper
// internal/infrastructure/postgres/enum_check_test.go declares for its own
// package -- duplicated here rather than exported across packages, because
// it is three lines and a shared helper package would be a heavier
// dependency than the duplication it avoids.
func stringValues[T ~string](values []T) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}

	return out
}

func sortedStates(values []oas.VaultState) []oas.VaultState {
	sorted := slices.Clone(values)
	slices.Sort(sorted)

	return sorted
}
