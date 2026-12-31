package postgres_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/chain/tron"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Database CHECK constraints and domain enums must agree in both directions:
// neither storage nor application decoding may accept an unsupported value.
func TestEnumCheckConstraints(t *testing.T) {
	t.Parallel()

	cases := []struct {
		constraint string
		column     string
		goValues   []string
	}{
		{"vaults_state_check", "state", stringValues(vault.StateValues())},
		{"vaults_membership_check", "membership", stringValues(vault.MembershipValues())},
		// expired_only is the status of a first version whose invitation
		// expired, read from the vaults row; no later version is stored in it.
		{"vault_versions_status_check", "status", stringValues(slices.DeleteFunc(vault.VersionStatusValues(),
			func(status vault.VersionStatus) bool { return status == vault.VersionStatusExpiredOnly }))},
		{"vault_versions_withdrawal_cause_check", "withdrawal_cause", stringValues(vault.WithdrawalCauseValues())},
		{"vault_invitations_manager_decision_check", "manager_decision", stringValues(vault.DecisionValues())},
		{"vault_known_participants_origin_check", "origin", stringValues(vault.KnownOriginValues())},
		{"vaults_decision_check", "decision", stringValues(vault.DecisionValues())},
		{"vaults_decision_source_check", "decision_source", stringValues(vault.DecisionSources())},
		{"accounts_state_check", "state", stringValues(account.StateValues())},
		{"account_epochs_state_check", "state", stringValues(account.EpochStateValues())},
		{"key_material_state_check", "state", stringValues(account.MaterialStateValues())},
		{"ceremony_attempts_kind_check", "kind", stringValues(account.AttemptKindValues())},
		{"ceremony_attempts_state_check", "state", stringValues(account.AttemptStateValues())},
		{"transactions_state_check", "state", stringValues(transactiondomain.StateValues())},
		{"transactions_decision_check", "decision", stringValues(transactiondomain.DecisionValues())},
		{"transactions_decision_source_check", "decision_source", stringValues(transactiondomain.DecisionSources())},
		{"settings_hub_name_status_check", "hub_name_status", stringValues(domainsettings.HubNameStatusValues())},
		{"auth_settings_initialization_state_check", "initialization_state",
			stringValues(auth.InitializationStateValues())},
		// No enumerator: this column's CHECK is not the transactions' own kind
		// vocabulary, it is a narrower business rule ("this column, when set,
		// is always exactly signing") over ONE member of account's
		// AttemptKind -- account.AttemptKindValues() would wrongly assert this
		// column accepts dkg/activation too. The literal is the honest
		// enumeration of what the CHECK actually allows.
		{"transactions_signing_attempt_kind_check", "signing_attempt_kind",
			[]string{string(account.AttemptKindSigning)}},
		// Allowed intent kinds are the union published by linked chain families.
		// Adding a family action requires a migration admitting it.
		//
		// Refused intents may retain an unsupported announced kind. Restrict extraction
		// to the column allowlist so that exemption cannot silently widen accepted kinds.
		{"transactions_kind_check", "kind", familyActionUnion()},
		// The form a stored result takes is the chain seam's own vocabulary
		// (chain.FormValues), not this repository's: a family reports it on
		// chain.Assembled, and transactions_result_form_check is the column's copy
		// of it.
		{"transactions_result_form_check", "result_form", stringValues(chain.FormValues())},
	}

	testDB := newTestDatabaseOnShared(t)

	for _, tc := range cases {
		dbValues := queryCheckValues(t, testDB.owner, tc.constraint, tc.column)
		slices.Sort(dbValues)

		goValues := slices.Clone(tc.goValues)
		slices.Sort(goValues)

		require.Equal(t, goValues, dbValues,
			"Go enum values do not match DB CHECK constraint %s", tc.constraint)

		// Lowercase is the phase's vocabulary rule, and the
		// agreement above cannot enforce it: two lists that were both
		// uppercased would still match each other. hub_name_status is where
		// this bit: it shipped as UNKNOWN/ACCEPTED/CONFLICT against a contract
		// that spells the same three values in lowercase.
		for _, value := range dbValues {
			require.Equal(t, strings.ToLower(value), value,
				"%s admits %q, and this phase's enum values are lowercase", tc.constraint, value)
		}
	}
}

// The three values the settings singleton's CHECK admits, written out rather
// than derived: HubNameStatusValues() is what the case above compares the CHECK
// against, so a rename that moved BOTH would pass it. These are the spellings
// the signer contract 2.0.0 publishes, and the SPA reads them.
func TestHubNameStatusSpellsTheContractsThreeValues(t *testing.T) {
	t.Parallel()

	require.Equal(t,
		[]string{"unknown", "accepted", "conflict"},
		stringValues(domainsettings.HubNameStatusValues()))
}

// familyActionUnion is the vocabulary transactions_kind_check admits: every
// action the three linked families declare, deduplicated because "transfer"
// is the same word in all three and the column stores one string.
//
// It is derived rather than written down for the reason the whole file
// exists: a literal list only catches the DB widening past the Go side, never
// the reverse.
func familyActionUnion() []string {
	values := make([]string, 0, len(evm.ActionValues())+len(tron.ActionValues())+len(bitcoin.ActionValues()))

	for _, action := range evm.ActionValues() {
		values = append(values, string(action))
	}

	for _, action := range tron.ActionValues() {
		values = append(values, string(action))
	}

	for _, action := range bitcoin.ActionValues() {
		values = append(values, string(action))
	}

	slices.Sort(values)

	return slices.Compact(values)
}

// stringValues converts a slice of any string-backed enum type to plain
// strings, so every case above can compare against queryCheckValues' output
// uniformly regardless of which package's type it enumerates.
func stringValues[T ~string](values []T) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}

	return out
}

// reCheckValues extracts one quoted member of a CHECK expression, in either
// the array form (ARRAY['invited'::text, 'accepted'::text, ...]) or the
// single-value equality form (decision_source = 'manager'::text).
var reCheckValues = regexp.MustCompile(`'([^']+)'::text`)

// queryCheckValues answers the values CONSTRAINT compares COLUMN against.
//
// The column is named rather than "every literal in the expression" because a
// CHECK is free to carry more than its column's vocabulary:
// transactions_kind_check also names the state and the reason of a recorded
// ingress refusal, which is the row the allowlist deliberately exempts.
// Reading the whole expression would fold those two words
// into the vocabulary and the comparison would then pass for a set no family
// publishes -- the exact drift this file exists to catch.
func queryCheckValues(t *testing.T, conn *pgx.Conn, constraintName, column string) []string {
	t.Helper()

	var expr string

	// pg_constraint is committed catalog state -- a plain connection read.
	err := conn.QueryRow(t.Context(), `
		SELECT pg_get_constraintdef(oid)
		FROM pg_constraint
		WHERE conname = $1
	`, constraintName).Scan(&expr)
	require.NoError(t, err, "constraint %s not found", constraintName)

	scoped := regexp.MustCompile(
		regexp.QuoteMeta(column)+` = (?:ANY \(ARRAY\[([^\]]*)\]|('[^']+'::text))`,
	).FindAllStringSubmatch(expr, -1)
	require.NotEmpty(t, scoped, "no %s comparison found in CHECK expression: %s", column, expr)

	values := make([]string, 0, len(scoped))

	for _, comparison := range scoped {
		members := reCheckValues.FindAllStringSubmatch(comparison[1]+comparison[2], -1)
		require.NotEmpty(t, members, "no values found in CHECK expression: %s", expr)

		for _, member := range members {
			values = append(values, member[1])
		}
	}

	return values
}

// The invitation's state is not a CHECK but a generated column: the values
// its expression produces are the domain's invitation states, no more and no
// fewer. Every literal of the expression is one of them, since it compares
// the decision columns against the same words.
func TestTheGeneratedInvitationStateIsTheDomainVocabulary(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)

	var expression string
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `
		SELECT pg_get_expr(d.adbin, d.adrelid)
		FROM pg_catalog.pg_attrdef AS d
		JOIN pg_catalog.pg_attribute AS a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
		WHERE d.adrelid = 'public.vault_invitations'::regclass AND a.attname = 'state' AND a.attgenerated = 's'`,
	).Scan(&expression))

	values := map[string]bool{}
	for _, member := range reCheckValues.FindAllStringSubmatch(expression, -1) {
		values[member[1]] = true
	}

	generated := make([]string, 0, len(values))
	for value := range values {
		generated = append(generated, value)
	}

	slices.Sort(generated)

	domain := stringValues(vault.InvitationStateValues())
	slices.Sort(domain)

	require.Equal(t, domain, generated, "the generated invitation state and the domain's differ")
}
