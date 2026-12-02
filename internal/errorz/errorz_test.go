package errorz_test

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// declared records the public error-code classifications expected by clients.
// Compare it with the registry to detect missing, extra or reclassified codes.
func declared() map[string]errorz.Kind {
	return map[string]errorz.Kind{
		"request.invalid":       errorz.InvalidArgument,
		"auth.unauthorized":     errorz.Unauthenticated,
		"auth.forbidden":        errorz.Forbidden,
		"auth.state_conflict":   errorz.Conflict,
		"auth.policy_invalid":   errorz.Precondition,
		"auth.password_invalid": errorz.Precondition,
		"user.login_conflict":   errorz.Conflict,
		"user.not_found":        errorz.NotFound,
		"user.state_invalid":    errorz.Conflict,
		"user.owner_protected":  errorz.Precondition,

		"signer.name_required":        errorz.Precondition,
		"signer.name_invalid":         errorz.InvalidArgument,
		"signer.not_found":            errorz.NotFound,
		"signer.max_accounts_reached": errorz.Conflict,
		"signer.settings_invalid":     errorz.InvalidArgument,

		"pairing.token_malformed":       errorz.InvalidArgument,
		"pairing.token_refused":         errorz.InvalidArgument,
		"pairing.expired":               errorz.Precondition,
		"pairing.not_pending":           errorz.Precondition,
		"pairing.already_pending":       errorz.Conflict,
		"pairing.already_paired":        errorz.Conflict,
		"pairing.hub_unavailable":       errorz.Unavailable,
		"pairing.hub_relay_mismatch":    errorz.Conflict,
		"pairing.hub_identity_mismatch": errorz.Conflict,
		"pairing.hub_key_mismatch":      errorz.Conflict,
		"pairing.identity_rejected":     errorz.Conflict,

		"enrollment.token_invalid": errorz.InvalidArgument,

		"vault.sort_invalid":        errorz.InvalidArgument,
		"vault.not_found":           errorz.NotFound,
		"vault.state_invalid":       errorz.InvalidArgument,
		"vault.manifest_invalid":    errorz.InvalidArgument,
		"vault.not_participant":     errorz.InvalidArgument,
		"vault.access_rule_invalid": errorz.InvalidArgument,
		"vault.decision_invalid":    errorz.InvalidArgument,
		"vault.decision_conflict":   errorz.Conflict,
		"vault.expired":             errorz.Precondition,
		"vault.not_invited":         errorz.Conflict,
		"vault.immutable_mismatch":  errorz.Conflict,
		"vault.account_in_progress": errorz.Conflict,

		"ceremony.stale_attempt":        errorz.Conflict,
		"ceremony.expired":              errorz.Precondition,
		"ceremony.envelope_replay":      errorz.Conflict,
		"ceremony.invalid_envelope":     errorz.InvalidArgument,
		"ceremony.native_state_lost":    errorz.Conflict,
		"ceremony.public_key_mismatch":  errorz.Conflict,
		"ceremony.attestation_invalid":  errorz.InvalidArgument,
		"ceremony.identity_mismatch":    errorz.Conflict,
		"ceremony.unsupported_protocol": errorz.Precondition,
		"ceremony.aborted":              errorz.Conflict,

		"transaction.not_found":             errorz.NotFound,
		"transaction.sort_invalid":          errorz.InvalidArgument,
		"transaction.decision_invalid":      errorz.InvalidArgument,
		"transaction.decision_conflict":     errorz.Conflict,
		"transaction.expired":               errorz.Precondition,
		"transaction.not_pending":           errorz.Conflict,
		"transaction.state_invalid":         errorz.Conflict,
		"transaction.immutable_mismatch":    errorz.Conflict,
		"transaction.not_approved":          errorz.InvalidArgument,
		"transaction.result_superseded":     errorz.Conflict,
		"transaction.intent_refused":        errorz.InvalidArgument,
		"transaction.chain_gid_unsupported": errorz.InvalidArgument,

		"account.sort_invalid":               errorz.InvalidArgument,
		"account.not_found":                  errorz.NotFound,
		"account.state_invalid":              errorz.InvalidArgument,
		"account.suite_unsupported":          errorz.InvalidArgument,
		"account.address_format_unsupported": errorz.InvalidArgument,
		"account.attempt_conflict":           errorz.Conflict,
		"account.attempt_not_remintable":     errorz.Conflict,
		"account.attempt_not_found":          errorz.InvalidArgument,
		"account.certificate_conflict":       errorz.Conflict,
		"account.material_conflict":          errorz.Conflict,
		"account.material_unusable":          errorz.Internal,
		"account.material_key_mismatch":      errorz.Conflict,
		"account.immutable_mismatch":         errorz.Conflict,
		"account.manifest_invalid":           errorz.InvalidArgument,

		"audit.sort_invalid":         errorz.InvalidArgument,
		"audit.payload_hash_invalid": errorz.InvalidArgument,

		"storage.failure": errorz.Internal,
		"backend.failure": errorz.Internal,
	}
}

// registry is the package's own list of what it declares, as the format tests
// below consume it.
func registry() []*errorz.Error { return errorz.Registry() }

func TestTheDeclaredVocabularyIsExactlyTheRegistry(t *testing.T) {
	t.Parallel()

	want := declared()
	got := make(map[string]errorz.Kind, len(registry()))

	for _, sentinel := range registry() {
		got[sentinel.Code()] = sentinel.Kind()
	}

	require.Equal(t, want, got,
		"the codes this package declares are not the vocabulary it promises")
}

func TestResolveReturnsCodeKindDetail(t *testing.T) {
	t.Parallel()

	resolved := errorz.Resolve(errorz.PairingTokenMalformed)
	require.NotNil(t, resolved)
	require.Equal(t, "pairing.token_malformed", resolved.Code)
	require.Equal(t, errorz.InvalidArgument, resolved.Kind)
	require.Equal(t, errorz.PairingTokenMalformed.Error(), resolved.Detail)
	require.Empty(t, resolved.Params)

	// The same sentinel at the bottom of a chain: the classification a client
	// acts on is the sentinel's, never the wrapping context's.
	wrapped := fmt.Errorf("redeeming the enrollment token: %w", errorz.PairingTokenMalformed)
	resolved = errorz.Resolve(wrapped)
	require.NotNil(t, resolved)
	require.Equal(t, "pairing.token_malformed", resolved.Code)

	// Anything that is not an errorz value resolves to nil, so no cause chain
	// ever reaches a client through the resolver.
	require.Nil(t, errorz.Resolve(errors.New("connection reset by peer")))
	require.Nil(t, errorz.Resolve(fmt.Errorf("wrap: %w", errors.New("pgx: pool closed"))))
}

func TestWithParamKeepsSentinelIdentity(t *testing.T) {
	t.Parallel()

	err := errorz.SignerNameInvalid.WithParam(errorz.ParamReason, "the name is too long")

	require.ErrorIs(t, err, errorz.SignerNameInvalid)

	resolved := errorz.Resolve(err)
	require.NotNil(t, resolved)
	require.Equal(t, "signer.name_invalid", resolved.Code)
	require.Equal(t, errorz.InvalidArgument, resolved.Kind)
	require.Equal(t, map[errorz.ParamKey]string{errorz.ParamReason: "the name is too long"},
		resolved.Params)
}

func TestKindStatus(t *testing.T) {
	t.Parallel()

	cases := map[errorz.Kind]int{
		errorz.Unauthenticated: http.StatusUnauthorized,
		errorz.Forbidden:       http.StatusForbidden,
		errorz.InvalidArgument: http.StatusBadRequest,
		errorz.NotFound:        http.StatusNotFound,
		errorz.Precondition:    http.StatusUnprocessableEntity,
		errorz.Conflict:        http.StatusConflict,
		errorz.Unavailable:     http.StatusServiceUnavailable,
		errorz.Internal:        http.StatusInternalServerError,
	}

	for kind, want := range cases {
		if got := kind.Status(); got != want {
			require.Fail(t, "assertion failed", "Kind(%s).Status() = %d, want %d", kind, got, want)
		}
	}
}

func TestEveryCodeIsEntityDotReason(t *testing.T) {
	t.Parallel()

	shape := regexp.MustCompile(`^[a-z]+\.[a-z_]+$`)

	for _, sentinel := range registry() {
		code := sentinel.Code()

		require.True(t, shape.MatchString(code), "%s is not entity.reason", code)
		require.NotEmpty(t, sentinel.Error(), "%s has no detail", code)
		require.NotEmpty(t, sentinel.Kind(), "%s has no kind", code)
	}
}

func TestNoCodeIsDuplicated(t *testing.T) {
	t.Parallel()

	seen := make(map[string]struct{})

	for _, sentinel := range registry() {
		code := sentinel.Code()

		_, duplicate := seen[code]
		require.False(t, duplicate, "the code %s is declared twice", code)

		seen[code] = struct{}{}
	}
}
