package announcementresponder_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	core "github.com/gokern/errorz"
	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// kindRow is one row of the resolver's test table: a Kind, a representative
// sentinel of that Kind from the registry itself, and the relay code the
// resolver must answer.
type kindRow struct {
	kind     errorz.Kind
	sentinel error
	want     pairing.ErrorCode
}

// kindTable is one representative sentinel per errorz.Kind. The sentinels are
// the registry's own, so the table exercises the exact values every refuse
// site hands over; a Kind that joins the registry without a row here is
// caught by TestTheKindTableSpansEveryKindTheRegistryDeclares, and a Kind
// that joins the constants without a switch arm fails the exhaustive linter.
func kindTable() []kindRow {
	return []kindRow{
		{kind: errorz.Unauthenticated, sentinel: errorz.AuthUnauthorized, want: pairing.ErrorControlOverload},
		{kind: errorz.Forbidden, sentinel: errorz.AuthForbidden, want: pairing.ErrorControlOverload},
		// InvalidArgument describes the announced artifact and maps to INTENT_INVALID.
		{errorz.InvalidArgument, errorz.RequestInvalid, pairing.ErrorIntentInvalid},
		// NotFound, Precondition and Conflict all say the announcement
		// disagrees with what this signer holds -- a window, a stored row, a
		// name nothing backs -- and the one code whose action is "close this
		// attempt" is STALE_ATTEMPT.
		{errorz.NotFound, errorz.VaultNotFound, pairing.ErrorStaleAttempt},
		{errorz.Precondition, errorz.PairingExpired, pairing.ErrorStaleAttempt},
		{errorz.Conflict, errorz.AccountImmutableMismatch, pairing.ErrorStaleAttempt},
		// Unavailable and Internal are this signer's health, not the
		// announcement's truth, and the retryable code keeps the control due
		// rather than ending the attempt -- the same reading the hub's own
		// error-mapping gives its storage and backend failures.
		{errorz.Unavailable, errorz.PairingHubUnavailable, pairing.ErrorControlOverload},
		{errorz.Internal, errorz.StorageFailure, pairing.ErrorControlOverload},
	}
}

// Each classified Kind must resolve consistently whether its sentinel is
// bare or wrapped.
func TestProtocolCodeResolvesEveryKind(t *testing.T) {
	t.Parallel()

	for _, row := range kindTable() {
		t.Run(string(row.kind), func(t *testing.T) {
			t.Parallel()

			require.Equal(t, row.want, workersannouncementresponder.ProtocolCodeForTest(row.sentinel))
			require.Equal(
				t,
				row.want,
				workersannouncementresponder.ProtocolCodeForTest(
					werr.Wrapf(row.sentinel, "wrapped for the site's own context"),
				),
			)
		})
	}
}

// The table's representatives must span every Kind the registry actually
// declares: a new sentinel under a Kind the table above has no row for would
// otherwise pass this file while the resolver's answer for it rests on the
// linter alone.
func TestTheKindTableSpansEveryKindTheRegistryDeclares(t *testing.T) {
	t.Parallel()

	represented := make(map[errorz.Kind]bool, len(kindTable()))
	for _, row := range kindTable() {
		represented[row.kind] = true
	}

	declared := make(map[errorz.Kind]bool)
	for _, sentinel := range core.Registry() {
		declared[sentinel.Kind()] = true
	}

	for kind := range declared {
		require.True(t, represented[kind], "no representative sentinel for Kind %s", kind)
	}
}

// InvalidIntent takes precedence over Kind, whether the cause is bare or
// wrapped. The same predicate determines the terminal-attempt reason.
func TestProtocolCodeResolvesTheInvalidIntentClass(t *testing.T) {
	t.Parallel()

	sentinels := []error{
		chain.ErrInputForeign,
		chain.ErrIntentInvalid,
		chain.ErrKindUnsupported,
		artifacts.ErrIntentInvalid,
		transactiondomain.ErrIntentInvalid,
	}

	for _, sentinel := range sentinels {
		t.Run(fmt.Sprint(sentinel), func(t *testing.T) {
			t.Parallel()

			require.Equal(t, pairing.ErrorIntentInvalid, workersannouncementresponder.ProtocolCodeForTest(sentinel))
			require.Equal(
				t,
				pairing.ErrorIntentInvalid,
				workersannouncementresponder.ProtocolCodeForTest(
					werr.Wrapf(sentinel, "preparing the announced intent"),
				),
			)
		})
	}
}

// A refusal with no classification is a caller bug. Panic rather than
// inventing a relay code for an unclassified failure.
func TestProtocolCodePanicsOnAFailureItCannotClassify(t *testing.T) {
	t.Parallel()

	for name, cause := range map[string]error{
		"an unclassified failure": errors.New("a failure no classifier claimed"),
		"a nil failure":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var recovered any
			func() {
				defer func() { recovered = recover() }()

				workersannouncementresponder.ProtocolCodeForTest(cause)
			}()

			require.NotNil(t, recovered)
			require.Contains(t, fmt.Sprint(recovered), "no errorz classification")
		})
	}
}

// excludedCode is one code the resolver never returns, with the reason: each
// is a protocol decision named at its own site -- an outcome of the attempt
// machinery or a statement of the ingress -- never a property of a failure
// class a Kind could carry.
type excludedCode struct {
	code   pairing.ErrorCode
	reason string
}

// The resolver's range plus this exclusion list must partition the closed V1
// vocabulary exactly: a code that appears in neither has no answer to "where
// does this code come from", and a code in both has two answers. The list is
// a slice rather than a map because the vocabulary itself is closed elsewhere
// (the enumeration below), not by this file's keys.
func TestEveryErrorCodeComesFromTheResolverOrTheExclusionList(t *testing.T) {
	t.Parallel()

	excluded := []excludedCode{
		{pairing.ErrorUnspecified, "the zero value; it names no action and is refused, not sent"},
		{pairing.ErrorAttemptExpired, "a deadline judgement, named at its site"},
		{pairing.ErrorEnvelopeReplay, "the envelope ingress's replay decision"},
		{pairing.ErrorInvalidEnvelope, "the envelope ingress's shape decision"},
		{pairing.ErrorNativeStateLost, "an execution outcome, named by the terminal machinery"},
		{pairing.ErrorPublicKeyMismatch, "an exact verification refusal of the terminal machinery"},
		{pairing.ErrorSessionPreempted, "a session-fence decision, never derived from a failure"},
		{pairing.ErrorUnsupportedProtocol, "session-terminal, so never derived from a failure"},
		{pairing.ErrorIdentityMismatch, "a pinned-identity refusal, not a failure class"},
		{pairing.ErrorAccountStateInvalid, "the account-terminal statement, named at its sites"},
		{pairing.ErrorUnsupportedMessage, "the session's answer to a frame it does not recognise"},
	}

	produced := make(map[pairing.ErrorCode]bool, 3)
	for _, row := range kindTable() {
		produced[workersannouncementresponder.ProtocolCodeForTest(row.sentinel)] = true
	}
	produced[pairing.ErrorIntentInvalid] = true // the invalid-intent class arm

	for _, row := range excluded {
		require.False(t, produced[row.code],
			"%s is both a resolver answer and an exclusion: %s", row.code, row.reason)
	}

	declared := make(map[pairing.ErrorCode]bool, len(pairing.ErrorCodes()))
	for _, code := range pairing.ErrorCodes() {
		declared[code] = true

		require.True(t, produced[code] || contains(excluded, code),
			"%s comes from neither the resolver nor the exclusion list", code)
	}

	require.Len(t, excluded, len(pairing.ErrorCodes())-len(produced),
		"the exclusion list must name every code the resolver does not answer")
}

// contains reports whether the exclusion list names the code.
func contains(excluded []excludedCode, code pairing.ErrorCode) bool {
	return slices.ContainsFunc(excluded, func(row excludedCode) bool { return row.code == code })
}
