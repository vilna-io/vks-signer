package hubenrollment_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubenrollment"
	"github.com/vilna-io/vks-signer/internal/testutil/hubtest"
)

const hostileToken = "vksenroll:v1:HOSTILE-TOKEN-THAT-MUST-NEVER-ESCAPE"
const modulePath = "github.com/vilna-io/vks-signer"
const thisPackage = modulePath + "/internal/infrastructure/hubenrollment"

func TestBeginMapsTheHubsAnswerAndForwardsTheWholeToken(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t, hubtest.Usable(t))
	got, err := hubenrollment.NewWithTransport(hub.Credentials()).Begin(t.Context(), hub.URL, hostileToken)
	require.NoError(t, err)
	require.Equal(t, ids.HubID(hub.HubID), got.HubID)
	require.Equal(t, hub.IdentityKey, got.IdentityPublicKey)
	require.Equal(t, hub.Challenge, got.Challenge)
	require.Equal(t, hub.RelayAddress, got.RelayAddress)
	require.Equal(t, hub.ExpiresAtUnixMs, got.ExpiresAt.UnixMilli())
	require.Equal(t, hostileToken, hub.Observed().BeganWith)
	require.Equal(t, "/vks.relay.v1.SignerEnrollmentService/BeginEnrollment", hub.Observed().LastPath)
	require.NotContains(t, hub.Observed().LastPath, hostileToken)
}
func TestCompleteMapsTheHubsAnswerAndSubmitsTheSignedBundle(t *testing.T) {
	t.Parallel()
	hub := hubtest.Start(t, hubtest.Usable(t))
	submission := pairing.EnrollmentSubmission{
		Token:               hostileToken,
		SignerID:            ids.SignerID(uuid.New()),
		IdentityPublicKey:   make([]byte, 32),
		EncryptionPublicKey: make([]byte, 32),
		SignedAtUnixMs:      1700000000000,
		ChallengeSignature:  make([]byte, 64),
	}
	got, err := hubenrollment.NewWithTransport(hub.Credentials()).Complete(t.Context(), hub.URL, submission)
	require.NoError(t, err)
	require.Equal(t, ids.HubID(hub.HubID), got.HubID)
	require.Equal(t, hub.IdentityKey, got.IdentityPublicKey)
	require.Equal(t, hub.RelayAddress, got.RelayAddress)
	require.Equal(t, submission, hub.Observed().CompletedWith)
	require.Equal(t, "/vks.relay.v1.SignerEnrollmentService/CompleteEnrollment", hub.Observed().LastPath)
	require.NotContains(t, hub.Observed().LastPath, hostileToken)
}
func TestHubRefusalsBecomeTheirOwnClasses(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		code      codes.Code
		sentinel  error
		transient bool
	}{
		// The Hub answers an unknown, expired or already used token with one code:
		// FailedPrecondition (enrollment.token_invalid, Precondition kind).
		{codes.FailedPrecondition, pairing.ErrTokenRefused, false},
		{codes.InvalidArgument, pairing.ErrTokenRefused, false},
		{codes.Unauthenticated, pairing.ErrTokenRefused, false},
		{codes.PermissionDenied, pairing.ErrTokenRefused, false},
		// The Hub answers a signer identity already enrolled under another
		// enrollment as a conflict, which its enrollment table maps to Aborted.
		{codes.Aborted, pairing.ErrIdentityRejected, false},
		{codes.AlreadyExists, pairing.ErrHubUnavailable, false},
		{codes.Unavailable, pairing.ErrHubUnavailable, true},
		{codes.DeadlineExceeded, pairing.ErrHubUnavailable, true},
		{codes.Canceled, pairing.ErrHubUnavailable, false},
		{codes.Unknown, pairing.ErrHubUnavailable, false},
		{codes.NotFound, pairing.ErrHubUnavailable, false},
		{codes.ResourceExhausted, pairing.ErrHubUnavailable, false},
		{codes.OutOfRange, pairing.ErrHubUnavailable, false},
		{codes.Unimplemented, pairing.ErrHubUnavailable, false},
		{codes.Internal, pairing.ErrHubUnavailable, false},
		{codes.DataLoss, pairing.ErrHubUnavailable, false},
	} {
		t.Run(test.code.String(), func(t *testing.T) {
			t.Parallel()
			hub := hubtest.Usable(t)
			hub.Status = test.code
			hub.Message = hostileToken
			hubtest.Start(t, hub)
			client := hubenrollment.NewWithTransport(hub.Credentials())
			_, err := client.Begin(t.Context(), hub.URL, hostileToken)
			require.ErrorIs(t, err, test.sentinel)
			if test.transient {
				require.ErrorIs(t, err, pairing.ErrEnrollmentTransient)
			} else {
				require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
			}
			requireNoToken(t, err)
		})
	}
}
func TestMalformedAnswersAreFinalAndNeverCarryTheToken(t *testing.T) {
	t.Parallel()
	hub := hubtest.Usable(t)
	hub.IdentityKey = []byte(hostileToken)
	hubtest.Start(t, hub)
	_, err := hubenrollment.NewWithTransport(hub.Credentials()).Begin(t.Context(), hub.URL, hostileToken)
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
	requireNoToken(t, err)
}
func TestAHubThatNeverAnswersIsReportedAsUnavailable(t *testing.T) {
	t.Parallel()
	hub := hubtest.Usable(t)
	hub.Delay = time.Second
	hubtest.Start(t, hub)
	client := hubenrollment.NewWithTransport(hub.Credentials())
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err := client.Begin(ctx, hub.URL, hostileToken)
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	requireNoToken(t, err)
}
func TestOnlyAdaptersAndTestDoublesImportTheProtoContract(t *testing.T) {
	t.Parallel()
	importers := packagesImporting(t, "github.com/vilna-io/vks-proto/vks/relay/v1")
	require.Contains(t, importers, thisPackage)
	for _, pkg := range importers {
		require.Contains(
			t,
			[]string{
				thisPackage,
				modulePath + "/internal/infrastructure/hubclient",
				modulePath + "/internal/infrastructure/hubsupport",
				modulePath + "/internal/testutil/hubtest",
				modulePath + "/internal/testutil/relaytest",
			},
			pkg,
		)
	}
	require.Empty(
		t,
		packagesImporting(t, "github.com/vilna-io/vks-openapi/hub/oas"),
		"HTTP hub contract must leave the signer graph",
	)
}
func TestTheEnrollmentAdapterUsesGRPCAndNoHTTPHubContract(t *testing.T) {
	t.Parallel()
	imports := dependenciesOf(t, thisPackage)
	require.Contains(t, imports, "google.golang.org/grpc")
	require.Contains(t, imports, "github.com/vilna-io/vks-proto/vks/relay/v1")
	require.NotContains(t, imports, "github.com/vilna-io/vks-openapi/hub/oas")
}
func requireNoToken(t *testing.T, err error) {
	t.Helper()
	for _, rendering := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		require.NotContains(t, rendering, hostileToken)
		require.NotContains(t, rendering, strings.TrimPrefix(hostileToken, "vksenroll:v1:"))
	}
	body, marshalErr := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: err.Error()})
	require.NoError(t, marshalErr)
	require.NotContains(t, string(body), hostileToken)
}
func packagesImporting(t *testing.T, target string) []string {
	t.Helper()

	// The pattern is the whole module, spelled absolutely. "./..." would be
	// relative to the test binary's own directory — this package — and the
	// scan would then find only what it was already looking at.
	out := goList(t, "{{.ImportPath}} {{join .Imports \" \"}}", modulePath+"/...")

	var importers []string

	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if slices.Contains(fields[1:], target) {
			importers = append(importers, fields[0])
		}
	}

	return importers
}

// dependenciesOf lists the full transitive dependency set of one package.
func dependenciesOf(t *testing.T, pkg string) []string {
	t.Helper()

	out := goList(t, "{{join .Deps \"\\n\"}}", pkg)

	return strings.Split(strings.TrimSpace(out), "\n")
}

func goList(t *testing.T, format, pattern string) string {
	t.Helper()

	// No -e. It was added while the vault/account cutover left the tree
	// half-compiling, and it is exactly the wrong flag for a guard: -e turns a
	// package that fails to load into an error ENTRY the scan then reads as
	// ordinary output, so the one case this guard exists to see -- an import it
	// cannot resolve -- would pass silently. The tree compiles; a listing that
	// does not is a failure worth reporting.
	command := exec.CommandContext(t.Context(), "go", "list", "-f", format, pattern)
	command.Env = append(command.Environ(), "GOWORK=off")

	out, err := command.Output()
	require.NoError(t, err, "go list failed: %s", out)

	return string(out)
}
