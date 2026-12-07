package pairingservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"google.golang.org/grpc/codes"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubenrollment"
	"github.com/vilna-io/vks-signer/internal/testutil/hubtest"
)

// These tests compose the actual enrollment adapter and service against the
// generated gRPC server over trusted TLS. Two servers verify endpoint routing;
// substituted responses cross the same wire as successful enrollment.

// The exchange goes to the Hub the token names, and to nothing else. The decoy
// is a second, perfectly good Hub: only the endpoint inside the credential
// distinguishes them.
func TestBeginCallsTheHubTheTokenNamesAndNoOther(t *testing.T) {
	t.Parallel()

	exchange := newExchange(t)
	decoy := hubtest.Start(t, hubtest.Usable(t))

	pending, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)

	require.Equal(t, exchange.hub.HubID, pending.Item.HubID)
	require.Equal(t, 1, exchange.hub.Observed().Requests, "the Hub the token names was not called")
	require.Equal(t, "/vks.relay.v1.SignerEnrollmentService/BeginEnrollment", exchange.hub.Observed().LastPath)
	require.Zero(t, decoy.Observed().Requests, "a Hub the token does not name was called")
	require.Equal(t, exchange.token, exchange.hub.Observed().BeganWith,
		"the Hub is given the whole self-describing credential")
}

// The whole pairing, end to end over trusted TLS gRPC: the manager's token in, the
// committed singleton out, with the identity-signed bundle the Hub received
// verifiable against the signer's own public key.
func TestConfirmCompletesTheExchangeAgainstARealHub(t *testing.T) {
	t.Parallel()

	exchange := newExchange(t)

	_, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)

	committed, err := exchange.service.Confirm(t.Context())
	require.NoError(t, err)

	require.Equal(t, exchange.hub.HubID, committed.Item.HubID)
	require.Equal(t, exchange.hub.RelayAddress, committed.Item.Endpoint)
	require.Equal(t, "/vks.relay.v1.SignerEnrollmentService/CompleteEnrollment", exchange.hub.Observed().LastPath)

	submitted := exchange.hub.Observed().CompletedWith
	require.Equal(t, exchange.token, submitted.Token)
	require.Equal(t, exchange.identity.metadata.SignerID.UUID(), submitted.SignerID.UUID())
	require.Equal(t, []byte(exchange.identity.metadata.IdentityPublicKey), submitted.IdentityPublicKey)
	require.Equal(t, []byte(exchange.identity.metadata.EncryptionPublicKey), submitted.EncryptionPublicKey)
	require.NotEmpty(t, submitted.ChallengeSignature)
}

// Substituted identities and endpoints are refused over real TLS gRPC.
// Begin is checked against the token; completion against the confirmed answer.
func TestTheSubstitutionMatrixIsRefusedOverRealTLS(t *testing.T) {
	t.Parallel()

	otherHubID := uuid.Must(uuid.NewV7())
	otherKey, _, err := coreidentity.Generate(nil)
	require.NoError(t, err)

	beginCases := map[string]func(*hubtest.Hub){
		"begin naming another relay address": func(h *hubtest.Hub) {
			h.BeginRelay = "attacker.internal:9443"
		},
	}

	for name, substitute := range beginCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			exchange := newExchange(t, substitute)

			_, beginErr := exchange.service.Begin(t.Context(), exchange.token)
			require.ErrorIs(t, beginErr, pairing.ErrHubSubstitution)
			require.Nil(t, exchange.service.Pending().Item, "a refused begin must hold nothing")
		})
	}

	completeCases := map[string]func(*hubtest.Hub){
		"complete naming another Hub id":        func(h *hubtest.Hub) { h.CompleteHubID = &otherHubID },
		"complete naming another identity key":  func(h *hubtest.Hub) { h.CompleteKey = otherKey },
		"complete naming another relay address": func(h *hubtest.Hub) { h.CompleteRelay = "attacker.internal:9443" },
	}

	for name, substitute := range completeCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			exchange := newExchange(t)

			_, beginErr := exchange.service.Begin(t.Context(), exchange.token)
			require.NoError(t, beginErr)

			substitute(exchange.hub)

			_, confirmErr := exchange.service.Confirm(t.Context())
			require.ErrorIs(t, confirmErr, pairing.ErrHubSubstitution)

			require.Empty(t, exchange.repo.inserted, "a substituted completion was persisted")
			require.Empty(t, exchange.auditor.events)
			require.Nil(t, exchange.service.Pending().Item, "the attempt is zeroized either way")
		})
	}
}

// ── the composed exchange ─────────────────────────────────────────────────

type exchangeFixture struct {
	service  *managementFixture
	hub      *hubtest.Hub
	identity *stubIdentity
	repo     *stubRepository
	auditor  *stubAuditor
	token    string
}

func newExchange(t *testing.T, tune ...func(*hubtest.Hub)) *exchangeFixture {
	t.Helper()

	hub := hubtest.Usable(t)
	for _, apply := range tune {
		apply(hub)
	}

	hubtest.Start(t, hub)

	identity := newStubIdentity(t)
	repo := &stubRepository{}
	auditor := &stubAuditor{}

	return &exchangeFixture{
		service: testNew(t, testDeps{
			attempt:    pairingservice.NewAttempt(),
			auditor:    auditor,
			enrollment: hubenrollment.NewWithTransport(hub.Credentials()),
			identity:   identity,
			manager:    &stubManager{},
			repo:       repo,
			respMapper: pairingservice.NewRespMapper(),
			ttl:        attemptTTL,
			now:        time.Now,
		}),
		hub:      hub,
		identity: identity,
		repo:     repo,
		auditor:  auditor,
		token:    mintTokenFor(t, hub.RelayAddress, hostileSecret),
	}
}

func TestCompleteRetriesLostResponseOverRealTLS(t *testing.T) {
	t.Parallel()
	exchange := newExchange(t)
	exchange.hub.CompleteLosses = 1
	_, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)
	_, err = exchange.service.Confirm(t.Context())
	require.NoError(t, err)
	require.Equal(t, 2, exchange.hub.Observed().CompleteRequests)
	require.Len(t, exchange.identity.signed, 1, "one confirmation signs the proof once")
	require.Len(t, exchange.repo.inserted, 1)
	require.Len(t, exchange.auditor.events, 1)
	require.Nil(t, exchange.service.Pending().Item)
}

func TestConfirmationFinalRPCFailureDoesNotRetry(t *testing.T) {
	t.Parallel()
	for _, code := range []codes.Code{codes.Internal, codes.Unknown, codes.Unauthenticated, codes.AlreadyExists} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			exchange := newExchange(t)
			_, err := exchange.service.Begin(t.Context(), exchange.token)
			require.NoError(t, err)
			exchange.hub.Status = code
			exchange.hub.Message = exchange.token
			_, err = exchange.service.Confirm(t.Context())
			require.Error(t, err)
			require.Equal(t, 1, exchange.hub.Observed().CompleteRequests)
			require.Empty(t, exchange.repo.inserted)
			require.Nil(t, exchange.service.Pending().Item)
			requireNoToken(t, exchange.token, err)
		})
	}
}

func TestConfirmationCancellationStopsInFlightRPC(t *testing.T) {
	t.Parallel()
	exchange := newExchange(t)
	_, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)
	exchange.hub.Delay = time.Minute
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan struct{})
	var confirmationErr error
	go func() {
		defer close(finished)
		_, confirmationErr = exchange.service.Confirm(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("confirmation did not stop during cleanup")
		}
	})
	require.Eventually(t, func() bool {
		return exchange.hub.Observed().CompleteRequests == 1
	}, 5*time.Second, time.Millisecond, "confirmation never reached the server")
	cancel()
	select {
	case <-finished:
		require.Error(t, confirmationErr)
	case <-time.After(time.Second):
		t.Fatal("confirmation ignored cancellation of its in-flight RPC")
	}
	require.Equal(t, 1, exchange.hub.Observed().CompleteRequests)
	require.Empty(t, exchange.repo.inserted)
	require.Nil(t, exchange.service.Pending().Item)
}

func TestConfirmationPerCallTimeoutRetainsOneOverallBudget(t *testing.T) {
	t.Parallel()
	exchange := newExchange(t)
	_, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)
	exchange.hub.Delay = 2 * time.Second
	started := time.Now()
	_, err = exchange.service.Confirm(t.Context())
	require.Error(t, err)
	elapsed := time.Since(started)
	require.Greater(
		t,
		elapsed,
		4*time.Second,
		"per-call timeout must permit later attempts while overall budget remains",
	)
	require.Less(
		t,
		elapsed,
		5500*time.Millisecond,
		"three timeouts must not multiply the five-second confirmation budget",
	)
	require.Equal(t, 3, exchange.hub.Observed().CompleteRequests)
	require.Empty(t, exchange.repo.inserted)
	require.Nil(t, exchange.service.Pending().Item)
}

func TestConfirmationStopsAfterTLSProtocolRejection(t *testing.T) {
	t.Parallel()
	exchange := newExchange(t)
	_, err := exchange.service.Begin(t.Context(), exchange.token)
	require.NoError(t, err)
	exchange.hub.RejectTLSProtocol()
	_, err = exchange.service.Confirm(t.Context())
	require.ErrorIs(t, err, pairing.ErrHubUnavailable)
	require.Equal(t, int32(1), exchange.hub.TLSRefusals.Load(), "one final protocol refusal must stop confirmation")
	require.NotErrorIs(t, err, pairing.ErrEnrollmentTransient)
	require.Zero(t, exchange.hub.Observed().CompleteRequests, "credential must not cross a rejected TLS connection")
	require.Len(t, exchange.identity.signed, 1)
	require.Empty(t, exchange.repo.inserted)
	require.Empty(t, exchange.auditor.events)
	require.Nil(t, exchange.service.Pending().Item)
	requireNoToken(t, exchange.token, err)
}
