package api_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gokern/httpchain"
	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

// The four decision routes each fix ONE verdict on ONE aggregate. A route
// that passed the wrong verdict down would still answer 200 with a plausible
// body, so what is asserted is the call the application service received.
func TestEachDecisionRouteFixesItsOwnVerdict(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d1")
	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d2")

	t.Run("accept", func(t *testing.T) {
		t.Parallel()

		vaults := &stubVaults{decided: decidedVault(t, invitationID, vault.DecisionAccepted)}
		_, client := newServerAndClient(t, &deps{vaults: vaults})

		answer, err := client.AcceptInvitation(t.Context(), oas.OptAcceptInvitationRequest{},
			oas.AcceptInvitationParams{InvitationID: invitationID})
		require.NoError(t, err)

		got, ok := answer.(*oas.InvitationResponse)
		require.True(t, ok, "unexpected response %T", answer)
		require.Equal(t, oas.InvitationState("accepted"), got.Item.State)
		require.Equal(t, "accepted", got.Item.Decision.Value)
		require.True(t, got.Item.DecidedAt.Set, "the decision time is committed with the state")

		require.Equal(t, []vaultservice.AcceptDTO{{InvitationID: invitationID, Body: nil}}, vaults.accepted)
		require.Empty(t, vaults.rejected)
	})

	t.Run("reject invitation", func(t *testing.T) {
		t.Parallel()

		vaults := &stubVaults{decided: decidedVault(t, invitationID, vault.DecisionRejected)}
		_, client := newServerAndClient(t, &deps{vaults: vaults})

		answer, err := client.RejectInvitation(t.Context(),
			oas.RejectInvitationParams{InvitationID: invitationID})
		require.NoError(t, err)

		got, ok := answer.(*oas.InvitationResponse)
		require.True(t, ok, "unexpected response %T", answer)
		require.Equal(t, oas.InvitationState("rejected"), got.Item.State)

		require.Equal(t, []ids.InvitationID{ids.InvitationID(invitationID)}, vaults.rejected)
		require.Empty(t, vaults.accepted)
	})

	t.Run("approve", func(t *testing.T) {
		t.Parallel()

		transactions := &stubTransactions{
			decided: decidedTransaction(t, transactionID, transactiondomain.DecisionApproved),
		}
		_, client := newServerAndClient(t, &deps{transactions: transactions})

		answer, err := client.ApproveTransaction(t.Context(),
			oas.ApproveTransactionParams{TransactionID: transactionID})
		require.NoError(t, err)

		got, ok := answer.(*oas.TransactionResponse)
		require.True(t, ok, "unexpected response %T", answer)
		require.Equal(t, oas.TransactionStateApproved, got.Item.State)
		require.Equal(t, oas.TransactionDecisionApproved, got.Item.Decision.Value)
		require.Equal(t, oas.DecisionSourceManager, got.Item.DecisionSource.Value)

		require.Equal(t, []transactionservice.DecideDTO{
			{TransactionID: transactionID, Decision: string(transactiondomain.DecisionApproved)},
		}, transactions.decisions)
	})

	t.Run("reject transaction", func(t *testing.T) {
		t.Parallel()

		transactions := &stubTransactions{
			decided: decidedTransaction(t, transactionID, transactiondomain.DecisionRejected),
		}
		_, client := newServerAndClient(t, &deps{transactions: transactions})

		answer, err := client.RejectTransaction(t.Context(),
			oas.RejectTransactionParams{TransactionID: transactionID})
		require.NoError(t, err)

		got, ok := answer.(*oas.TransactionResponse)
		require.True(t, ok, "unexpected response %T", answer)
		require.Equal(t, oas.TransactionStateRejected, got.Item.State)

		require.Equal(t, []transactionservice.DecideDTO{
			{TransactionID: transactionID, Decision: string(transactiondomain.DecisionRejected)},
		}, transactions.decisions)
	})
}

// An acceptance's body is decoded as the contract declares it and reaches
// the application service as the managers sent it: the service, which knows
// the invitation's kind, ignores it for a first version and compares it for a
// later one. A body the contract cannot have -- a field it does not declare,
// a malformed hash or id -- is refused before any service runs.
func TestAnAcceptanceBodyReachesTheServiceAsSent(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d3")
	removed := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d8")
	hash := "sha256:" + strings.Repeat("ab", 32)
	atRisk := "sha256:" + strings.Repeat("cd", 32)
	vaults := &stubVaults{decided: decidedVault(t, invitationID, vault.DecisionAccepted)}
	server := newTestServer(t, &deps{vaults: vaults})
	path := "/v1/invitations/" + invitationID.String() + "/actions/accept"

	got := do(t, server, http.MethodPost, path, "application/json",
		`{"version_hash_confirmed":"`+hash+`","new_holders_confirmed":true,`+
			`"removed_participants_confirmed":["`+removed.String()+`"],"accounts_at_risk_hash":"`+atRisk+`"}`)
	require.Equal(t, http.StatusOK, got.status)

	got = do(t, server, http.MethodPost, path, "application/json", `{"new_holders_confirmed":false}`)
	require.Equal(t, http.StatusOK, got.status)

	require.Equal(t, []vaultservice.AcceptDTO{
		{InvitationID: invitationID, Body: &vaultservice.AcceptBody{
			VersionHashConfirmed: hash, NewHoldersConfirmed: true,
			RemovedConfirmed: null.From([]uuid.UUID{removed}), AtRiskHash: null.From(atRisk),
		}},
		{InvitationID: invitationID, Body: &vaultservice.AcceptBody{
			VersionHashConfirmed: "", NewHoldersConfirmed: false,
			RemovedConfirmed: null.Null[[]uuid.UUID]{}, AtRiskHash: null.Null[string]{},
		}},
	}, vaults.accepted)

	for _, body := range []string{
		`{"decision":"rejected","decision_source":"automatic"}`,
		`{"version_hash_confirmed":"sha256:short"}`,
		`{"accounts_at_risk_hash":"sha256:short"}`,
		`{"accounts_at_risk_hash":"sha256:` + strings.Repeat("CD", 32) + `"}`,
		`{"accounts_losing_signing_confirmed":[]}`,
		`{"removed_participants_confirmed":["not-a-uuid"]}`,
		`{"new_holders_confirmed":"yes"}`,
	} {
		refused := do(t, server, http.MethodPost, path, "application/json", body)
		require.Equal(t, http.StatusBadRequest, refused.status, body)
	}

	require.Len(t, vaults.accepted, 2, "a refused body reaches no application service")
}

// Every refusal the vault decision vocabulary can produce becomes the status
// the contract declares for it, and each carries the code the manager acts on.
//
// The vault service raises errorz only — single-sentinel refusals with no
// domain twin — so the ladder matches by identity against errorz and the
// fakes below wrap the sentinel the way the service does.
func TestDecisionRefusalsBecomeTheirContractResponses(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d4")

	invitationCases := map[string]struct {
		err    error
		status int
		code   string
	}{
		"unknown": {
			err:    werr.Wrapf(errorz.VaultNotFound, "deciding the vault"),
			status: http.StatusNotFound,
		},
		"already decided the other way": {
			err:    werr.Wrapf(errorz.VaultDecisionConflict, "the vault already carries a decision"),
			status: http.StatusConflict, code: "vault.decision_conflict",
		},
		"no longer invited": {
			err:    werr.Wrapf(errorz.VaultNotInvited, "the vault is not waiting for a decision"),
			status: http.StatusConflict, code: "vault.not_invited",
		},
		"an account is still being generated": {
			err:    werr.Wrapf(errorz.VaultAccountInProgress, "this vault has an account in progress"),
			status: http.StatusConflict, code: "vault.account_in_progress",
		},
		"moved between reading and deciding": {
			err:    werr.Wrapf(errorz.VaultImmutableMismatch, "the vault changed since it was read"),
			status: http.StatusConflict, code: "vault.immutable_mismatch",
		},
		"expired": {
			err:    werr.Wrapf(errorz.VaultExpired, "the vault's window has closed"),
			status: http.StatusUnprocessableEntity, code: "vault.expired",
		},
		"a storage failure": {
			err:    werr.Wrapf(errorz.StorageFailure, "reading the vault"),
			status: http.StatusInternalServerError, code: "storage.failure",
		},
		"no such invitation": {
			err:    werr.Wrapf(errorz.InvitationNotFound, "no invitation"),
			status: http.StatusNotFound, code: "invitation.not_found",
		},
		"decided already": {
			err:    werr.Wrapf(errorz.InvitationNotPending, "decided"),
			status: http.StatusConflict, code: "invitation.not_pending",
		},
		"withdrawn": {
			err:    werr.Wrapf(errorz.InvitationWithdrawn, "withdrawn"),
			status: http.StatusConflict, code: "invitation.withdrawn",
		},
		"a sibling is live": {
			err:    werr.Wrapf(errorz.InvitationSiblingLive, "sibling"),
			status: http.StatusConflict, code: "invitation.sibling_live",
		},
		"restored from a backup": {
			err:    werr.Wrapf(errorz.VaultRestoredFromBackup, "restored"),
			status: http.StatusConflict, code: "vault.restored_from_backup",
		},
		"past the deadline": {
			err:    werr.Wrapf(errorz.InvitationExpired, "expired"),
			status: http.StatusUnprocessableEntity, code: "invitation.expired",
		},
		"a mark missing": {
			err:    werr.Wrapf(errorz.InvitationMarksMissing, "marks"),
			status: http.StatusUnprocessableEntity, code: "invitation.marks_missing",
		},
		"the accounts unconfirmed": {
			err:    werr.Wrapf(errorz.InvitationAccountsUnconfirmed, "accounts"),
			status: http.StatusUnprocessableEntity, code: "invitation.accounts_unconfirmed",
		},
		"the accounts at risk unreadable": {
			err:    werr.Wrapf(errorz.BackendFailure, "naming the accounts that would lose signing"),
			status: http.StatusInternalServerError, code: "backend.failure",
		},
	}

	for name, testCase := range invitationCases {
		t.Run("invitation/"+name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, &deps{
				vaults: &stubVaults{decideErr: testCase.err},
			})

			got := do(t, server, http.MethodPost,
				"/v1/invitations/"+invitationID.String()+"/actions/accept", "", "")

			require.Equal(t, testCase.status, got.status)
			requireProblemStatus(t, got.body, testCase.status)

			if testCase.code != "" {
				require.Contains(t, got.body, `"code":"`+testCase.code+`"`)
			}
		})
	}

	transactionCases := map[string]struct {
		err    error
		status int
	}{
		"unknown": {
			err: werr.Wrapf(
				errors.Join(errorz.TransactionNotFound, transactiondomain.ErrNotFound), "deciding the transaction"),
			status: http.StatusNotFound,
		},
		"already decided the other way": {
			err: werr.Wrapf(
				errors.Join(errorz.TransactionDecisionConflict, transactiondomain.ErrDecisionConflict),
				"the transaction already carries a different decision",
			),
			status: http.StatusConflict,
		},
		"no longer pending": {
			err: werr.Wrapf(
				errors.Join(errorz.TransactionNotPending, transactiondomain.ErrNotPending),
				"the transaction is not pending a decision",
			),
			status: http.StatusConflict,
		},
		"moved between signing and committing": {
			err: werr.Wrapf(
				errors.Join(errorz.TransactionImmutableMismatch, transactiondomain.ErrImmutableMismatch),
				"the transaction's immutable axes moved",
			),
			status: http.StatusConflict,
		},
		"expired": {
			err: werr.Wrapf(
				errors.Join(errorz.TransactionExpired, transactiondomain.ErrExpired),
				"the transaction's window has closed",
			),
			status: http.StatusUnprocessableEntity,
		},
		"a storage failure": {
			err:    werr.Wrapf(errorz.StorageFailure, "reading the transaction"),
			status: http.StatusInternalServerError,
		},
	}

	for name, testCase := range transactionCases {
		t.Run("transaction/"+name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, &deps{
				transactions: &stubTransactions{decideErr: testCase.err},
			})

			got := do(t, server, http.MethodPost,
				"/v1/transactions/"+invitationID.String()+"/actions/approve", "", "")

			require.Equal(t, testCase.status, got.status)
			requireProblemStatus(t, got.body, testCase.status)
		})
	}
}

// A decision response is the same projection the GET returns. The vault's own
// hash is what it publishes; the exact signed acceptance bytes stay in
// storage — the contract declares no field for them, and a response that
// carried them would put a signed artifact in a browser's memory for no
// reason. A transaction decision, by contrast, names its artifact by hash.
func TestADecisionResponsePublishesHashesAndNotTheArtifactBytes(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d5")
	decided := decidedVault(t, invitationID, vault.DecisionAccepted)
	server := newTestServer(t, &deps{vaults: &stubVaults{decided: decided}})

	got := do(t, server, http.MethodPost,
		"/v1/invitations/"+invitationID.String()+"/actions/accept", "", "")

	require.Equal(t, http.StatusOK, got.status)
	require.Contains(t, got.body, decided.VaultHash)
	requireNoStorageBytes(t, got.body)

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d7")
	transactionServer := newTestServer(t, &deps{transactions: &stubTransactions{
		decided: decidedTransaction(t, transactionID, transactiondomain.DecisionApproved),
	}})

	approved := do(t, transactionServer, http.MethodPost,
		"/v1/transactions/"+transactionID.String()+"/actions/approve", "", "")

	require.Equal(t, http.StatusOK, approved.status)
	require.Contains(t, approved.body, fixtureArtifactHash,
		"the transaction decision names its artifact by hash")
	requireNoStorageBytes(t, approved.body)
}

// API success means "committed locally" and says nothing more.
//
// An approval is the case that could most easily overclaim: the response must
// not name a signing attempt, a transaction hash, a result payload or a Hub,
// and its state must be approved rather than signing or signed — because none
// of that has happened, and nothing in this path could have made it happen.
func TestApprovalMeansCommittedLocallyAndClaimsNothingMore(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d6")
	transactions := &stubTransactions{
		decided: decidedTransaction(t, transactionID, transactiondomain.DecisionApproved),
	}
	server, client := newServerAndClient(t, &deps{transactions: transactions})

	answer, err := client.ApproveTransaction(t.Context(),
		oas.ApproveTransactionParams{TransactionID: transactionID})
	require.NoError(t, err)

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.TransactionStateApproved, got.Item.State)
	require.False(t, got.Item.SigningAttemptID.Set, "an approval claimed a signing attempt")
	require.False(t, got.Item.TransactionHash.Set, "an approval claimed a signed transaction")
	require.False(t, got.Item.ResultPayloadHash.Set, "an approval claimed a result")

	raw := do(t, server, http.MethodPost,
		"/v1/transactions/"+transactionID.String()+"/actions/approve", "", "")
	for _, claim := range []string{"hub", "Hub", "deliver", "sent", "accepted_by"} {
		require.NotContains(t, raw.body, claim,
			"a decision response made a claim about delivery or acceptance")
	}
}

// The request-body cap is installed on the handler this process
// serves, and it refuses BEFORE the generated decoder reads the body.
//
// The discriminating body is the point of this test. Its enrollment token is
// short and perfectly legal — the contract's own maxLength is 4096, and an
// oversized TOKEN would be refused by the generated validator whether a cap
// existed or not, which is exactly the test that proves nothing. The size here
// is JSON whitespace instead: without the cap the body decodes and the
// application service is called; with it, the read stops and nothing is
// decoded at all.
func TestTheServerRefusesAnOversizedRequestBodyWithoutDecodingIt(t *testing.T) {
	t.Parallel()

	pairing := &stubPairing{pending: testPendingPairing(t)}
	server := newTestServer(t, &deps{pairing: pairing, settings: testNamedSettings()})

	const token = "vksenroll:v1:HOSTILE-TOKEN-THAT-MUST-NEVER-BE-ECHOED"

	body := `{"enrollment_token":"` + token + `"` +
		strings.Repeat(" ", int(apimiddleware.MaxRequestBodyBytes)) + `}`

	got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json", body)

	require.Equal(t, http.StatusBadRequest, got.status)
	require.Empty(t, pairing.begun, "an oversized body was decoded and reached the application service")
	require.NotContains(t, got.body, token, "the refusal echoed the body it refused")
	require.NotContains(t, got.body, "HOSTILE-TOKEN-THAT-MUST-NEVER-BE-ECHOED")
}

// The complement, and the reason the cap is a resource bound rather than a
// validation rule: the SAME body one byte under the cap still decodes and is
// judged on its content.
func TestABodyUnderTheCapIsStillDecoded(t *testing.T) {
	t.Parallel()

	pairing := &stubPairing{pending: testPendingPairing(t)}
	server := newTestServer(t, &deps{pairing: pairing, settings: testNamedSettings()})

	const token = "vksenroll:v1:A-LEGAL-TOKEN"

	prefix := `{"enrollment_token":"` + token + `"`
	padding := int(apimiddleware.MaxRequestBodyBytes) - len(prefix) - 1
	body := prefix + strings.Repeat(" ", padding) + `}`

	require.Len(t, body, int(apimiddleware.MaxRequestBodyBytes))

	got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json", body)

	require.Equal(t, http.StatusOK, got.status)
	require.Equal(t, []string{token}, pairing.begun)
}

// The shared body cap as this API configures it, tested where its behaviour is visible: the body stops
// being readable at exactly the cap, and the read fails with net/http's own
// MaxBytesError rather than with a short read a handler could mistake for the
// end of the body.
func TestBodyLimitStopsTheReadAtTheCap(t *testing.T) {
	t.Parallel()

	var (
		read    int64
		readErr error
	)

	capBody, err := httpchain.BodyLimit(apimiddleware.MaxRequestBodyBytes)
	require.NoError(t, err)

	probe := capBody(http.HandlerFunc(
		func(_ http.ResponseWriter, r *http.Request) {
			read, readErr = io.Copy(io.Discard, r.Body)
		}))

	server := httptest.NewServer(probe)
	t.Cleanup(server.Close)

	body := strings.Repeat("A", int(apimiddleware.MaxRequestBodyBytes)+1)

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodPost, server.URL, strings.NewReader(body))
	require.NoError(t, err)

	response, err := server.Client().Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	var maxBytes *http.MaxBytesError

	require.ErrorAs(t, readErr, &maxBytes,
		"the read did not stop at the cap (%v)", readErr)
	require.Equal(t, apimiddleware.MaxRequestBodyBytes, read,
		"the readable prefix is not exactly the cap")
}

// ── fixtures ─────────────────────────────────────────────────────────────

func decidedVault(
	t *testing.T, vaultID uuid.UUID, decision vault.Decision,
) *vault.Vault {
	t.Helper()

	value := fixtureVault(t, vaultID)
	decidedAt := time.Unix(1_700_000_300, 0).UTC()

	value.State = vault.StateAccepted

	if decision == vault.DecisionRejected {
		value.State = vault.StateRejected
	}

	value.DecidedAt = null.From(decidedAt)
	value.Acceptance = &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: []byte("DECISION-ARTIFACT-BYTES-MUST-NOT-REACH-A-RESPONSE"),
		ArtifactHash:  fixtureArtifactHash,
		DecidedAt:     decidedAt,
	}

	return value
}

func decidedTransaction(
	t *testing.T, transactionID uuid.UUID, decision transactiondomain.Decision,
) *transactiondomain.Transaction {
	t.Helper()

	value := fixtureTransaction(t, transactionID)
	value.State = transactiondomain.StateApproved

	if decision == transactiondomain.DecisionRejected {
		value.State = transactiondomain.StateRejected
	}

	value.Decision = &transactiondomain.StoredDecision{
		Decision:      decision,
		Source:        transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte("DECISION-ARTIFACT-BYTES-MUST-NOT-REACH-A-RESPONSE"),
		ArtifactHash:  fixtureArtifactHash,
		DecidedAt:     time.Unix(1_700_000_300, 0).UTC(),
	}

	return value
}

// requireProblemStatus reads the status back out of the body as well as off
// the response line: a Problem whose own "status" member disagrees with the
// HTTP status is a body a client cannot trust.
func requireProblemStatus(t *testing.T, body string, status int) {
	t.Helper()

	var problem struct {
		Status int    `json:"status"`
		Code   string `json:"code"`
	}

	require.NoError(t, json.Unmarshal([]byte(body), &problem))
	require.Equal(t, status, problem.Status)
	require.NotEmpty(t, problem.Code)
}

// A rejection the service refuses for a vault restored from a backup, or for
// a version this signer already accepted, is the contract's 409 under its own
// code on the reject route too.
func TestARejectionRefusalBecomesItsContractResponse(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d9")

	for code, err := range map[string]error{
		"vault.restored_from_backup": werr.Wrapf(errorz.VaultRestoredFromBackup, "restored"),
		"invitation.not_pending":     werr.Wrapf(errorz.InvitationNotPending, "accepted already"),
	} {
		server := newTestServer(t, &deps{vaults: &stubVaults{decideErr: err}})

		got := do(t, server, http.MethodPost, "/v1/invitations/"+invitationID.String()+"/actions/reject", "", "")
		require.Equal(t, http.StatusConflict, got.status, code)
		requireProblemStatus(t, got.body, http.StatusConflict)
		require.Contains(t, got.body, `"code":"`+code+`"`)
	}
}
