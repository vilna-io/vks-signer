package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type statusItem struct {
	State                 string    `json:"state"`
	SignerID              string    `json:"signer_id"`
	Name                  string    `json:"name"`
	IdentityFingerprint   string    `json:"identity_fingerprint"`
	EncryptionFingerprint string    `json:"encryption_fingerprint"`
	PairingState          string    `json:"pairing_state"`
	HubName               string    `json:"hub_name"`
	HubNameStatus         string    `json:"hub_name_status"`
	ObservedAt            time.Time `json:"observed_at"`
}

type statusEnvelope struct {
	Item statusItem `json:"item"`
}

func decodeStatus(t *testing.T, body string) statusEnvelope {
	t.Helper()

	var envelope statusEnvelope
	require.NoError(t, json.Unmarshal([]byte(body), &envelope))

	return envelope
}

// The status projection is the one read a manager can make before anything
// else exists, so it reports identity and Hub relationship from the two
// sources that own them, never from a cached copy of its own.
func TestStatusProjectsIdentityAndAnUnpairedHub(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)

	status := decodeStatus(t, got.body).Item
	require.Equal(t, "ready", status.State)
	require.Equal(t, testSignerID, status.SignerID)
	require.Equal(t, testIdentityFingerprint, status.IdentityFingerprint)
	require.Equal(t, testEncryptionFingerprint, status.EncryptionFingerprint)
	require.Equal(t, "unpaired", status.PairingState)
	require.WithinDuration(t, time.Now().UTC(), status.ObservedAt, time.Minute)
}

// A committed pairing is the only thing that makes this signer paired; the
// pending state belongs to the in-process enrollment a later task owns.
func TestStatusReportsACommittedPairing(t *testing.T) {
	t.Parallel()

	server := newTestServer(
		t,
		&deps{identity: stubIdentity{metadata: testIdentity(t)}, pairing: &stubPairing{value: testPairing(t)}},
	)

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)
	require.Equal(t, "paired", decodeStatus(t, got.body).Item.PairingState)
}

// Withdrawal is visible to the manager while the server is still answering:
// that window is the whole point of the routing delay, and a status that kept
// saying ready through it would make the delay unobservable.
func TestStatusReportsDrainingAfterWithdrawal(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}, draining: true})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusOK, got.status)
	require.Equal(t, "draining", decodeStatus(t, got.body).Item.State)
}

// A failing identity read fails the request rather than answering with a
// half-filled projection, and the failure carries no cause chain: an unwrapped
// cause is exactly where a secret reaches a response body.
func TestStatusFailsClosedAndCarriesNoCauseChain(t *testing.T) {
	t.Parallel()

	const marker = "master-key-path-that-must-not-be-echoed"

	server := newTestServer(t, &deps{
		identity: stubIdentity{err: errors.New("opening " + marker)},
	})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusInternalServerError, got.status)
	require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
	require.NotContains(t, got.body, marker)
}

// The Hub read fails the same way, so a broken pairing table cannot be
// mistaken for an unpaired signer.
func TestStatusFailsClosedWhenTheHubProjectionIsUnavailable(t *testing.T) {
	t.Parallel()

	const marker = "postgres://vks_signer_api:secret@127.0.0.1/vks_signer"

	server := newTestServer(t, &deps{
		identity: stubIdentity{metadata: testIdentity(t)},
		pairing:  &stubPairing{err: errors.New("reading " + marker)},
	})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusInternalServerError, got.status)
	require.NotContains(t, got.body, marker)
}
