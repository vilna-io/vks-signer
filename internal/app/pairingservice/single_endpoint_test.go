//nolint:testpackage // exercises the unexported enrollment-token parser parseToken and verifyBegin, whose refusal ordering the exported Begin only reaches through the Hub.
package pairingservice

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

func TestPairingSingleEndpoint(t *testing.T) {
	t.Parallel()
	secret := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, endpoint := range []string{"hub.internal:9443", "[2001:db8::1]:9443"} {
		payload, err := json.Marshal(map[string]string{"endpoint": endpoint, "secret": secret})
		require.NoError(t, err)
		token, err := parseToken(pairing.TokenPrefix + base64.RawURLEncoding.EncodeToString(payload))
		require.NoError(t, err)
		require.Equal(t, endpoint, token.endpoint)
	}
	for _, endpoint := range []string{"grpcs://hub.internal:9443", "dns:///hub.internal:9443", "user@hub.internal:9443", "hub.internal:9443/path", "hub.internal:9443?query", "hub.internal:9443#fragment", "hub.internal:0", "hub.internal:65536", "hub.internal:abc", ":9443", "[not-an-ip]:9443", "hub;other:9443", "hub\\othere:9443"} {
		payload, err := json.Marshal(map[string]string{"endpoint": endpoint, "secret": secret})
		require.NoError(t, err)
		_, err = parseToken(pairing.TokenPrefix + base64.RawURLEncoding.EncodeToString(payload))
		require.Error(t, err, endpoint)
	}
	payload, err := json.Marshal(
		map[string]string{"endpoint": "hub.internal:9443", "secret": secret, "hub_url": "http://other:8080"},
	)
	require.NoError(t, err)
	_, err = parseToken(pairing.TokenPrefix + base64.RawURLEncoding.EncodeToString(payload))
	require.Error(t, err)
}

func TestCompletedBeginPreservesLocalApprovalWindow(t *testing.T) {
	t.Parallel()
	public, _, err := coreidentity.Generate(nil)
	require.NoError(t, err)
	now := time.Now()
	begin := pairing.EnrollmentBegin{
		IsCompleted:       true,
		HubID:             ids.HubID(uuid.New()),
		IdentityPublicKey: public,
		Challenge:         make([]byte, 32),
		RelayAddress:      "hub.internal:9443",
		ExpiresAt:         now.Add(-time.Hour),
	}
	_, err = verifyBegin(begin, enrollmentToken{endpoint: "hub.internal:9443"}, now)
	require.NoError(t, err)
	begin.IsCompleted = false
	_, err = verifyBegin(begin, enrollmentToken{endpoint: "hub.internal:9443"}, now)
	require.ErrorIs(t, err, pairing.ErrEnrollmentExpired)
}
