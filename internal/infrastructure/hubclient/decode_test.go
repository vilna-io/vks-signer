//nolint:testpackage // decodes account manifest frames through the unexported decodeHubFrame.
package hubclient

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// accountManifestFrame is an account manifest announcement carrying
// manifest and naming baseKeyEpoch as the base of a transfer.
func accountManifestFrame(manifest []byte, baseKeyEpoch uint64) *relayv1.HubFrame {
	accountID, attemptID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attemptID[:],
		StartsAtUnixMs: new(int64(100)), ManifestCanonical: manifest,
		KeyEpoch: new(uint64(4)), AttemptDeadlineUnixMs: new(int64(900)),
		BaseKeyEpoch: new(baseKeyEpoch),
	}.Build())

	return frame
}

// The base key epoch a transfer's manifest names reaches the worker beside
// the key epoch.
func TestTheAccountManifestCarriesTheBaseKeyEpoch(t *testing.T) {
	t.Parallel()

	control := decodedControl(t, accountManifestFrame([]byte("account-manifest"), 3), pairing.ControlAccountManifest)

	require.Equal(t, uint64(4), control.KeyEpoch)
	require.Equal(t, uint64(3), control.BaseKeyEpoch)
}

// A key generation starts from no base: a manifest at key epoch zero that
// names a base key epoch is malformed, while one naming none, or an absent
// field, reads as a key generation.
func TestAKeyGenerationNamingABaseIsUndecodable(t *testing.T) {
	t.Parallel()

	generation := func(baseKeyEpoch *uint64) *relayv1.HubFrame {
		accountID, attemptID := uuid.New(), uuid.New()

		frame := &relayv1.HubFrame{}
		frame.SetAccountManifest(relayv1.AccountManifest_builder{
			AccountId: accountID[:], AttemptId: attemptID[:], ManifestCanonical: []byte("account-manifest"),
			KeyEpoch: new(uint64(0)), BaseKeyEpoch: baseKeyEpoch,
		}.Build())

		return frame
	}

	frame, err := decodeHubFrame(generation(new(uint64(1))))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.False(t, frame.Control.AttemptID.IsZero(), "the refusal lost the attempt it names")

	for name, base := range map[string]*uint64{"a base of zero": new(uint64(0)), "no base": nil} {
		control := decodedControl(t, generation(base), pairing.ControlAccountManifest)
		require.Zero(t, control.BaseKeyEpoch, name)
		require.Zero(t, control.KeyEpoch, name)
	}
}

// The manifest an account manifest announcement carries is bounded before
// anything decodes or hashes it: one byte past the bound is refused with its
// class and its correlation and carries no manifest inland, and the largest
// manifest the core's constructors make fits.
func TestAnOversizedAccountManifestIsUndecodable(t *testing.T) {
	t.Parallel()

	frame, err := decodeHubFrame(accountManifestFrame(
		bytes.Repeat([]byte{0x5a}, account.MaxManifestCanonicalBytes+1), 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "an oversized manifest must not end the process")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.Equal(t, pairing.ControlAccountManifest, frame.Control.Class)
	require.Empty(t, frame.Control.Canonical, "a refused manifest was carried inland")
	require.False(t, frame.Control.AttemptID.IsZero(), "a refused manifest lost the attempt its refusal names")

	_, err = decodeHubFrame(accountManifestFrame(nil, 0))
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame, "an absent manifest is refused at decode")

	largest := largestAccountManifest(t).Canonical()
	require.LessOrEqual(t, len(largest), account.MaxManifestCanonicalBytes)

	control := decodedControl(t, accountManifestFrame(largest, 0), pairing.ControlAccountManifest)
	require.Equal(t, largest, control.Canonical)
}

// largestAccountManifest is the longest account manifest the core
// validates: the longest address format with its suite, every number at its
// widest, and backend strings far longer than any backend names itself.
func largestAccountManifest(t *testing.T) artifacts.AccountManifest {
	t.Helper()

	var format protocol.AddressFormat

	for _, candidate := range protocol.AddressFormatValues() {
		if _, derivable := protocol.SuiteOf(candidate); derivable && len(candidate) > len(format) {
			format = candidate
		}
	}

	suite, _ := protocol.SuiteOf(format)
	curve, _ := protocol.CurveOf(suite)
	scheme, _ := protocol.SchemeOf(suite)

	manifest := artifacts.AccountManifest{
		Version:       artifacts.AccountManifestVersion,
		AccountID:     uuid.New(),
		VaultHash:     "sha256:" + strings.Repeat("f", 64),
		AddressFormat: format,
		Protocol: artifacts.ProtocolBlock{
			Suite: suite, Scheme: scheme, Curve: curve,
			Backend: strings.Repeat("b", 256), BackendVersion: strings.Repeat("v", 256),
		},
		KeyEpoch:        math.MaxUint64,
		CreatedAtUnixMs: math.MinInt64,
		ExpiresAtUnixMs: math.MaxInt64,
	}
	require.NoError(t, manifest.Validate())

	return manifest
}
