package handlers_test

// The Hub support read, through the production application service and
// authorizer over a recorded row: which members each stored situation shows,
// and which it leaves out.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/hubsupportservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
)

// hubSupportStorage is the record the worker left, or none, or a failure.
type hubSupportStorage struct {
	record *pairing.HubSupport
	err    error
	active bool
	read   bool
}

func (s *hubSupportStorage) Do(ctx context.Context, fn func(context.Context) error) error {
	s.active = true
	defer func() { s.active = false }()

	return fn(ctx)
}

func (s *hubSupportStorage) Get(context.Context) (*pairing.HubSupport, bool, error) {
	s.read = s.active

	return s.record, s.record != nil, s.err
}

func hubSupportHubID() ids.HubID {
	return ids.HubID(uuid.MustParse("01993c3c-0000-7000-8000-000000000a01"))
}

func hubSupportRelease(t *testing.T, value string) support.Release {
	t.Helper()

	release, err := support.ParseRelease(value)
	require.NoError(t, err)

	return release
}

func hubSupportRecord(
	t *testing.T,
	capabilities []support.Capability,
	answer pairing.SupportAnswer,
) *pairing.HubSupport {
	t.Helper()

	answer.ObservedAt = time.Date(2026, time.December, 20, 10, 30, 0, 0, time.UTC)

	return &pairing.HubSupport{
		HubID: hubSupportHubID(),
		Announcement: pairing.Announcement{
			Release:      hubSupportRelease(t, "1.4.2"),
			Capabilities: capabilities,
		},
		Answer: answer,
		Policy: nil,
	}
}

func hubSupportAdmission(t *testing.T, status support.Status) pairing.SupportAnswer {
	t.Helper()

	return pairing.SupportAnswer{
		Admission:  &pairing.SupportAdmission{HubRelease: hubSupportRelease(t, "3.1.0"), Status: status},
		Refusal:    nil,
		ObservedAt: time.Time{},
	}
}

// hubSupportPolicy is a policy as the worker stores it: its canonical bytes
// and signature, here over two lines, one with every member and one with only
// the required ones.
func hubSupportPolicy(t *testing.T) *pairing.SupportPolicy {
	t.Helper()

	_, signing, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	issuedAt := time.Date(2026, time.December, 19, 8, 0, 0, 0, time.UTC).UnixMilli()
	policy, err := support.NewPolicy(signing, hubSupportHubID().UUID(), issuedAt, []support.PolicyLine{
		{
			Line:                   support.Line{Major: 1, Minor: 3},
			LatestPatch:            7,
			ReleasedAtUnixMs:       time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC).UnixMilli(),
			SupportedUntilUnixMs:   time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC).UnixMilli(),
			MinimumPatch:           5,
			MinimumPatchFromUnixMs: time.Date(2027, time.January, 15, 0, 0, 0, 0, time.UTC).UnixMilli(),
			Detail:                 "line 1.3 ends in March",
		},
		{
			Line:                   support.Line{Major: 1, Minor: 4},
			LatestPatch:            2,
			ReleasedAtUnixMs:       time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC).UnixMilli(),
			SupportedUntilUnixMs:   0,
			MinimumPatch:           0,
			MinimumPatchFromUnixMs: 0,
			Detail:                 "",
		},
	})
	require.NoError(t, err)

	return &pairing.SupportPolicy{
		Signed: pairing.SignedArtifact{
			Canonical:         policy.Canonical(),
			IdentitySignature: policy.IdentitySignature,
		},
		IssuedAtUnixMs: issuedAt,
	}
}

// hubSupportHandler composes the handler over storage for a principal of the
// given role whose session is in the given state.
func hubSupportHandler(
	t *testing.T,
	storage *hubSupportStorage,
	role auth.Role,
	state auth.SessionState,
) (*handlers.Handler, context.Context) {
	t.Helper()

	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	user := auth.User{
		ID:                 ids.UserID(uuid.New()),
		Login:              "hub-support-user",
		Role:               role,
		State:              auth.UserStateActive,
		CredentialsVersion: 1,
	}
	session := auth.Session{
		ID: ids.SessionID(uuid.New()), UserID: user.ID, State: state, CredentialsVersion: 1,
		ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour),
	}
	principal, err := auth.NewPrincipal(session, user)
	require.NoError(t, err)

	authorizer := authtest.NewAuthorizer(&authtest.Rows{User: user, Session: &session, Settings: auth.Settings{
		Policy: auth.PolicyOptional, InitializationState: auth.InitializationStateProvisioned,
	}}, nil, func() time.Time { return now })
	service := hubsupportservice.New(hubsupportservice.Params{
		Manager:    storage,
		Authorizer: authorizer,
		Repository: storage,
	})

	return handlers.New(handlers.Dependencies{HubSupport: service}), decode.WithPrincipal(t.Context(), principal)
}

// TestHandler_GetHubSupport pins, for every stored situation, the JSON the
// read answers with, so a member that should be absent cannot slip in as
// null, empty or zero.
func TestHandler_GetHubSupport(t *testing.T) {
	t.Parallel()

	allCapabilities := []support.Capability{support.AccountActivateV1, support.TransactionSignV1}

	for name, tc := range map[string]struct {
		record *pairing.HubSupport
		want   string
	}{
		"no record": {
			record: nil,
			want:   `{"item":{"state":"unknown","update_required":false}}`,
		},
		"supported, announced with no capabilities": {
			record: hubSupportRecord(t, nil, hubSupportAdmission(t, support.Status{
				State: support.StateSupported, LatestRelease: hubSupportRelease(t, "1.4.2"),
				SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
			})),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":[],"hub_release_version":"3.1.0",
				"state":"supported","latest_release":"1.4.2","update_required":false,
				"observed_at":"2026-12-20T10:30:00Z"}}`,
		},
		"update available with a deadline": {
			record: hubSupportRecord(t, allCapabilities, hubSupportAdmission(t, support.Status{
				State: support.StateUpdateAvailable, LatestRelease: hubSupportRelease(t, "1.4.5"),
				SupportedUntilUnixMs: time.Date(2027, time.January, 15, 0, 0, 0, 0, time.UTC).UnixMilli(),
				UpdateRequired:       true, Reason: support.ReasonPatchRequired, Detail: "update to 1.4.5",
			})),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"hub_release_version":"3.1.0","state":"update_available","latest_release":"1.4.5",
				"supported_until":"2027-01-15T00:00:00Z","update_required":true,
				"reason":"patch_required","detail":"update to 1.4.5",
				"observed_at":"2026-12-20T10:30:00Z"}}`,
		},
		"refused": {
			record: hubSupportRecord(t, allCapabilities, pairing.SupportAnswer{
				Admission: nil,
				Refusal: &pairing.SupportRefusal{
					MinimumRelease: hubSupportRelease(t, "1.5.0"),
					Reason:         support.ReasonLineExpired,
					Detail:         "line 1.4 ended",
				},
				ObservedAt: time.Time{},
			}),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"state":"update_required","minimum_release":"1.5.0","update_required":true,
				"reason":"line_expired","detail":"line 1.4 ended",
				"observed_at":"2026-12-20T10:30:00Z"}}`,
		},
		"a stored state this build does not name, with observed_at": {
			record: hubSupportRecord(t, allCapabilities, hubSupportAdmission(t, support.Status{
				State: 0, LatestRelease: hubSupportRelease(t, "2.0.0"),
				SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
			})),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"hub_release_version":"3.1.0","state":"unknown","latest_release":"2.0.0",
				"update_required":false,"observed_at":"2026-12-20T10:30:00Z"}}`,
		},
		"update available with a deadline and no update required": {
			record: hubSupportRecord(t, allCapabilities, hubSupportAdmission(t, support.Status{
				State: support.StateUpdateAvailable, LatestRelease: hubSupportRelease(t, "1.5.0"),
				SupportedUntilUnixMs: time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC).UnixMilli(),
				UpdateRequired:       false, Reason: support.ReasonNone, Detail: "line 1.4 ends in March",
			})),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"hub_release_version":"3.1.0","state":"update_available","latest_release":"1.5.0",
				"supported_until":"2027-03-01T00:00:00Z","update_required":false,
				"detail":"line 1.4 ends in March","observed_at":"2026-12-20T10:30:00Z"}}`,
		},
		"a stored policy": {
			record: func() *pairing.HubSupport {
				record := hubSupportRecord(t, allCapabilities, hubSupportAdmission(t, support.Status{
					State: support.StateSupported, LatestRelease: hubSupportRelease(t, "1.4.2"),
					SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
				}))
				record.Policy = hubSupportPolicy(t)

				return record
			}(),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"hub_release_version":"3.1.0","state":"supported","latest_release":"1.4.2",
				"update_required":false,"observed_at":"2026-12-20T10:30:00Z",
				"policy":{"issued_at":"2026-12-19T08:00:00Z","lines":[
					{"line":"1.3","released_at":"2026-06-01T00:00:00Z","supported_until":"2027-03-01T00:00:00Z",
					 "latest_patch":7,"minimum_patch":5,"minimum_patch_from":"2027-01-15T00:00:00Z",
					 "detail":"line 1.3 ends in March"},
					{"line":"1.4","released_at":"2026-11-01T00:00:00Z","latest_patch":2}]}}}`,
		},
		"a stored policy that no longer decodes": {
			record: func() *pairing.HubSupport {
				record := hubSupportRecord(t, allCapabilities, hubSupportAdmission(t, support.Status{
					State: support.StateSupported, LatestRelease: hubSupportRelease(t, "1.4.2"),
					SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
				}))
				record.Policy = &pairing.SupportPolicy{
					Signed:         pairing.SignedArtifact{Canonical: []byte{0xff}, IdentitySignature: []byte{1}},
					IssuedAtUnixMs: 1,
				}

				return record
			}(),
			want: `{"item":{
				"release_version":"1.4.2","capabilities":["account.activate.v1","transaction.sign.v1"],
				"hub_release_version":"3.1.0","state":"supported","latest_release":"1.4.2",
				"update_required":false,"observed_at":"2026-12-20T10:30:00Z"}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			storage := &hubSupportStorage{record: tc.record, err: nil, active: false, read: false}
			handler, ctx := hubSupportHandler(t, storage, auth.RoleOperator, auth.SessionStateAuthenticated)

			answer, err := handler.GetHubSupport(ctx, oas.GetHubSupportParams{})
			require.NoError(t, err)
			require.True(t, storage.read, "the record must be read inside the authorized unit of work")

			got, ok := answer.(*oas.HubSupportResponse)
			require.True(t, ok, "unexpected response %T", answer)

			encoded, err := json.Marshal(got)
			require.NoError(t, err)
			require.JSONEq(t, tc.want, string(encoded))
		})
	}

	t.Run("a storage failure is a problem, not unknown", func(t *testing.T) {
		t.Parallel()

		storage := &hubSupportStorage{record: nil, err: errorz.StorageFailure, active: false, read: false}
		handler, ctx := hubSupportHandler(t, storage, auth.RoleOwner, auth.SessionStateAuthenticated)

		answer, err := handler.GetHubSupport(ctx, oas.GetHubSupportParams{})
		require.ErrorIs(t, err, errorz.StorageFailure)
		require.Nil(t, answer)
		require.Equal(t, http.StatusInternalServerError, handler.NewError(ctx, err).StatusCode)
	})

	t.Run("a limited session is forbidden", func(t *testing.T) {
		t.Parallel()

		storage := &hubSupportStorage{
			record: hubSupportRecord(t, nil, hubSupportAdmission(t, support.Status{
				State: support.StateSupported, LatestRelease: hubSupportRelease(t, "1.4.2"),
				SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
			})),
			err: nil, active: false, read: false,
		}
		handler, ctx := hubSupportHandler(t, storage, auth.RoleOwner, auth.SessionStateTOTPRequired)

		answer, err := handler.GetHubSupport(ctx, oas.GetHubSupportParams{})
		require.ErrorIs(t, err, auth.ErrForbidden)
		require.Nil(t, answer)
		require.Equal(t, http.StatusForbidden, handler.NewError(ctx, err).StatusCode)
		require.False(t, storage.read, "a refused read must not reach the record")
	})
}

// A stored policy that no longer decodes is left out of every read and
// reported once, not on every read: a dashboard polling the endpoint must not
// turn one bad row into a log line per request. A different stored policy is
// reported again.
func TestAnUndecodableStoredPolicyIsLoggedOnce(t *testing.T) {
	t.Parallel()

	record := hubSupportRecord(t, nil, hubSupportAdmission(t, support.Status{
		State: support.StateSupported, LatestRelease: hubSupportRelease(t, "1.4.2"),
		SupportedUntilUnixMs: 0, UpdateRequired: false, Reason: support.ReasonNone, Detail: "",
	}))
	record.Policy = &pairing.SupportPolicy{
		Signed:         pairing.SignedArtifact{Canonical: []byte{0xff}, IdentitySignature: []byte{1}},
		IssuedAtUnixMs: 1,
	}

	storage := &hubSupportStorage{record: record, err: nil, active: false, read: false}
	handler, ctx := hubSupportHandler(t, storage, auth.RoleOperator, auth.SessionStateAuthenticated)

	var logs bytes.Buffer
	ctx = zerolog.New(&logs).WithContext(ctx)

	for range 3 {
		_, err := handler.GetHubSupport(ctx, oas.GetHubSupportParams{})
		require.NoError(t, err)
	}

	require.Equal(t, 1, strings.Count(logs.String(), "does not decode"),
		"one stored policy was reported more than once")

	record.Policy = &pairing.SupportPolicy{
		Signed:         pairing.SignedArtifact{Canonical: []byte{0xfe}, IdentitySignature: []byte{1}},
		IssuedAtUnixMs: 2,
	}

	_, err := handler.GetHubSupport(ctx, oas.GetHubSupportParams{})
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(logs.String(), "does not decode"),
		"a different stored policy was not reported")
}
