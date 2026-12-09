package statusservice_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

var errRead = errors.New("the read failed")

// reads records the order the three reads were made in.
type reads struct {
	order    []string
	failWith map[string]error
}

func (r *reads) step(name string) error {
	r.order = append(r.order, name)

	return r.failWith[name]
}

type pairingReader struct {
	*reads

	state statusservice.PairingState
}

func (p pairingReader) Read(context.Context, auth.Principal) (statusservice.PairingState, error) {
	return p.state, p.step("pairing")
}

type settingsReader struct {
	*reads

	names statusservice.SettingsStatus
}

func (s settingsReader) Read(context.Context, auth.Principal) (statusservice.SettingsStatus, error) {
	return s.names, s.step("settings")
}

type identityReader struct {
	*reads

	identity domainsigner.Identity
}

func (i identityReader) Metadata(context.Context) (domainsigner.Identity, error) {
	return i.identity, i.step("identity")
}

type lifecycle bool

func (l lifecycle) Draining() bool { return bool(l) }

func newService(r *reads, draining bool, now time.Time) *statusservice.Service {
	signerID := ids.SignerID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000a1"))

	return statusservice.New(statusservice.Params{
		Pairing: pairingReader{reads: r, state: statusservice.PairingState{State: pairing.StatePaired, Pending: true}},
		Settings: settingsReader{reads: r, names: statusservice.SettingsStatus{
			Name: "signer-01", HubName: "hub-01", HubNameStatus: "accepted",
		}},
		Identity: identityReader{reads: r, identity: domainsigner.Identity{
			SignerID:              signerID,
			IdentityFingerprint:   coreidentity.Fingerprint("sha256:aa"),
			EncryptionFingerprint: coreidentity.Fingerprint("sha256:bb"),
		}},
		Lifecycle: lifecycle(draining),
		Now:       func() time.Time { return now },
	})
}

func TestGetAssemblesTheStatusInOneCall(t *testing.T) {
	t.Parallel()

	r := &reads{}
	now := time.Date(2026, time.December, 8, 12, 30, 15, 987654321, time.FixedZone("x", 3600))

	got, err := newService(r, true, now).Get(t.Context(), auth.Principal{})
	require.NoError(t, err)

	require.Equal(t, statusservice.StatusResp{
		Draining:              true,
		SignerID:              uuid.MustParse("01993c3c-0000-7000-8000-0000000000a1"),
		IdentityFingerprint:   "sha256:aa",
		EncryptionFingerprint: "sha256:bb",
		Name:                  "signer-01",
		HubName:               "hub-01",
		HubNameStatus:         "accepted",
		PairingState:          pairing.StatePaired,
		PairingPending:        true,
		ObservedAt:            time.Date(2026, time.December, 8, 11, 30, 15, 987000000, time.UTC),
	}, got, "the moment of assembly is UTC and cut to the millisecond")
	require.Equal(t, []string{"pairing", "identity", "settings"}, r.order, "every read is made, in this order")
}

func TestGetStopsAtTheFirstFailedRead(t *testing.T) {
	t.Parallel()

	for _, step := range []string{"pairing", "identity", "settings"} {
		r := &reads{failWith: map[string]error{step: errRead}}

		_, err := newService(r, false, time.Now()).Get(t.Context(), auth.Principal{})

		require.ErrorIs(t, err, errRead, step)
		require.Equal(t, step, r.order[len(r.order)-1], "no read follows the failed one")
	}
}
