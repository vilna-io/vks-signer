//nolint:testpackage // exercises the unexported Supervisor.signHello and its challengeBytes framing.
package announcementresponder

import (
	"context"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// recordingIdentity is the identity custodian as signHello uses it: real keys,
// real signatures, and a record of the exact canonical bytes it was asked to
// sign. That record is the whole point — it is the only place the question
// "what did this signer actually put its name to" can be answered directly.
type recordingIdentity struct {
	meta    domainsigner.Identity
	private identity.PrivateKey

	mu     sync.Mutex
	signed [][]byte
}

func newRecordingIdentity(t *testing.T) *recordingIdentity {
	t.Helper()

	public, private, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	signerID := ids.SignerID(uuid.New())

	return &recordingIdentity{
		meta: domainsigner.Identity{
			SignerID:          signerID,
			IdentityPublicKey: public,
		},
		private: private,
		mu:      sync.Mutex{},
		signed:  nil,
	}
}

func (r *recordingIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return r.meta, nil
}

func (r *recordingIdentity) SignSessionHello(
	_ context.Context, value domainsigner.SessionHelloCanonical,
) ([]byte, error) {
	r.mu.Lock()
	r.signed = append(r.signed, append([]byte(nil), value...))
	r.mu.Unlock()

	return identity.Sign(r.private, canonical.DomainSignerHello, value)
}

func (r *recordingIdentity) bodies() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([][]byte(nil), r.signed...)
}

// Names are mutable labels, not signed session identity. Changing only the name
// must preserve both the signed body and its signature.
func TestTwoHellosDifferingOnlyInNameSignTheSameBytes(t *testing.T) {
	t.Parallel()

	custodian := newRecordingIdentity(t)
	frozen := time.Unix(1_760_000_000, 0).UTC()

	supervisor := NewSupervisor(Dependencies{Identity: custodian}, nil)
	supervisor.clock = func() time.Time { return frozen }

	pinned := &pairing.HubPairing{
		HubID:             ids.HubID(uuid.New()),
		SessionGeneration: 41,
	}
	challenge := make([]byte, challengeBytes)

	first, err := supervisor.signHello(t.Context(), pinned, custodian.meta, challenge, "alpha")
	require.NoError(t, err)

	second, err := supervisor.signHello(t.Context(), pinned, custodian.meta, challenge, "beta")
	require.NoError(t, err)

	require.Equal(t, "alpha", first.Name)
	require.Equal(t, "beta", second.Name)

	bodies := custodian.bodies()
	require.Len(t, bodies, 2)
	require.Equal(t, bodies[0], bodies[1],
		"the announced name reached the bytes this signer signed")
	require.Equal(t, first.IdentitySignature, second.IdentitySignature,
		"changing the announced name changed the hello signature")
}

// The custodian holds the key, so the session fills in the body itself and
// has to check it the way the constructor would: a capability list that is
// not in signed form is refused before anything is signed.
func TestAHelloThatCannotBeAnnouncedIsNeverSigned(t *testing.T) {
	t.Parallel()

	custodian := newRecordingIdentity(t)

	supervisor := NewSupervisor(Dependencies{
		Identity: custodian,
		Announcement: pairing.Announcement{
			Release: support.Release{Major: 1, Minor: 0, Patch: 0},
			Capabilities: []support.Capability{
				support.FamilyV1(protocol.FamilyTron),
				support.FamilyV1(protocol.FamilyEVM),
			},
		},
	}, nil)

	pinned := &pairing.HubPairing{HubID: ids.HubID(uuid.New()), SessionGeneration: 1}

	_, err := supervisor.signHello(t.Context(), pinned, custodian.meta, make([]byte, challengeBytes), "alpha")
	require.Error(t, err)
	require.ErrorContains(t, err, "building the signer hello")
	require.True(t, endsProcess(err), "a build that cannot announce itself cannot repair that by reconnecting")
	require.Empty(t, custodian.bodies(), "a hello that failed validation was signed")
}
