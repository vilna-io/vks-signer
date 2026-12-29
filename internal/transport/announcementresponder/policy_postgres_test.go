package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// The fake record above follows the repository's rules; this test holds the
// session's policy path against the repository itself. A sequence of fetches
// -- a first policy, an older one, one issued at the same time, a failed
// fetch, a newer one -- leaves the newest policy in the table after each
// step, and the API process reads it back verified.
func TestTheStoredPolicyIsTheNewestTheSessionFetched(t *testing.T) {
	t.Parallel()

	database := pgtest.Clone(t)
	pool := database.Pool(t, pgtest.Owner, 3)

	source := newFakePolicySource()
	dialer := alwaysOpens()
	self := newHarness(t, dialer, func(c *announcementresponder.Config) {
		c.HubPolicyMinInterval = time.Nanosecond
	})
	self.pairings.appear()
	self.expectMaybeSessions(t)

	seedPairing(t, pool, self.hub)

	repo := postgres.NewHubSupportRepo(postgres.NewHandle(pool))
	first := self.hub.policy(t, 1_800_000_000_000)
	newest := self.hub.policy(t, 1_900_000_000_000)
	source.answers = []policyAnswer{
		first,
		self.hub.policy(t, 1_700_000_000_000),
		self.hub.policy(t, 1_800_000_000_000),
		{signed: pairing.SignedArtifact{}, err: errors.New("unavailable")},
		newest,
	}

	self.policy = source
	self.supervisor = announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer:       dialer,
		Pairings:     self.pairings,
		Transactions: &passthroughTransactions{inside: atomic.Int64{}},
		Identity:     self.identity,
		Control:      self.controls,
		MPC:          self.mpc,
		Drain:        self.drain,
		Settings:     self.settings,
		Support:      repo,
		Policy:       source,
		Config:       self.config,
		Announcement: testAnnouncement(),
	}, nil)

	// The policy is stored in PostgreSQL, which a synctest bubble cannot
	// reach: the harness's waits are real and wake on its doubles' changes.
	self.outsideTheBubble()
	self.start(t)
	self.handshake(t, dialer.stream(t, 0))

	want := []pairing.SignedArtifact{first.signed, first.signed, first.signed, first.signed, newest.signed}

	for index, signed := range want {
		// A fetch ends after its record in the real repository, and no double
		// sees that: the supervisor's own report of a fetch in flight is read
		// until it is over.
		require.Eventually(t, func() bool {
			return source.callCount() == index+1 && !self.supervisor.PolicyFetchRunning()
		}, patience, tick/2, "fetch %d never finished", index+1)
		require.True(t, bytes.Equal(storedSignature(t, repo), signed.IdentitySignature),
			"after fetch %d the table does not hold the newest policy", index+1)

		if index+1 < len(want) {
			dialer.stream(t, index).failReads(errors.New("the Hub closed the stream"))
			self.handshake(t, dialer.stream(t, index+1))
		}
	}

	stored, found, err := repo.Get(context.WithoutCancel(t.Context()))
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, stored.Policy)
	require.Equal(t, newest.signed, stored.Policy.Signed)
	require.Equal(t, int64(1_900_000_000_000), stored.Policy.IssuedAtUnixMs)
}

// storedSignature reads the stored policy's signature, nil when there is none.
func storedSignature(t *testing.T, repo *postgres.HubSupportRepo) []byte {
	t.Helper()

	stored, found, err := repo.Get(context.WithoutCancel(t.Context()))
	require.NoError(t, err)

	if !found || stored.Policy == nil {
		return nil
	}

	return stored.Policy.Signed.IdentitySignature
}
