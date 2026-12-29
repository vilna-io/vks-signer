package announcementresponder_test

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// The node name, end to end through a session: it is announced in every hello,
// the Hub's answer is recorded against the settings row, and a rename reaches
// a live session the only way the two processes can speak — through Postgres.
//
// The one rule underneath all of it is that a name is a LABEL: it is outside
// the signed body in both directions, and no answer about it — not a conflict,
// not a status this build cannot name, not a storage failure — may end a
// session or a process.

// The hello carries the name its manager set, and the signature over the hello
// stands over a body that does not contain it.
//
// The second half is what the assertion below actually proves: the body is
// rebuilt here from the fields the hello carries, WITHOUT the name, and it
// verifies. An implementation that folded the announced name into the bytes it
// signed would fail that verification, which is the mutation this test exists
// to catch.
func TestTheHelloAnnouncesTheManagersNameOutsideItsSignedBody(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.rename("owner-node")
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		hello := self.handshake(t, dialer.stream(t, 0))

		require.Equal(t, "owner-node", hello.Name, "the hello did not announce the name its manager set")

		body := signedHelloBody(hello)

		require.NoError(t, body.Verify(self.identity.meta.IdentityPublicKey),
			"the announced name reached the signed hello body")
	})
}

// The Hub's answer lands on the settings row. ACCEPTED means the catalogue now
// holds this name, and the row records both halves: what was answered and what
// the Hub called it.
func TestAnAcceptedNameIsRecordedAgainstTheSettingsRow(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.rename("owner")
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "owner", pairing.SignerNameAccepted)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		synctest.Wait()
		require.NotEmpty(t, self.settings.recorded(), "the Hub's answer about the name was never recorded")

		require.Equal(t,
			hubNameAnswer{name: "owner", status: domainsettings.HubNameStatusAccepted},
			self.settings.recorded()[0])
	})
}

// A conflict is recorded and NOTHING else happens: the session is established
// exactly as it would have been, because a name never gates a connection. The
// name written is the one the Hub KEPT, which is the other holder's — display
// data this signer did not get.
func TestAConflictingNameIsRecordedAndTheSessionContinues(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.rename("owner")
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "owner-elsewhere", pairing.SignerNameConflict)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		synctest.Wait()
		require.NotEmpty(t, self.settings.recorded(), "the Hub's conflict answer was never recorded")

		require.Equal(t,
			hubNameAnswer{name: "owner-elsewhere", status: domainsettings.HubNameStatusConflict},
			self.settings.recorded()[0])

		// A reconnect would wait one backoff step; let it pass.
		time.Sleep(self.config.BackoffMax)
		synctest.Wait()

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status(),
			"a name conflict ended the session")
		require.Equal(t, 1, dialer.callCount(), "a name conflict caused a reconnect")
		require.Zero(t, self.withdrawn.Load(), "a name conflict withdrew readiness")
	})
}

// A Hub that answers nothing about the name — an older one, or one that had
// nothing to say — is recorded as UNKNOWN rather than as an acceptance.
func TestAHubThatAnswersNothingAboutTheNameIsRecordedAsUnknown(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		synctest.Wait()
		require.NotEmpty(t, self.settings.recorded(), "the Hub's silence about the name was never recorded")

		require.Equal(t,
			hubNameAnswer{name: "", status: domainsettings.HubNameStatusUnknown},
			self.settings.recorded()[0])
	})
}

// The answer is read only AFTER the signed body verifies. A hostile Hub that
// names this signer whatever it likes writes nothing at all: the attempt ends
// on the pinned-identity failure, and the settings row is untouched.
func TestAHubHelloThatDoesNotVerifyRecordsNothingAboutTheName(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)

		// Everything conforming except the key it signs with: the frame still
		// carries a name and a verdict, and neither may reach storage.
		hostile := self.hub.hello(self.identity.meta.SignerID, hello.HubNonce).
			answering("attacker-chosen", pairing.SignerNameAccepted)
		hostile.signing = newHubKeys(t).private

		stream.push(t, helloFrame(hostile.sign(t)))

		self.redialed(t, 1)
		require.Empty(t, self.settings.recorded(),
			"a hub hello that did not verify wrote a name to the settings row")
	})
}

// A signer that has never been named announces nothing and connects anyway.
//
// The API process refuses to pair before a name exists, so a deployment does
// not reach this state; the code must still not treat the absent row as a
// failure, because absence is the state rather than an error.
func TestANeverNamedSignerAnnouncesNoNameAndStillConnects(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.vanish()
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		hello := self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.Empty(t, hello.Name, "a never-named signer announced a name")
	})
}

var errSettingsUnavailable = errors.New("the settings row could not be read")

// A settings read that fails before the hello is an ordinary connection
// failure: this signer reconnects and reads again, exactly as it does when the
// pairing row cannot be read. Announcing an empty name instead would be a
// claim about the manager's intent that this process cannot make.
func TestASettingsReadFailureReconnectsWithoutEndingTheProcess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.failGet(errSettingsUnavailable)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// Each attempt reads once and fails; the next comes one backoff step
		// later, none longer than BackoffMax.
		self.settings.awaitReads(t, self.config.BackoffMax, 3)

		require.Zero(t, self.withdrawn.Load(), "an unreadable settings row withdrew readiness")

		select {
		case err := <-self.outcome:
			t.Fatalf("the process ended on an unreadable settings row: %v", err)
		default:
		}
	})
}

// A write that fails leaves the session alone. The answer is not lost: the Hub
// repeats it in the hello of the next session, and this signer will record it
// then.
func TestAFailedHubNameWriteKeepsTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.failSet(errSettingsUnavailable)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "owner", pairing.SignerNameAccepted)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// A reconnect would wait one backoff step; let it pass.
		time.Sleep(self.config.BackoffMax)
		synctest.Wait()

		require.Equal(t, 1, dialer.callCount(), "a failed name write caused a reconnect")
		require.Zero(t, self.withdrawn.Load(), "a failed name write withdrew readiness")
	})
}

// The rename path, which is the whole reason the settings row is read on a
// tick at all: Postgres is the only boundary between the two processes, so a
// manager's PUT reaches a live session by being READ, not by being signalled.
//
// The session ends non-terminally, the process stays up, and the hello of the
// session that replaces it announces the new name.
func TestARenameEndsTheSessionAndTheNextHelloCarriesTheNewName(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.rename("before")
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		first := self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)
		require.Equal(t, "before", first.Name)

		// The other half of the comparison, and the half a test that only renames
		// cannot see: several ticks' worth of reads while the name is exactly what
		// this session announced end nothing at all. Without it, a comparison that
		// trips on every tick would pass this test on timing alone.
		self.settings.awaitReads(t, self.config.HeartbeatInterval, 3)
		require.Equal(t, 1, dialer.callCount(), "a session ended although its name had not changed")

		self.settings.rename("after")

		second := self.handshake(t, self.redialed(t, 1))

		require.Equal(t, "after", second.Name, "the session that replaced the renamed one announced the old name")
		require.Greater(t, second.SessionGeneration, first.SessionGeneration,
			"the replacement session did not fence the one the rename ended")
		require.Zero(t, self.withdrawn.Load(), "a rename withdrew readiness")
		require.Empty(t, self.steps.recorded(), "a rename ran shutdown work")
	})
}

// The rename ends a session that WAS established, so the reconnect counter is
// reset and the next attempt waits out the first backoff step rather than the
// widest one.
//
// What is asserted is the delay itself, with its measured value in the failure
// message: five refused dials widen the ceiling to its maximum, and the
// reconnect that follows the rename must arrive sooner than that ceiling's own
// jitter floor, which is half of it. A session end classified as "never
// connected" cannot be that quick, and the correct one takes about a tick and a
// half.
func TestARenamedSignerReconnectsOnTheFirstBackoffStep(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const refusals = 5

		dialer := refusesThenOpens(refusals)
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.BackoffInitial = tick
			c.BackoffMax = 32 * tick
			// The rename has to be NOTICED promptly for the window below to be
			// about the backoff rather than about the tick that found it.
			c.HeartbeatInterval = tick / 10
		})
		self.settings.rename("before")
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// The refused dials wait out the doubling steps, each no longer than
		// its ceiling.
		for step := range refusals {
			time.Sleep(min(self.config.BackoffInitial<<step, self.config.BackoffMax))
		}

		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		renamed := time.Now()
		self.settings.rename("after")

		// The floor of the widened step: nothing that came from it can be here
		// by then, and the first step's reconnect is.
		time.Sleep(self.config.BackoffMax / jitterHalf)
		synctest.Wait()
		require.Greater(t, dialer.callCount(), refusals+1,
			"the reconnect after a rename waited out a widened backoff")
		require.Less(t, dialer.dialedAt(refusals+1).Sub(renamed), self.config.BackoffMax/jitterHalf,
			"the reconnect after a rename waited out a widened backoff")
	})
}

// jitterHalf is the divisor the supervisor's own jitter uses: every delay is
// drawn from the top half of its step, so half the ceiling is the earliest a
// delay from that step can arrive.
const jitterHalf = 2

// A settings read that fails ON A TICK is logged and ignored: the session is
// live, the Hub is answering, and a database that is briefly away says nothing
// about either. Ending the session would turn a local blip into a reconnect
// storm against a Hub that is perfectly healthy.
func TestASettingsReadFailureOnATickKeepsTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		self.settings.failGet(errSettingsUnavailable)

		// Several ticks' worth of failing reads, and the session is still the one
		// that was established.
		self.settings.awaitReads(t, self.config.HeartbeatInterval, 3)

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status(),
			"an unreadable settings row ended a live session")
		require.Equal(t, 1, dialer.callCount(), "an unreadable settings row caused a reconnect")
	})
}

// A settings row that DISAPPEARS underneath a live session is not a rename.
// Nothing was renamed to nothing: the row's absence is the never-named state,
// and there is no new name for the next hello to announce.
func TestAVanishedSettingsRowDoesNotEndTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		self.settings.vanish()

		self.settings.awaitReads(t, self.config.HeartbeatInterval, 3)

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status(),
			"an absent settings row ended a live session")
		require.Equal(t, 1, dialer.callCount(), "an absent settings row caused a reconnect")
	})
}

// The sentinel is what the supervisor classifies on, and it must classify as
// an ordinary session end. This is the assertion that a rename never reaches
// the process-terminal path.
func TestTheRenameSentinelIsNotProcessTerminal(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		self.settings.rename("renamed")

		// The tick that reads the name ends the session; the reconnect is one
		// backoff step later.
		time.Sleep(self.config.HeartbeatInterval + self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 2, "the rename never ended the session")

		time.Sleep(10 * tick)
		synctest.Wait()

		select {
		case err := <-self.outcome:
			t.Fatalf("a rename ended the process: %v", err)
		default:
		}
	})
}

// The Hub's answer is written under a bound of its own, not under the
// session context that has none.
//
// The row this write touches is the singleton the api process writes on
// PUT /v1/settings, so the realistic way it blocks is a row lock a manager's
// own request is holding, and no lock_timeout ends that wait. Unbounded, it
// parks the connect phase — the phase the watchdog deliberately does not cover
// BECAUSE it is bounded — with the status at CONNECTING and readiness up.
func TestASlowHubNameWriteDoesNotParkTheHandshake(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		// Longer than the bound: on the session context, which carries no
		// deadline at all, the handshake would still be inside this write.
		self.settings.parkWrites(time.Minute)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "owner", pairing.SignerNameAccepted)

		time.Sleep(10 * time.Second)
		synctest.Wait()

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
		require.Empty(t, self.settings.recorded(),
			"a write the deadline cut off recorded something anyway")

		require.NoError(t, self.stop(t))
	})
}

// The bound is the write's own, not what the handshake left of its deadline:
// a write slower than the whole handshake timeout, but inside the record
// bound, still lands.
func TestASlowHubNameWriteGetsABoundOfItsOwn(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.settings.parkWrites(self.config.HandshakeTimeout + time.Second)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "owner", pairing.SignerNameAccepted)

		time.Sleep(10 * time.Second)
		synctest.Wait()

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
		require.Len(t, self.settings.recorded(), 1,
			"a write inside its own bound was cut off by the handshake's deadline")

		require.NoError(t, self.stop(t))
	})
}

// The heartbeat does not wait behind the settings read.
//
// The read is the first thing this loop ever did that touches a database, and
// the loop is the one the write pump exists to keep unblocked. A read in front
// of the beat makes the session's cadence a function of database latency; the
// Hub closes a session that goes quiet for 30 seconds, and every reconnect
// goes back through the same database. So the beat goes first, and this test
// holds a read open — with a gate no deadline can rescue — to watch it.
func TestTheHeartbeatDoesNotWaitBehindTheSettingsRead(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Held from here on, so the session's own start-of-session read is past.
		release := self.settings.gateReads()
		t.Cleanup(release)

		self.settings.awaitReads(t, self.config.HeartbeatInterval, 1)

		synctest.Wait()
		require.Positive(t, heartbeatsOn(stream), "no heartbeat reached the Hub while a settings read was stuck")
	})
}

// And a read that is merely SLOW does not throttle the beat either, which is
// the half a stuck read cannot show: the budget has to be a fraction of the
// cadence, not the whole of it.
//
// Measured against itself rather than against a constant — the same window,
// the same cadence, one harness reading instantly and one parked for a whole
// interval. Each side runs in its own synctest bubble: on the wall clock the two
// runs happen one after the other, and a stall that lands in only one of them
// shows up as a throttled heartbeat. On the bubble's clock a beat is counted
// only when the writer's ticker fires, whatever the machine is doing.
func TestASlowSettingsReadDoesNotThrottleTheHeartbeat(t *testing.T) {
	t.Parallel()

	// Half a tick past the twentieth tick: a window that ends on a beat counts it
	// or not by which goroutine the scheduler runs first.
	const window = 20*tick + tick/2

	instant := beatsUnderReadDelay(t, 0, window)
	slow := beatsUnderReadDelay(t, 2*tick, window)

	require.Positive(t, instant, "the reference session did not beat at all")
	require.Equal(t, instant, slow,
		"a slow settings read cost %d of %d heartbeats", instant-slow, instant)
}

// beatsUnderReadDelay counts the heartbeats one session writes inside window
// while every tick-time settings read takes delay.
func beatsUnderReadDelay(t *testing.T, delay, window time.Duration) int {
	t.Helper()

	var beats int

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) { c.HeartbeatInterval = 2 * tick })
		self.pairings.appear()
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		self.settings.parkReads(delay)

		before := heartbeatsOn(stream)

		// A rate is what this measures, so the window is waited out rather than
		// polled for a condition.
		time.Sleep(window)

		beats = heartbeatsOn(stream) - before
	})

	return beats
}

func heartbeatsOn(stream *fakeStream) int {
	beats := 0

	for _, frame := range stream.written() {
		if frame.Kind == pairing.SignerFrameHeartbeat {
			beats++
		}
	}

	return beats
}

// Remote names are untrusted display data and must satisfy local name validation.
func TestAnUnusableHubNameIsNotRecorded(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		answered string
	}{
		{name: "longer than sixty-four runes", answered: strings.Repeat("n", 65)},
		{name: "carrying a control character", answered: "owner\aname"},
		{name: "not valid UTF-8", answered: "owner\xff"},
		{name: "nothing but whitespace", answered: "   "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				self.handshakeAnswering(t, dialer.stream(t, 0), tc.answered, pairing.SignerNameAccepted)
				self.awaitStatus(t, announcementresponder.StatusConnected)

				synctest.Wait()
				require.NotEmpty(t, self.settings.recorded(), "the Hub's answer was never recorded at all")

				require.Equal(t,
					hubNameAnswer{name: "", status: domainsettings.HubNameStatusUnknown},
					self.settings.recorded()[0],
					"a name this signer will not store reached the settings row")

				require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status(),
					"an unusable name ended the session")
			})
		})
	}
}

// The bound is on what is STORED, not on what happened to pass the check.
// ParseName trims before it counts, so a rule read on the trimmed
// string and a value written raw bounds nothing at all: padding is unlimited
// and lands in the row and in every status response the SPA polls.
//
// The third case is the one that says the trimming is not a workaround for the
// count: a padded name whose own content is exactly at the limit still passes,
// because the limit was never about the padding.
func TestAPaddedHubNameIsRecordedAsParsed(t *testing.T) {
	t.Parallel()

	atTheLimit := strings.Repeat("n", 64)

	cases := []struct {
		name     string
		answered string
		stored   string
	}{
		{name: "surrounding whitespace", answered: "  padded  ", stored: "padded"},
		{
			name:     "two hundred kilobytes of padding",
			answered: "owner" + strings.Repeat(" ", 200*1024),
			stored:   "owner",
		},
		{
			name:     "sixty-four runes inside its padding",
			answered: "  " + atTheLimit + "  ",
			stored:   atTheLimit,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				self.handshakeAnswering(t, dialer.stream(t, 0), tc.answered, pairing.SignerNameAccepted)
				self.awaitStatus(t, announcementresponder.StatusConnected)

				synctest.Wait()
				require.NotEmpty(t, self.settings.recorded(), "the Hub's answer was never recorded at all")

				recorded := self.settings.recorded()[0]

				require.Equal(t,
					hubNameAnswer{name: tc.stored, status: domainsettings.HubNameStatusAccepted},
					recorded)
				require.Len(t, recorded.name, len(tc.stored),
					"the answer reached the row with %d bytes of padding still on it",
					len(recorded.name)-len(tc.stored))
			})
		})
	}
}

// An empty name may still carry a meaningful conflict verdict.
func TestAnEmptyNameWithConflictIsRecordedAsConflict(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "", pairing.SignerNameConflict)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		synctest.Wait()
		require.NotEmpty(t, self.settings.recorded(), "the Hub's answer was never recorded at all")

		require.Equal(t,
			hubNameAnswer{name: "", status: domainsettings.HubNameStatusConflict},
			self.settings.recorded()[0])
	})
}

// TestAnEmptyNameWithAcceptedIsRecordedAsUnknown pins the other half: ACCEPTED
// means the Hub holds the announced name, so an empty name beside it is the
// Hub contradicting itself, and nothing is known.
func TestAnEmptyNameWithAcceptedIsRecordedAsUnknown(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		self.handshakeAnswering(t, dialer.stream(t, 0), "", pairing.SignerNameAccepted)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		synctest.Wait()
		require.NotEmpty(t, self.settings.recorded(), "the Hub's answer was never recorded at all")

		require.Equal(t,
			hubNameAnswer{name: "", status: domainsettings.HubNameStatusUnknown},
			self.settings.recorded()[0])
	})
}
