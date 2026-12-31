package cbmpc_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// holder is the signer numbered n of the change-of-access fixtures. The ids
// grow with n, so a list of holders in ascending n is ascending by id bytes.
func holder(n int) ids.SignerID {
	return ids.SignerID(uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x100+n)))
}

// holders numbers a list of fixture signers.
func holders(numbers ...int) []ids.SignerID {
	list := make([]ids.SignerID, len(numbers))
	for index, number := range numbers {
		list[index] = holder(number)
	}

	return list
}

func uuidsOf(members []ids.SignerID) []uuid.UUID {
	list := make([]uuid.UUID, len(members))
	for index, member := range members {
		list[index] = member.UUID()
	}

	return list
}

// thresholdOf is "k of members".
func thresholdOf(k int, members ...ids.SignerID) accessrule.Rule {
	return accessrule.Rule{Required: nil, Optional: uuidsOf(members), Threshold: k}
}

// requiredAndOneOf is "required AND one of optional".
func requiredAndOneOf(required ids.SignerID, optional ...ids.SignerID) accessrule.Rule {
	return accessrule.Rule{Required: []uuid.UUID{required.UUID()}, Optional: uuidsOf(optional), Threshold: 1}
}

// successorOf is the version after previous in its vault, under rule.
func successorOf(previous artifacts.VaultManifest, rule accessrule.Rule) artifacts.VaultManifest {
	next := versionOf(rule)
	next.Sequence = previous.Sequence + 1
	next.PreviousVaultHash = previous.Hash()
	next.Change = artifacts.ChangeReplacement

	return next
}

// rosterOf is a version's participants in the order Validate demands of
// them, ascending by id bytes: the roster of every job under the version.
func rosterOf(version artifacts.VaultManifest) []ids.SignerID {
	roster := make([]ids.SignerID, len(version.Participants))
	for index, participant := range version.Participants {
		roster[index] = ids.SignerID(participant.SignerID)
	}

	return roster
}

func participates(version artifacts.VaultManifest, id ids.SignerID) bool {
	return slices.Contains(version.ParticipantIDs(), id.UUID())
}

// keyGeneratedUnder runs a real key generation under version and returns
// every participant's share.
func keyGeneratedUnder(t *testing.T, version artifacts.VaultManifest) map[ids.SignerID]cbmpc.CreateShareResult {
	t.Helper()

	require.NoError(t, version.Validate())

	return runDKGUnder(t, rosterOf(version), version)
}

// changeRun is one change of access: the base version the shares were made
// under, the version they move to and the quorum that re-shares them.
type changeRun struct {
	old    artifacts.VaultManifest
	next   artifacts.VaultManifest
	quorum []ids.SignerID
}

func (r changeRun) request(self ids.SignerID) cbmpc.ChangeAccessRequest {
	return cbmpc.ChangeAccessRequest{
		Self:       self,
		Roster:     rosterOf(r.next),
		Quorum:     r.quorum,
		OldVersion: r.old,
		NewVersion: r.next,
		Suite:      builtSuite,
	}
}

// runChange runs a real change of access at every participant of the new
// version, over an in-process mesh: a holder of the old version passes its
// share, a holder new to the account passes none. Every result's material is
// zeroed when the test ends.
func runChange(
	t *testing.T, run changeRun, shares map[ids.SignerID]cbmpc.CreateShareResult,
) map[ids.SignerID]cbmpc.ChangeAccessResult {
	t.Helper()

	require.NoError(t, run.next.Validate())

	roster := rosterOf(run.next)
	mesh := newMesh(roster)
	results := make([]cbmpc.ChangeAccessResult, len(roster))
	errs := make([]error, len(roster))

	var workers sync.WaitGroup

	for index, id := range roster {
		var old cbmpc.Material
		if participates(run.old, id) {
			old = shares[id].Material
		}

		workers.Go(func() {
			results[index], errs[index] = cbmpc.New().ChangeAccess(t.Context(), run.request(id), old, mesh[id])
		})
	}

	workers.Wait()

	changed := make(map[ids.SignerID]cbmpc.ChangeAccessResult, len(roster))

	for index, id := range roster {
		if results[index].Material != nil {
			t.Cleanup(results[index].Material.Zero)
		}

		require.NoErrorf(t, errs[index], "ChangeAccess(%s)", id)

		changed[id] = results[index]
	}

	return changed
}

// assertChanged checks what every party of one change of access must hold: a
// share, the account's public key, the public part of its own share as the
// share itself gives it, and the one 32-byte session id of the run.
func assertChanged(
	t *testing.T, publicKey []byte, roster []ids.SignerID, changed map[ids.SignerID]cbmpc.ChangeAccessResult,
) {
	t.Helper()

	require.Len(t, changed, len(roster))

	first := changed[roster[0]].LibrarySessionID

	for _, id := range roster {
		result := changed[id]

		require.NotNilf(t, result.Material, "party %s got no share", id)
		require.Lenf(t, result.LibrarySessionID, 32, "party %s holds no 32-byte session id", id)
		require.Truef(t, bytes.Equal(first, result.LibrarySessionID),
			"party %s holds another session id than %s", id, roster[0])
		require.Truef(t, bytes.Equal(publicKey, result.PublicKey),
			"party %s holds another public key than the account's", id)

		own, err := cbmpc.New().OwnPublicShare(t.Context(), result.Material)
		require.NoError(t, err)
		require.Truef(t, bytes.Equal(own, result.OwnPublicShare),
			"party %s reported another own public share than its share holds", id)
	}
}

// assertEveryMinimalQuorumSigns runs one signing session per minimal quorum of
// version with the new shares, and checks each signature under publicKey.
func assertEveryMinimalQuorumSigns(
	t *testing.T,
	version artifacts.VaultManifest,
	changed map[ids.SignerID]cbmpc.ChangeAccessResult,
	publicKey []byte,
) {
	t.Helper()

	shares := make(map[ids.SignerID]cbmpc.CreateShareResult, len(changed))
	for id, result := range changed {
		shares[id] = cbmpc.CreateShareResult{
			Material: result.Material, PublicKey: result.PublicKey, LibrarySessionID: nil,
		}
	}

	quorums, err := version.AccessRule.MinimalQuorums()
	require.NoError(t, err)
	require.NotEmpty(t, quorums)

	for _, quorum := range quorums {
		members := make([]ids.SignerID, len(quorum))
		for index, member := range quorum {
			members[index] = ids.SignerID(member)
		}

		assertQuorumSigns(t, shares, members, version, publicKey)
	}
}

// A 2-of-3 vault loses C; the new version seats N instead, and A and B move
// the key to it. Every party of the new version gets a share, one session id
// and the account's public key, and every pair of the new version signs.
func TestAChangeOfAccessReplacesOneOfThree(t *testing.T) {
	t.Parallel()

	stayA, stayB, lost, joined := holder(1), holder(2), holder(3), holder(4)
	old := versionOf(thresholdOf(2, stayA, stayB, lost))
	shares := keyGeneratedUnder(t, old)
	publicKey := shares[stayA].PublicKey

	run := changeRun{
		old:    old,
		next:   successorOf(old, thresholdOf(2, stayA, stayB, joined)),
		quorum: []ids.SignerID{stayA, stayB},
	}
	changed := runChange(t, run, shares)

	assertChanged(t, publicKey, rosterOf(run.next), changed)
	assertEveryMinimalQuorumSigns(t, run.next, changed, publicKey)
}

// A 3-of-5 vault loses two holders at once; the three that stay move the key
// to a version with two new holders.
func TestAChangeOfAccessReplacesTwoOfFive(t *testing.T) {
	t.Parallel()

	old := versionOf(thresholdOf(3, holders(1, 2, 3, 4, 5)...))
	shares := keyGeneratedUnder(t, old)
	publicKey := shares[holder(1)].PublicKey

	run := changeRun{
		old:    old,
		next:   successorOf(old, thresholdOf(3, holders(1, 2, 3, 6, 7)...)),
		quorum: holders(1, 2, 3),
	}
	changed := runChange(t, run, shares)

	assertChanged(t, publicKey, rosterOf(run.next), changed)
	assertEveryMinimalQuorumSigns(t, run.next, changed, publicKey)
}

// Under "A and one of {B, C}" C is replaced by N: the required holder stays
// required and takes part in the quorum.
func TestAChangeOfAccessKeepsARequiredHolder(t *testing.T) {
	t.Parallel()

	stayA, stayB, lost, joined := holder(1), holder(2), holder(3), holder(4)
	old := versionOf(requiredAndOneOf(stayA, stayB, lost))
	shares := keyGeneratedUnder(t, old)
	publicKey := shares[stayA].PublicKey

	run := changeRun{
		old:    old,
		next:   successorOf(old, requiredAndOneOf(stayA, stayB, joined)),
		quorum: []ids.SignerID{stayA, stayB},
	}
	changed := runChange(t, run, shares)

	assertChanged(t, publicKey, rosterOf(run.next), changed)
	assertEveryMinimalQuorumSigns(t, run.next, changed, publicKey)
}

// A holder of the old version that stays but is not in T passes its old share
// and gets a new one: it re-shares nothing, and its new share signs beside the
// new holder's.
func TestAHolderOutsideTPassesItsShare(t *testing.T) {
	t.Parallel()

	old := versionOf(thresholdOf(3, holders(1, 2, 3, 4, 5)...))
	shares := keyGeneratedUnder(t, old)
	publicKey := shares[holder(1)].PublicKey

	run := changeRun{
		old:    old,
		next:   successorOf(old, thresholdOf(3, holders(1, 2, 3, 4, 6)...)),
		quorum: holders(1, 2, 3),
	}
	require.False(t, slices.Contains(run.quorum, holder(4)), "the holder outside T is in T")

	changed := runChange(t, run, shares)

	assertChanged(t, publicKey, rosterOf(run.next), changed)
	assertQuorumSigns(t, map[ids.SignerID]cbmpc.CreateShareResult{
		holder(1): {Material: changed[holder(1)].Material, PublicKey: publicKey, LibrarySessionID: nil},
		holder(4): {Material: changed[holder(4)].Material, PublicKey: publicKey, LibrarySessionID: nil},
		holder(6): {Material: changed[holder(6)].Material, PublicKey: publicKey, LibrarySessionID: nil},
	}, holders(1, 4, 6), run.next, publicKey)
}

// The base of a change may be two versions behind the new one: the account's
// shares were made under the first version, two seats changed holders in the
// two versions after it, and one session moves the key from the first to the
// third.
func TestAChangeSpansTwoVersions(t *testing.T) {
	t.Parallel()

	first := versionOf(thresholdOf(3, holders(1, 2, 3, 4, 5)...))
	second := successorOf(first, thresholdOf(3, holders(1, 2, 3, 4, 6)...))
	third := successorOf(second, thresholdOf(3, holders(1, 2, 3, 6, 7)...))
	require.NoError(t, second.Validate())

	shares := keyGeneratedUnder(t, first)
	publicKey := shares[holder(1)].PublicKey

	run := changeRun{old: first, next: third, quorum: holders(1, 2, 3)}
	changed := runChange(t, run, shares)

	assertChanged(t, publicKey, rosterOf(third), changed)
	assertEveryMinimalQuorumSigns(t, third, changed, publicKey)
}

// After a change, a share made under the old version is not a share of the
// new one, and a new share is not one of the old version: either is refused
// as a mismatch before the library sees it, so an old and a new share never
// meet in one signing session.
func TestTheOldAndTheNewShareDoNotSignTogether(t *testing.T) {
	t.Parallel()

	stayA, stayB, lost, joined := holder(1), holder(2), holder(3), holder(4)
	old := versionOf(thresholdOf(2, stayA, stayB, lost))
	shares := keyGeneratedUnder(t, old)

	run := changeRun{
		old:    old,
		next:   successorOf(old, thresholdOf(2, stayA, stayB, joined)),
		quorum: []ids.SignerID{stayA, stayB},
	}
	changed := runChange(t, run, shares)

	cases := map[string]struct {
		material cbmpc.Material
		version  artifacts.VaultManifest
		quorum   []ids.SignerID
	}{
		"an old share under the new version": {shares[stayB].Material, run.next, []ids.SignerID{stayB, joined}},
		"a new share under the old version":  {changed[stayB].Material, old, []ids.SignerID{stayB, lost}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          stayB,
				Quorum:        tc.quorum,
				Version:       tc.version,
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      probeRequests(),
			}, tc.material, refusingTransport{t: t})

			require.ErrorIs(t, err, mpc.ErrManifestMismatch)
			require.ErrorContains(t, err, headerCheckMessage)
		})
	}
}

// touchCounter is a transport that counts every use and refuses it, so a test
// can tell that a call refused before the library sent or awaited anything.
type touchCounter struct{ touched atomic.Int64 }

var errTouched = errors.New("the wire was touched by a call that should have refused first")

func (c *touchCounter) Send(ids.SignerID, []byte) error {
	c.touched.Add(1)

	return errTouched
}

func (c *touchCounter) Receive(ids.SignerID) ([]byte, error) {
	c.touched.Add(1)

	return nil, errTouched
}

// Every rule ChangeAccess checks of its own arguments refuses before the
// library: no message is sent or awaited, and the refusal names its rule by
// its sentinel.
func TestChangeAccessRefusesBeforeTheLibrary(t *testing.T) {
	t.Parallel()

	stayA, stayB, lost, joined := holder(1), holder(2), holder(3), holder(4)
	oldRule := thresholdOf(2, stayA, stayB, lost)
	newRule := thresholdOf(2, stayA, stayB, joined)
	old := versionOf(oldRule)
	next := successorOf(old, newRule)

	valid := changeRun{old: old, next: next, quorum: []ids.SignerID{stayA, stayB}}.request(stayA)

	oldShare := func() cbmpc.Material { return secret.WrapBuf(framedUnder(oldRule, []byte("KEYBLOB"))) }

	cases := map[string]struct {
		change func(*cbmpc.ChangeAccessRequest)
		share  func() cbmpc.Material
		want   error
	}{
		"a suite this build does not link": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Suite = unbuiltSuite },
			share:  oldShare,
			want:   mpc.ErrSuiteUnsupported,
		},
		"an invalid old version": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.OldVersion.ExpiresAtUnixMs = 0 },
			share:  oldShare,
			want:   cbmpc.ErrInvalidAccess,
		},
		"an invalid new version": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.NewVersion.Sequence = 0 },
			share:  oldShare,
			want:   cbmpc.ErrInvalidAccess,
		},
		"a roster other than the new participants": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Roster = rosterOf(old) },
			share:  oldShare,
			want:   cbmpc.ErrInvalidRoster,
		},
		"the new participants out of order": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Roster = []ids.SignerID{joined, stayB, stayA} },
			share:  oldShare,
			want:   cbmpc.ErrInvalidRoster,
		},
		"an empty T": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Quorum = nil },
			share:  oldShare,
			want:   cbmpc.ErrInvalidRoster,
		},
		"T not ascending": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Quorum = []ids.SignerID{stayB, stayA} },
			share:  oldShare,
			want:   cbmpc.ErrInvalidRoster,
		},
		"a T member outside the new version": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Quorum = []ids.SignerID{stayA, lost} },
			share:  oldShare,
			want:   cbmpc.ErrNotAParty,
		},
		"a T member outside the old version": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Quorum = []ids.SignerID{stayA, joined} },
			share:  oldShare,
			want:   cbmpc.ErrNotAParty,
		},
		"T not authorised by the old rule": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Quorum = []ids.SignerID{stayA} },
			share:  oldShare,
			want:   cbmpc.ErrInvalidAccess,
		},
		"a self outside the roster": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Self = lost },
			share:  oldShare,
			want:   cbmpc.ErrInvalidRoster,
		},
		"a new holder with an old share": {
			change: func(req *cbmpc.ChangeAccessRequest) { req.Self = joined },
			share:  oldShare,
			want:   mpc.ErrManifestMismatch,
		},
		"a stayer without its share": {
			change: func(*cbmpc.ChangeAccessRequest) {},
			share:  func() cbmpc.Material { return nil },
			want:   mpc.ErrManifestMismatch,
		},
		"a stayer whose share names another rule": {
			change: func(*cbmpc.ChangeAccessRequest) {},
			share:  func() cbmpc.Material { return secret.WrapBuf(framedUnder(newRule, []byte("KEYBLOB"))) },
			want:   mpc.ErrManifestMismatch,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := valid
			tc.change(&req)

			share := tc.share()
			if share != nil {
				defer share.Zero()
			}

			transport := &touchCounter{touched: atomic.Int64{}}

			result, err := cbmpc.New().ChangeAccess(t.Context(), req, share, transport)
			if result.Material != nil {
				result.Material.Zero()
			}

			require.ErrorIs(t, err, tc.want)
			require.Zero(t, transport.touched.Load(), "the refusal came after the library used the wire")
		})
	}
}
