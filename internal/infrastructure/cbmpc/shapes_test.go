package cbmpc_test

import (
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/secp256k1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// shapeRefusal is one unauthorized set, by roster position, with the sentinel
// and the shared cross-package classification the backend is expected to
// answer it with.
//
// The classification is spelled out per row rather than read off the
// sentinel: what is worth pinning is the pairing that reaches a caller, and
// deriving one from the other would assert nothing. TestForbiddenQuorumCannotSign
// pins the same pairing for the demo vault.
type shapeRefusal struct {
	quorum         []int
	want           error
	classification error
}

// TestAccessRuleShapesAreEnforcedByTheBackend runs a real DKG and a real
// signature for every access-rule shape this product can be asked to build,
// not just the demo vault's.
//
// Until now exactly one shape had ever been through cb-mpc here: "owner AND
// 1-of(limits, manager)". The library's own node_t::validate_tree accepts an
// AND node with a single child and a THRESHOLD node for any k in [1, n], so
// the other shapes are structurally valid trees -- but "the tree is valid" and
// "a vault built on it generates a key and signs with it" are different
// claims, and only the second one is worth anything to a manager choosing a
// structure in the wizard.
//
// Every case is checked in the order TestForbiddenQuorumCannotSign
// established, and for its reason: the control quorum signs and its signature
// verifies under the account key FIRST, so that a refusal afterwards means the
// access structure did its job rather than that something in the path is
// broken. A refusal of two or more parties has to leave the mesh empty,
// because cb-mpc refuses inside key_share_mp_t::to_additive_share before the
// first frame leaves.
//
// Expected E_INSUFFICIENT diagnostics may appear on stderr, as they do in
// mise run test:quorum. Do not suppress native stderr: it also carries
// unexpected failures.
//
// # Which refusal each shape can produce
//
// Two of these shapes have no unauthorized set larger than a single signer:
// under 2-of-3 every pair is authorized, and under "A AND B" the vault has
// two members. A one-party signing session never reaches the access structure
// at all -- cb-mpc-go's validateJobMP refuses a job whose PartyNames holds
// fewer than two entries -- so those rows expect ErrKeyMaterialMismatch,
// which is what this adapter maps an invalid parameter from a signing call
// onto. What they prove is that a single signer gets no signature. Their
// message count proves nothing and is asserted only for symmetry: newMesh
// builds no inbox for a session with one party, so run.sent is zero for that
// row whatever the adapter does.
//
// "A AND B AND 1-of(C, D)" is the shape that does exercise the structure, and
// its two refusals are the ones whose empty mesh is evidence: {A, B} is two
// parties short of nothing but the threshold branch, and {A, C, D} is three
// parties missing a required one. Both are refused by cb-mpc itself, as
// ErrRefusedByBackend.
func TestAccessRuleShapesAreEnforcedByTheBackend(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		parties   int
		required  []int
		optional  []int
		threshold int
		// control is the minimal authorized quorum that must produce a
		// verifying signature. It is empty for a rule refused before a DKG.
		control          []int
		refusals         []shapeRefusal
		refusedBeforeDKG bool
	}{
		{
			name: "2-of-3", parties: 3,
			required: nil, optional: []int{0, 1, 2}, threshold: 2,
			control: []int{0, 1},
			refusals: []shapeRefusal{
				{
					quorum:         []int{0},
					want:           cbmpc.ErrKeyMaterialMismatch,
					classification: errorz.CeremonyPublicKeyMismatch,
				},
			},
		},
		{
			name: "A AND B", parties: 2,
			required: []int{0, 1}, optional: nil, threshold: 0,
			control: []int{0, 1},
			refusals: []shapeRefusal{
				{
					quorum:         []int{0},
					want:           cbmpc.ErrKeyMaterialMismatch,
					classification: errorz.CeremonyPublicKeyMismatch,
				},
			},
		},
		{
			name: "A AND B AND 1-of(C, D)", parties: 4,
			required: []int{0, 1}, optional: []int{2, 3}, threshold: 1,
			control: []int{0, 1, 2},
			refusals: []shapeRefusal{
				{quorum: []int{0, 1}, want: cbmpc.ErrRefusedByBackend, classification: mpc.ErrForbiddenQuorum},
				{quorum: []int{0, 2, 3}, want: cbmpc.ErrRefusedByBackend, classification: mpc.ErrForbiddenQuorum},
			},
		},
		{
			// The shape the signability rule exists for. vks-core accepts it,
			// and before the rule this adapter took it through a DKG and only
			// then discovered, at the first signature, that no session can run
			// with one party.
			name: "1-of-3, which no session could ever sign", parties: 3,
			required: nil, optional: []int{0, 1, 2}, threshold: 1,
			refusedBeforeDKG: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			roster := freshRoster(tc.parties)
			rule := accessrule.Rule{
				Required:  ruleMembers(roster, tc.required),
				Optional:  ruleMembers(roster, tc.optional),
				Threshold: tc.threshold,
			}

			// Every shape here is one vks-core accepts. A row that stopped
			// being valid would otherwise fail somewhere further down and read
			// as a backend problem.
			require.NoError(t, rule.Validate(participantsOf(roster)),
				"vks-core no longer accepts this shape")

			if tc.refusedBeforeDKG {
				assertCreateShareRefusesTheRule(t, roster, rule)

				return
			}

			shares := runDKG(t, roster, rule)
			control := quorumOf(roster, tc.control)
			digest := digestOf("access rule shape probe: " + tc.name)

			run := runSign(t, shares, control, rule, []chain.SigningRequest{
				{Index: 0, Message: digest[:], Label: "transaction"},
			})

			for i, err := range run.errs {
				require.NoErrorf(t, err, "control quorum member %s", control[i])
			}

			require.Len(t, run.sigs[0], 1, "the control quorum did not return one signature for one digest")
			require.NoError(t, secp256k1.Verify(shares[control[0]].PublicKey, digest, run.sigs[0][0].Value),
				"the control quorum's signature does not verify under the account key")
			require.Positive(t, run.sent, "the control quorum's session carried no messages; the mesh is not counting")

			for _, refusal := range tc.refusals {
				assertQuorumRefused(t, shares, rule, quorumOf(roster, refusal.quorum), refusal)
			}
		})
	}
}

// assertQuorumRefused runs one signing session for an unauthorized set and
// checks the three things a refusal owes: every member failed, with the
// expected sentinel, and nothing reached the wire.
func assertQuorumRefused(
	t *testing.T,
	shares map[ids.SignerID]cbmpc.CreateShareResult,
	rule accessrule.Rule,
	quorum []ids.SignerID,
	refusal shapeRefusal,
) {
	t.Helper()

	run := runSign(t, shares, quorum, rule, []chain.SigningRequest{
		{Index: 0, Message: messageOf("unauthorized quorum probe"), Label: "transaction"},
	})

	for i, err := range run.errs {
		require.Errorf(t, err, "%s produced a signature as part of an unauthorized set", quorum[i])

		// The sentinel, not merely "some error": it is what says WHICH
		// refusal this was. backendError attaches exactly one, so asserting
		// the expected sentinel also rules the other out -- a category map
		// that started routing cb-mpc's E_INSUFFICIENT to the key-consistency
		// branch fails here rather than passing quietly.
		require.ErrorIsf(t, err, refusal.want, "%s was refused with the wrong sentinel", quorum[i])
		require.ErrorIsf(t, err, refusal.classification,
			"%s was refused with the wrong classification", quorum[i])

		require.Emptyf(t, run.sigs[i], "%s returned a signature as part of an unauthorized set", quorum[i])
	}

	require.Zero(t, run.sent, "the unauthorized set exchanged messages before being refused")
}

// assertCreateShareRefusesTheRule checks that a rule no session could sign
// under never gets a key at all.
//
// It runs every party, over a real mesh, because the interesting failure is
// the one where the guard is gone: the parties would then complete a DKG
// between them and this would have to fail on the error rather than on a
// timeout.
func assertCreateShareRefusesTheRule(t *testing.T, roster []ids.SignerID, rule accessrule.Rule) {
	t.Helper()

	mesh := newMesh(roster)
	results := make([]cbmpc.CreateShareResult, len(roster))
	errs := make([]error, len(roster))

	var workers sync.WaitGroup

	// One backend per party, as every signer process holds its own.
	for i, id := range roster {
		workers.Go(func() {
			results[i], errs[i] = cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
				Self:    id,
				Roster:  roster,
				Version: versionOf(rule),
				Suite:   builtSuite,
			}, mesh[id])
		})
	}

	workers.Wait()

	for i, id := range roster {
		if errs[i] == nil {
			t.Cleanup(results[i].Material.Zero)
			require.FailNowf(t, "assertion failed", "CreateShare(%s) produced key material", id)
		}

		require.ErrorIsf(t, errs[i], cbmpc.ErrInvalidAccess, "CreateShare(%s)", id)
		require.ErrorIsf(t, errs[i], mpc.ErrAccessRuleInvalid, "CreateShare(%s)", id)

		require.Nil(t, results[i].Material, "a refused CreateShare returned material")
	}

	require.Zero(t, messagesSent(mesh), "a rule refused before the DKG still reached the wire")
}

// freshRoster mints count signer ids. These shapes are about structure rather
// than about the demo shares, and only the golden framing tests need
// demoRoster's fixed names.
func freshRoster(count int) []ids.SignerID {
	roster := make([]ids.SignerID, count)
	for i := range roster {
		roster[i] = ids.SignerID(uuid.New())
	}

	return roster
}

// ruleMembers picks roster positions in the vocabulary accessrule speaks. An
// empty selection is nil rather than an empty slice, which is the shape a rule
// that names no optional signers round-trips to.
func ruleMembers(roster []ids.SignerID, indices []int) []accessrule.SignerID {
	if len(indices) == 0 {
		return nil
	}

	members := make([]accessrule.SignerID, len(indices))
	for i, index := range indices {
		members[i] = roster[index].UUID()
	}

	return members
}

// quorumOf picks roster positions, in the order given: cb-mpc addresses
// parties by position within the quorum, so the order is part of the request.
func quorumOf(roster []ids.SignerID, indices []int) []ids.SignerID {
	quorum := make([]ids.SignerID, len(indices))
	for i, index := range indices {
		quorum[i] = roster[index]
	}

	return quorum
}

// participantsOf is the whole roster in the vocabulary accessrule speaks,
// which is the participant set a rule is validated against.
func participantsOf(roster []ids.SignerID) []accessrule.SignerID {
	members := make([]accessrule.SignerID, len(roster))
	for i, id := range roster {
		members[i] = id.UUID()
	}

	return members
}
