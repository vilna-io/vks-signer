package cbmpc_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// Positions in the demo roster. The roster is in manifest order and cb-mpc
// addresses parties by position, so these are indices rather than names.
const (
	owner   = 0
	limits  = 1
	manager = 2
)

const (
	// meshInboxSize buffers every ordered pair of parties. Both protocols push
	// several messages per round before any peer reads them, so unbuffered
	// channels deadlock three parties running in one process.
	meshInboxSize = 64
	// meshTimeout turns a protocol deadlock into a test failure rather than a
	// hung `go test`.
	meshTimeout = time.Minute
)

// SEC1 uncompressed point encoding, which is what a secp256k1 account's
// artifacts carry.
const (
	sec1UncompressedLen    = 65
	sec1UncompressedPrefix = 0x04
)

// builtSuite is the one suite this build links, named once here so a test that
// needs it does not become a second declaration of what Descriptors reports.
const builtSuite = protocol.SuiteCBMPCEcdsaMPACv1

// unbuiltSuite is a suite vks-core declares and this build does not implement.
// It is a REAL declared suite rather than an invented string, because that is
// the case that actually happens: the vocabulary names three, one is linked,
// and an account created under either of the others must be refused rather
// than attempted.
const unbuiltSuite = protocol.SuiteCBMPCEddsaMPACv1

// headerCheckMessage is the substring unique to the ONE refusal
// TestSignRejectsMaterialWhoseHeaderDisagreesWithTheManifest is about. The
// sentinel alone would not do: mpc.ErrManifestMismatch is carried by several
// checks, and a test that accepted any of them would pass on a refusal that
// never compared anything.
const headerCheckMessage = "access header does not name the access rule"

// suiteCheckMessage is the same for the suite half of that comparison.
const suiteCheckMessage = "was sealed under suite"

// demoRoster is the demo vault in manifest order: owner is mandatory, one of
// limits/manager joins it. Minimal quorums are {owner,limits} and
// {owner,manager}; {limits,manager} is the forbidden set.
//
// The three ids are FIXED rather than freshly generated, because the golden
// framing in testdata was captured under exactly these names -- so this
// roster and blob_test.go's rule describe one vault.
func demoRoster() []ids.SignerID {
	return []ids.SignerID{
		ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-000000000001")),
		ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-000000000002")),
		ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-000000000003")),
	}
}

// demoRule is "owner AND 1-of(limits, manager)" over demoRoster.
func demoRule() accessrule.Rule {
	roster := demoRoster()

	return accessrule.Rule{
		Required:  []uuid.UUID{roster[owner].UUID()},
		Optional:  []uuid.UUID{roster[limits].UUID(), roster[manager].UUID()},
		Threshold: 1,
	}
}

// TestDescriptorsListsExactlyTheBuiltSuites pins what this build reports it
// can do, in both directions: every suite it names is one it actually links,
// and every suite it does not name is refused rather than attempted.
//
// The second direction is the one that matters, and it is why this is a list
// rather than a value. The hub places a signer in an account only if that
// signer declared the account's suite, so a build that over-reported would be
// asked to run a protocol it does not have -- and the refusal would arrive
// after peers had already started waiting for its messages.
func TestDescriptorsListsExactlyTheBuiltSuites(t *testing.T) {
	t.Parallel()

	// Every field here is what an account manifest's protocol block carries,
	// so a value that drifts from the manifest makes every attestation this
	// build produces unverifiable.
	//
	// Version carries the backend's stable compatibility identity unchanged.
	// Its historical spelling is independent of the actual native build pins.
	want := []cbmpc.Descriptor{{
		Suite:   builtSuite,
		Scheme:  protocol.SchemeECDSAMPC,
		Curve:   protocol.CurveSecp256k1,
		Backend: "cb-mpc-go",
		Version: cbmpc.BackendVersion,
	}}

	got := cbmpc.New().Descriptors()

	require.Equal(t, want, got)

	// The spike's regression, named outright rather than left to the slice
	// comparison: its descriptor's Version was the bare native tag, and this
	// package began as a copy of it. Written as a literal on purpose -- it is
	// the value that must NOT appear, so it may not be derived from the
	// constant that produced it.
	for _, descriptor := range got {
		require.NotEqual(t, "v0.2.1", descriptor.Version,
			"the descriptor emits only the native half, exactly as the spike did")
	}

	// The other direction: a suite the vocabulary declares and this build does
	// not link is absent from the list AND refused by both entry points. The
	// two halves are asserted together because a list nobody consults is a
	// list that can quietly disagree with the code.
	require.NotContains(t, suitesOf(got), unbuiltSuite)
}

func suitesOf(descriptors []cbmpc.Descriptor) []protocol.Suite {
	suites := make([]protocol.Suite, 0, len(descriptors))
	for _, descriptor := range descriptors {
		suites = append(suites, descriptor.Suite)
	}

	return suites
}

// TestCreateShareRefusesUnknownSuiteBeforeAnyFrame is the multi-suite model's
// load-bearing refusal, and the "before any frame" half is the whole point.
//
// A signer that discovered it cannot run the protocol AFTER opening a job
// would leave its peers waiting for messages that are never coming, and every
// one of them would time out with no diagnosable cause. The refusing transport
// is what turns that into an assertion: it fails the test if the adapter
// touches the wire at all.
//
// The request is valid in every OTHER respect -- a real roster, a real rule,
// this signer inside it -- so the refusal cannot be some earlier check firing.
func TestCreateShareRefusesUnknownSuiteBeforeAnyFrame(t *testing.T) {
	t.Parallel()

	roster := demoRoster()

	_, err := cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
		Self:   roster[owner],
		Roster: roster,
		Access: demoRule(),
		Suite:  unbuiltSuite,
	}, refusingTransport{t: t})

	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)

	// The empty suite is the shape a caller that forgot the field produces,
	// and it must not be read as "whatever this build happens to run".
	_, err = cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
		Self:   roster[owner],
		Roster: roster,
		Access: demoRule(),
		Suite:  "",
	}, refusingTransport{t: t})

	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)

	// And the same on the signing path, over material that is otherwise
	// perfectly well framed.
	material := secret.WrapBuf(cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB")))
	defer material.Zero()

	_, err = cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          roster[owner],
		Quorum:        []ids.SignerID{roster[owner], roster[limits]},
		Access:        demoRule(),
		Suite:         unbuiltSuite,
		MaterialSuite: unbuiltSuite,
		Requests:      probeRequests(),
	}, material, refusingTransport{t: t})

	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)
}

// A real DKG must bind material to each roster member's protocol party name,
// not a vault-local role label. cb-mpc requires access-tree leaves to match job
// party names, so the resulting header exposes the names used by the ceremony.
//
// This checks the adapter's mapping from roster members. Party-name syntax is
// covered by domain tests and the framing golden, not independently asserted
// through two calls to the same derivation here.
func TestCreateShareBindsTheMaterialToTheManifestPartyNames(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	shares := runDKG(t, roster, demoRule())

	want := make([]string, 0, len(roster))
	for _, id := range roster {
		want = append(want, ids.PartyName(id))
	}

	slices.Sort(want)

	for _, id := range roster {
		got := headerNames(t, shares[id].Material)

		// The header's OWN strings are never printed. They come off this
		// signer's disk, where the threat model puts an attacker, and a
		// failure message is a channel out of the process. What is printed is
		// what this test expected and how many names it found instead.
		missing := slices.DeleteFunc(slices.Clone(want), func(name string) bool {
			return slices.Contains(got, name)
		})

		if len(missing) > 0 || len(got) != len(want) {
			require.Fail(t, "assertion failed", "party %s: its material's header names %d parties and is missing %v "+
				"(the header's own strings are withheld)", id, len(got), missing)
		}
	}

	assertOnePublicKey(t, roster, shares)
}

// TestSignDigestsAnswersEveryRequestByIndex covers the three properties the
// signing path is consumed for: a minimal quorum signs, every request is
// answered under the INDEX it arrived with rather than its position in the
// loop, and only quorum[0] ends up holding the signatures.
func TestSignDigestsAnswersEveryRequestByIndex(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	shares := runDKG(t, roster, demoRule())

	// Indices that are neither sequential nor in loop order: a signature
	// numbered by its position in req.Requests would still pass with 0 and 1.
	// Bitcoin is where this matters -- a mis-numbered signature spends the
	// wrong input, correctly.
	requests := []chain.SigningRequest{
		{Index: 7, Message: messageOf("vks first message"), Label: "first"},
		{Index: 3, Message: messageOf("vks second message"), Label: "second"},
	}

	quorum := []ids.SignerID{roster[owner], roster[limits]}
	run := runSign(t, shares, quorum, demoRule(), requests)

	for i, err := range run.errs {
		require.NoErrorf(t, err, "SignDigests(%s)", quorum[i])
	}

	// A completed signing session must have put messages on the wire. Without
	// this, a backend that answered locally would pass every assertion below.
	require.NotZero(t, run.sent, "a completed signing session carried no messages")

	// cb-mpc hands the finished signature to quorum[0] and returns an empty
	// result to everyone else on success (see SignDigests' own comment).
	for i := 1; i < len(quorum); i++ {
		require.Emptyf(t, run.sigs[i], "%s is not the signature receiver but got signatures", quorum[i])
	}

	signatures := run.sigs[0]
	require.Lenf(t, signatures, len(requests), "the receiver got %d signatures for %d requests",
		len(signatures), len(requests))

	publicKey, err := secp256k1.ParsePubKey(shares[roster[owner]].PublicKey)
	require.NoError(t, err)

	for i, request := range requests {
		require.Equalf(t, request.Index, signatures[i].Index,
			"signature %d answers the wrong request index", i)

		// Signatures are public protocol outputs and must retain their wire encoding.
		parsed, err := secp256k1ecdsa.ParseDERSignature(signatures[i].Value)
		require.NoErrorf(t, err, "signature %d is not DER", i)

		require.Truef(t, parsed.Verify(request.Message, publicKey),
			"signature %d does not verify against request %d under the account public key", i, request.Index)

		scalar := parsed.S()
		require.Falsef(t, scalar.IsOverHalfOrder(),
			"signature %d is high-S; evm.Assemble needs the canonical form", i)
	}
}

// Reject a mismatch between the account manifest's suite and the material
// row's authenticated suite before any transport call. Framing has no suite
// field, so the row's AAD binding supplies this comparison. The request is
// otherwise valid to ensure this specific check causes the refusal.
func TestSignRefusesSuiteMismatchWithMaterialBinding(t *testing.T) {
	t.Parallel()

	roster := demoRoster()

	// The material row says one suite, the account manifest another. The
	// refusal must be about the DISAGREEMENT rather than about the row's suite
	// being unsupported -- the material is not what this ceremony runs,
	// whatever else is true of it.
	for name, sealed := range map[string]protocol.Suite{
		"another suite entirely": unbuiltSuite,
		// The empty value is the shape a caller that forgot the field
		// produces. It is a disagreement like any other, not an absence to be
		// tolerated.
		"an empty material suite": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Framed inside the subtest: a parallel subtest runs after its
			// parent returns, and material zeroed by the parent's defer would
			// be refused as a truncated header before the suite comparison.
			// The framing is not what disagrees here.
			material := secret.WrapBuf(cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB")))
			defer material.Zero()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Access:        demoRule(),
				Suite:         builtSuite,
				MaterialSuite: sealed,
				Requests:      probeRequests(),
			}, material, refusingTransport{t: t})

			require.Error(t, err)
			require.ErrorIs(t, err, mpc.ErrManifestMismatch)
			require.Containsf(t, err.Error(), suiteCheckMessage,
				"refused with %q, which is not the suite comparison", err)
		})
	}
}

// Duplicate request indices never reach a real signature.
//
// Every signature this adapter returns is numbered by the INDEX its request
// carried, and the chain family assembles the transaction by matching those
// numbers against its own plan. Two requests sharing one index therefore
// produce two signatures the family cannot tell apart -- and on Bitcoin, where
// each input is signed separately, taking the wrong one spends the wrong input
// perfectly correctly.
//
// The refusal has to come BEFORE the protocol runs, because by the time the
// signatures come back both messages have already been signed. The transport
// fails the test if a single frame is sent, and no signature comes back.
func TestSignRefusesADuplicateOrNegativeRequestIndex(t *testing.T) {
	t.Parallel()

	roster := demoRoster()

	cases := map[string][]chain.SigningRequest{
		"two requests carry index 7": {
			{Index: 7, Message: messageOf("vks message A"), Label: "A"},
			{Index: 7, Message: messageOf("vks message B"), Label: "B"},
		},
		"a negative index": {
			{Index: -1, Message: messageOf("vks message A"), Label: "A"},
		},
	}

	for name, requests := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Framed inside the subtest, for the reason the suite test above
			// gives: a parallel subtest outlives its parent's defer.
			material := secret.WrapBuf(cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB")))
			defer material.Zero()

			signatures, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Access:        demoRule(),
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      requests,
			}, material, refusingTransport{t: t})

			require.Error(t, err)
			require.ErrorIs(t, err, cbmpc.ErrInvalidRequestIndex)
			require.Empty(t, signatures, "a refused request list produced signatures")
		})
	}

	// The good list is not asserted again here: it IS
	// TestSignDigestsAnswersEveryRequestByIndex above, which signs indices 7
	// and 3 -- distinct, and in neither sequential nor loop order -- through a
	// real three-party protocol.
}

// Reject material whose access header differs from the accepted manifest
// before sending any frame. The quorum and request are otherwise valid so an
// earlier validation failure cannot satisfy the assertion.
func TestSignRejectsMaterialWhoseHeaderDisagreesWithTheManifest(t *testing.T) {
	t.Parallel()

	roster := demoRoster()

	stranger := ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-0000000000ff"))

	cases := map[string]accessrule.Rule{
		// The comparison is over the whole canonicalised structure, so both
		// halves of it need a case: who the parties are, and how many of them
		// have to agree.
		"membership": {
			Required:  []uuid.UUID{roster[owner].UUID()},
			Optional:  []uuid.UUID{roster[limits].UUID(), stranger.UUID()},
			Threshold: 1,
		},
		"threshold": {
			Required:  []uuid.UUID{roster[owner].UUID()},
			Optional:  []uuid.UUID{roster[limits].UUID(), roster[manager].UUID()},
			Threshold: 2,
		},
		// A threshold that describes no party set at all -- 9 of 2 optional
		// parties. It is here to pin the ORDER as much as the outcome: the
		// header's own coherence is checked on the PublicKey path and
		// deliberately not on this one, because what a signing caller needs to
		// be told is that the material and the manifest are not from the same
		// ceremony. A coherence check inside decodeBlob would answer a bare
		// INVALID_BLOB here, and the quarantine path branches on
		// MANIFEST_MISMATCH.
		"a threshold no vault could have": {
			Required:  []uuid.UUID{roster[owner].UUID()},
			Optional:  []uuid.UUID{roster[limits].UUID(), roster[manager].UUID()},
			Threshold: 9,
		},
	}

	for name, header := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			material := secret.WrapBuf(cbmpc.EncodeBlobForTest(header, []byte("KEYBLOB")))
			defer material.Zero()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Access:        demoRule(),
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      probeRequests(),
			}, material, refusingTransport{t: t})

			require.Error(t, err, "SignDigests accepted material whose header names a different access structure")
			require.ErrorIs(t, err, mpc.ErrManifestMismatch)

			// The sentinel alone would let an earlier refusal pass this test.
			require.Containsf(t, err.Error(), headerCheckMessage,
				"refused with %q, which is not the header comparison", err)
		})
	}
}

// TestPublicKeyRefusesAHeaderThatCannotDescribeItsOwnPartySet is the other
// half of the decision the test above records.
//
// PublicKey is the one decode consumer with no access rule to compare
// against, so it is where a header's own coherence is checked -- and the check
// is only worth having if it refuses material that would otherwise ANSWER.
// That is why this test reframes REAL key material rather than a placeholder:
// the key blob is intact and cb-mpc would read a perfectly good public key out
// of it, and the only thing standing between it and an address derived from a
// rewritten file is the guard.
func TestPublicKeyRefusesAHeaderThatCannotDescribeItsOwnPartySet(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	shares := runDKG(t, roster, demoRule())
	backend := cbmpc.New()

	original := shares[roster[owner]].Material
	keyBlob := keyBlobOf(t, original)

	// The control, and it does two jobs. It proves the surgery below is
	// faithful -- reframing under the suite and rule the DKG ran with
	// reproduces the material byte for byte -- and, in doing so, that
	// EncodeBlobForTest frames exactly what CreateShare writes, which is what
	// makes the golden test's subject the production framing rather than a
	// test helper's.
	intact := secret.WrapBuf(cbmpc.EncodeBlobForTest(demoRule(), keyBlob))
	defer intact.Zero()

	require.True(t, bytes.Equal(intact.Bytes(), original.Bytes()),
		"reframing this party's material under its own suite and rule did not reproduce it "+
			"(the bytes are withheld: they are key material)")

	key, err := backend.PublicKey(t.Context(), builtSuite, intact)
	require.NoError(t, err)

	require.True(t, bytes.Equal(key, shares[roster[owner]].PublicKey),
		"the reframed material yields a different public key than its own DKG returned")

	// And now the same key blob under a header that describes no party set at
	// all: 9 of 2 optional parties.
	impossible := demoRule()
	impossible.Threshold = 9

	tampered := secret.WrapBuf(cbmpc.EncodeBlobForTest(impossible, keyBlob))
	defer tampered.Zero()

	_, err = backend.PublicKey(t.Context(), builtSuite, tampered)
	require.Error(t, err, "PublicKey read a key out of material whose header describes no party set")

	// Both sentinels, because they answer different questions: the material is
	// unusable (ErrInvalidBlob, what a caller branches on) BECAUSE its access
	// structure is impossible (ErrInvalidAccess, which is what tells this test
	// the refusal came from the guard rather than from cb-mpc rejecting a key
	// blob it could not parse).
	require.ErrorIs(t, err, cbmpc.ErrInvalidAccess)
	require.ErrorIs(t, err, cbmpc.ErrInvalidBlob)
}

// keyBlobOf returns cb-mpc's own key blob out of framed key material, which is
// the surgery an attacker with disk access performs: keep the key, rewrite the
// header.
//
// It parses the framing here rather than asking the adapter, for the reason
// headerNames gives.
func keyBlobOf(t *testing.T, material cbmpc.Material) []byte {
	t.Helper()

	parts := splitFraming(t, material)

	// Aliases the material rather than copying it: a copy would be a second
	// buffer of key material for this test to forget to zero.
	return parts[blobHeaderLines]
}

// TestCreateShareRefusesAnIncoherentRequestBeforeTheWire covers the checks a
// DKG makes on its own arguments.
//
// They are not ceremony: cb-mpc requires globally unique party names and a
// tree whose leaves are exactly the job's parties, and it reports a violation
// far from its cause -- the spike's own notes say so. Each of these turns a
// wiring mistake into a refusal that names the mistake, and every one of them
// happens before a message is sent.
func TestCreateShareRefusesAnIncoherentRequestBeforeTheWire(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	stranger := ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-0000000000ff"))

	cases := map[string]struct {
		req    cbmpc.CreateShareRequest
		noWire bool
		want   error
		// alsoCarries is checked with errors.Is beside want, for the refusals
		// that carry two identities: the adapter's own sentinel and the
		// cross-package classification a caller outside this package reads.
		alsoCarries error
	}{
		"the rule does not describe the roster": {
			req: cbmpc.CreateShareRequest{
				Self:   roster[owner],
				Roster: roster,
				Suite:  builtSuite,
				Access: accessrule.Rule{
					Required:  []uuid.UUID{roster[owner].UUID()},
					Optional:  []uuid.UUID{roster[limits].UUID(), stranger.UUID()},
					Threshold: 1,
				},
			},
			// vks-core's own answer, propagated rather than relabelled.
			want: accessrule.ErrRuleInvalid,
		},
		"the rule's smallest authorized quorum is one signer": {
			req: cbmpc.CreateShareRequest{
				Self:   roster[owner],
				Roster: roster,
				Suite:  builtSuite,
				Access: accessrule.Rule{
					Required:  nil,
					Optional:  []uuid.UUID{roster[owner].UUID(), roster[limits].UUID(), roster[manager].UUID()},
					Threshold: 1,
				},
			},
			// vks-core accepts this rule and a DKG under it succeeds; what it
			// produces is a key no quorum can ever sign with. The sentinel is
			// this package's, the classification is domain/mpc's own.
			want:        cbmpc.ErrInvalidAccess,
			alsoCarries: mpc.ErrAccessRuleInvalid,
		},
		"this signer is not one of the parties": {
			req: cbmpc.CreateShareRequest{
				Self: stranger, Roster: roster, Access: demoRule(), Suite: builtSuite,
			},
			want: cbmpc.ErrInvalidRoster,
		},
		"a signer is listed twice": {
			req: cbmpc.CreateShareRequest{
				Self:   roster[owner],
				Roster: []ids.SignerID{roster[owner], roster[limits], roster[limits]},
				Access: demoRule(),
				Suite:  builtSuite,
			},
			// The rule check fires first here, and that is the honest answer:
			// a roster with a duplicate does not describe the rule's members.
			want: accessrule.ErrRuleInvalid,
		},
		"a party is the nil signer id": {
			req: cbmpc.CreateShareRequest{
				Self:   ids.SignerID{},
				Roster: []ids.SignerID{{}, roster[limits], roster[manager]},
				Suite:  builtSuite,
				Access: accessrule.Rule{
					Required:  []uuid.UUID{uuid.Nil},
					Optional:  []uuid.UUID{roster[limits].UUID(), roster[manager].UUID()},
					Threshold: 1,
				},
			},
			// A perfectly valid rule over a roster cb-mpc must not be given:
			// the nil id is the zero value of a struct field somebody forgot,
			// and it would become a stable party name shared by every account
			// that forgot it.
			want: cbmpc.ErrInvalidRoster,
		},
		"there is no transport": {
			req: cbmpc.CreateShareRequest{
				Self: roster[owner], Roster: roster, Access: demoRule(), Suite: builtSuite,
			},
			noWire: true,
			want:   cbmpc.ErrInvalidRoster,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var transport cbmpc.Transport = refusingTransport{t: t}
			if tc.noWire {
				transport = nil
			}

			result, err := cbmpc.New().CreateShare(t.Context(), tc.req, transport)
			if err == nil {
				t.Cleanup(result.Material.Zero)
				require.FailNow(t, "assertion failed", "CreateShare accepted the request")
			}

			require.ErrorIs(t, err, tc.want)

			if tc.alsoCarries != nil {
				require.ErrorIs(t, err, tc.alsoCarries)
			}
		})
	}
}

// TestSignDigestsRefusesAnIncoherentRequestBeforeTheWire is the same for
// signing, and it covers the three checks that have no equivalent in a DKG:
// the material has to be readable, there has to be something to sign, and what
// there is to sign has to be the length this suite's scheme signs.
func TestSignDigestsRefusesAnIncoherentRequestBeforeTheWire(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	stranger := ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-0000000000ff"))
	framed := func() []byte { return cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB")) }

	cases := map[string]struct {
		material []byte
		quorum   []ids.SignerID
		requests []chain.SigningRequest
		want     error
	}{
		"the material is not framed key material": {
			material: []byte("not a VKSK1 blob"),
			quorum:   []ids.SignerID{roster[owner], roster[limits]},
			requests: probeRequests(),
			want:     cbmpc.ErrInvalidBlob,
		},
		"there is nothing to sign": {
			material: framed(),
			quorum:   []ids.SignerID{roster[owner], roster[limits]},
			requests: nil,
			want:     cbmpc.ErrNoRequests,
		},
		"a message is shorter than an ECDSA digest": {
			material: framed(),
			quorum:   []ids.SignerID{roster[owner], roster[limits]},
			requests: []chain.SigningRequest{{Index: 0, Message: []byte("short"), Label: "transaction"}},
			want:     cbmpc.ErrInvalidMessage,
		},
		"a message is longer than an ECDSA digest": {
			material: framed(),
			quorum:   []ids.SignerID{roster[owner], roster[limits]},
			requests: []chain.SigningRequest{{
				Index:   0,
				Message: append(messageOf("vks probe"), 0x00),
				Label:   "transaction",
			}},
			want: cbmpc.ErrInvalidMessage,
		},
		"a quorum member is listed twice": {
			material: framed(),
			quorum:   []ids.SignerID{roster[owner], roster[owner]},
			requests: probeRequests(),
			want:     cbmpc.ErrInvalidRoster,
		},
		"a quorum member is not a party of the rule": {
			material: framed(),
			quorum:   []ids.SignerID{roster[owner], stranger},
			requests: probeRequests(),
			want:     cbmpc.ErrNotAParty,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			material := secret.WrapBuf(tc.material)
			defer material.Zero()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        tc.quorum,
				Access:        demoRule(),
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      tc.requests,
			}, material, refusingTransport{t: t})

			require.Error(t, err, "SignDigests accepted the request")
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// digestOf turns a label into a 32-byte ECDSA digest. What it hashes is
// irrelevant: a digest is 32 bytes to this adapter, and the computation of a
// real one stays in the chain families.
//
// It answers an array rather than a slice because vks-core's own
// secp256k1.Verify takes one, and messageOf below is the slice form a
// chain.SigningRequest carries. Two spellings of one value, never two values.
func digestOf(label string) [32]byte { return sha256.Sum256([]byte(label)) }

// messageOf is digestOf as a chain.SigningRequest carries it.
func messageOf(label string) []byte {
	digest := digestOf(label)

	return digest[:]
}

// probeRequests is one well-formed request, for the tests whose subject is
// some OTHER refusal: it has to be valid so that the refusal under test is the
// one that fires.
func probeRequests() []chain.SigningRequest {
	return []chain.SigningRequest{{Index: 0, Message: messageOf("vks refusal probe"), Label: "transaction"}}
}

// blobHeaderLines is the framing's header line count as the TESTS know it:
// magic, threshold, required, optional. It is declared here rather than read
// from the adapter for the reason headerNames gives -- a helper that asked the
// adapter would agree with whatever the adapter did.
const blobHeaderLines = 4

// splitFraming cuts framed key material into its header lines and the key blob
// that follows them.
func splitFraming(t *testing.T, material cbmpc.Material) [][]byte {
	t.Helper()

	parts := bytes.SplitN(material.Bytes(), []byte("\n"), blobHeaderLines+1)
	require.Lenf(t, parts, blobHeaderLines+1,
		"the material does not carry a %d-line header", blobHeaderLines)

	return parts
}

// headerNames returns the party names a material's framed header carries,
// required and optional together.
//
// It parses the framing in the test rather than calling the adapter, on
// purpose: the layout is what testdata/blob_framing.golden pins, and a helper
// that asked the adapter to parse its own output would agree with whatever
// the adapter did.
func headerNames(t *testing.T, material cbmpc.Material) []string {
	t.Helper()

	// The layout is VKSK1 \n threshold \n required \n optional \n key blob, so
	// the two name lines are the third and the fourth.
	parts := splitFraming(t, material)

	names := make([]string, 0, len(demoRoster()))

	for _, line := range parts[2:blobHeaderLines] {
		if len(line) == 0 {
			continue
		}

		for name := range bytes.SplitSeq(line, []byte(",")) {
			names = append(names, string(name))
		}
	}

	slices.Sort(names)

	return names
}

// assertOnePublicKey checks the property every party's material must have:
// each of them derives the same account key, in the one encoding this suite's
// artifacts carry.
func assertOnePublicKey(
	t *testing.T, roster []ids.SignerID, shares map[ids.SignerID]cbmpc.CreateShareResult,
) {
	t.Helper()

	first := shares[roster[0]].PublicKey

	for _, id := range roster {
		key := shares[id].PublicKey

		if len(key) != sec1UncompressedLen || key[0] != sec1UncompressedPrefix {
			require.FailNow(t, "assertion failed", "%s: want a %d-byte SEC1 point with an %#x prefix, got %d bytes",
				id, sec1UncompressedLen, sec1UncompressedPrefix, len(key))
		}

		_, err := secp256k1.ParsePubKey(key)
		require.NoErrorf(t, err, "%s: public key is not a point on secp256k1", id)

		require.Truef(t, bytes.Equal(key, first), "%s derived a different public key than %s", id, roster[0])

		// The same key read back out of the material, which is the path
		// PublicKey serves and CreateShareResult does not.
		extracted, err := cbmpc.New().PublicKey(t.Context(), builtSuite, shares[id].Material)
		require.NoErrorf(t, err, "PublicKey(%s)", id)

		require.Truef(t, bytes.Equal(extracted, key),
			"%s: PublicKey disagrees with the key its own DKG returned", id)
	}
}

// runDKG runs a real three-party DKG over an in-process mesh and returns what
// each party ended up holding. Every material is zeroed when the test ends:
// it belongs to the caller from the moment CreateShare returns (Material's
// ownership note), and a test is a caller.
func runDKG(
	t *testing.T, roster []ids.SignerID, rule accessrule.Rule,
) map[ids.SignerID]cbmpc.CreateShareResult {
	t.Helper()

	backend := cbmpc.New()
	mesh := newMesh(roster)
	results := make([]cbmpc.CreateShareResult, len(roster))
	errs := make([]error, len(roster))

	var workers sync.WaitGroup

	for i, id := range roster {
		workers.Go(func() {
			results[i], errs[i] = backend.CreateShare(t.Context(), cbmpc.CreateShareRequest{
				Self:   id,
				Roster: roster,
				Access: rule,
				Suite:  builtSuite,
			}, mesh[id])
		})
	}

	workers.Wait()

	shares := make(map[ids.SignerID]cbmpc.CreateShareResult, len(roster))

	for i, id := range roster {
		require.NoErrorf(t, errs[i], "CreateShare(%s)", id)

		shares[id] = results[i]

		t.Cleanup(results[i].Material.Zero)
	}

	return shares
}

// signRun is what one signing session produced, per quorum member and in
// quorum order, plus how many messages the mesh carried.
type signRun struct {
	sigs [][]chain.Signature
	errs []error
	sent int64
}

// runSign runs SignDigests for every quorum member concurrently and reports
// each party's result verbatim, because for some callers a refusal is the
// expected outcome.
func runSign(
	t *testing.T,
	shares map[ids.SignerID]cbmpc.CreateShareResult,
	quorum []ids.SignerID,
	rule accessrule.Rule,
	requests []chain.SigningRequest,
) signRun {
	t.Helper()

	backend := cbmpc.New()
	mesh := newMesh(quorum)
	sigs := make([][]chain.Signature, len(quorum))
	errs := make([]error, len(quorum))

	var workers sync.WaitGroup

	for i, id := range quorum {
		workers.Go(func() {
			sigs[i], errs[i] = backend.SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          id,
				Quorum:        quorum,
				Access:        rule,
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      requests,
			}, shares[id].Material, mesh[id])
		})
	}

	workers.Wait()

	return signRun{sigs: sigs, errs: errs, sent: messagesSent(mesh)}
}

// mesh wires N in-process parties together. It is addressed by signer id
// because cbmpc.Transport is: the URN is what cb-mpc is told a
// party is called, and the id is what this repository routes on.
//
// This private transport remains part of the forbidden-quorum evidence: it
// supplies one buffered queue per ordered pair and a bounded receive deadline.
type mesh struct {
	self  ids.SignerID
	inbox map[ids.SignerID]chan []byte
	peers map[ids.SignerID]*mesh
	// sent counts accepted messages, so a test can tell "the protocol ran"
	// from "the adapter answered locally".
	sent atomic.Int64
}

// errMesh is the leaf of every failure the in-memory mesh reports.
var errMesh = errors.New("mesh transport")

func (m *mesh) Send(to ids.SignerID, payload []byte) error {
	peer, ok := m.peers[to]
	if !ok {
		return werr.Wrapf(errMesh, "%s: unknown peer %s", m.self, to)
	}

	inbox, ok := peer.inbox[m.self]
	if !ok {
		return werr.Wrapf(errMesh, "%s: peer %s has no inbox for us", m.self, to)
	}

	select {
	case inbox <- payload:
		m.sent.Add(1)

		return nil
	case <-time.After(meshTimeout):
		return werr.Wrapf(errMesh, "%s: send to %s blocked for %s", m.self, to, meshTimeout)
	}
}

func (m *mesh) Receive(from ids.SignerID) ([]byte, error) {
	inbox, ok := m.inbox[from]
	if !ok {
		return nil, werr.Wrapf(errMesh, "%s: no inbox for %s", m.self, from)
	}

	select {
	case payload := <-inbox:
		return payload, nil
	case <-time.After(meshTimeout):
		return nil, werr.Wrapf(errMesh, "%s: receive from %s blocked for %s", m.self, from, meshTimeout)
	}
}

// newMesh gives every party a buffered channel per sender, so a party may
// send before its peer is ready to read.
func newMesh(parties []ids.SignerID) map[ids.SignerID]*mesh {
	transports := make(map[ids.SignerID]*mesh, len(parties))

	for _, party := range parties {
		inbox := make(map[ids.SignerID]chan []byte, len(parties)-1)

		for _, peer := range parties {
			if peer == party {
				continue
			}

			inbox[peer] = make(chan []byte, meshInboxSize)
		}

		transports[party] = &mesh{self: party, inbox: inbox, peers: nil, sent: atomic.Int64{}}
	}

	for _, transport := range transports {
		transport.peers = transports
	}

	return transports
}

// messagesSent totals what the whole mesh put on the wire.
func messagesSent(transports map[ids.SignerID]*mesh) int64 {
	var total int64
	for _, transport := range transports {
		total += transport.sent.Load()
	}

	return total
}

// refusingTransport fails the test if the adapter reaches the wire at all. It
// is what makes "the refusal precedes any message" an assertion rather than a
// reading of the source.
//
// It returns an error as well as failing, so a caller that ignored the
// failure gets an error rather than a hang.
type refusingTransport struct{ t *testing.T }

func (r refusingTransport) Send(to ids.SignerID, payload []byte) error {
	r.t.Helper()
	require.Fail(r.t, "assertion failed", "the adapter sent %d bytes to %s instead of refusing", len(payload), to)

	return errors.New("the wire was touched by a call that should have refused first")
}

func (r refusingTransport) Receive(from ids.SignerID) ([]byte, error) {
	r.t.Helper()
	require.Fail(r.t, "assertion failed", "the adapter waited for a message from %s instead of refusing", from)

	return nil, errors.New("the wire was touched by a call that should have refused first")
}
