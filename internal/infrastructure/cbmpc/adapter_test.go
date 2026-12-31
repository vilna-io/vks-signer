package cbmpc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cbmpclib "github.com/coinbase/cb-mpc-go/pkg/mpc"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	coresecp256k1 "github.com/vilna-io/vks-core/secp256k1"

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

// demoVaultID is the vault every version built by versionOf belongs to.
//
//nolint:gochecknoglobals // a fixed test identity, read only
var demoVaultID = uuid.MustParse("00000000-0000-7000-8000-0000000000a0")

// The window every test version carries. Validate compares the window's own
// ends and reads no clock, so fixed instants keep every version, and its
// hash, the same from run to run.
const (
	versionCreatedAtUnixMs = 1_766_000_000_000
	versionExpiresAtUnixMs = versionCreatedAtUnixMs + 24*60*60*1000
)

// demoVersion is the demo vault as the layout-1 manifest its managers
// accepted: demoRoster under demoRule.
func demoVersion() artifacts.VaultManifest { return versionOf(demoRule()) }

// versionOf is the layout-1 vault manifest whose participants are exactly the
// signers rule names, in the ascending order Validate demands, with
// fingerprints derived from each id. It does not validate what it builds: a
// test that hands the backend an invalid version does so on purpose.
func versionOf(rule accessrule.Rule) artifacts.VaultManifest {
	members := slices.Concat(rule.Required, rule.Optional)
	slices.SortFunc(members, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

	participants := make([]artifacts.Participant, len(members))
	for i, id := range members {
		participants[i] = participantOf(id, "")
	}

	return artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           demoVaultID,
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   versionCreatedAtUnixMs,
		ExpiresAtUnixMs:   versionExpiresAtUnixMs,
	}
}

// participantOf is one roster entry holding seat (empty in layout 1), with
// two well-formed fingerprints derived from the id so that no two keys of
// any version built here collide.
func participantOf(id uuid.UUID, seat string) artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 id,
		Seat:                     seat,
		IdentityKeyFingerprint:   fingerprintOf(id, "identity"),
		EncryptionKeyFingerprint: fingerprintOf(id, "encryption"),
	}
}

func fingerprintOf(id uuid.UUID, role string) identity.Fingerprint {
	digest := sha256.Sum256(append(id[:], role...))

	return identity.Fingerprint("sha256:" + hex.EncodeToString(digest[:]))
}

// framedUnder frames keyBlob under a header naming rule's signers by their
// layout-1 names, which is how every material this adapter wrote for a
// layout-1 vault is framed. The rule need not be valid: a header no vault
// could have is one of the things these tests feed the backend.
func framedUnder(rule accessrule.Rule, keyBlob []byte) cbmpc.Blob {
	return cbmpc.EncodeBlobForTest(
		layoutOneNames(rule.Required), layoutOneNames(rule.Optional), rule.Threshold, keyBlob,
	)
}

func layoutOneNames(members []uuid.UUID) []string {
	names := make([]string, len(members))
	for i, id := range members {
		names[i] = ids.PartyName(ids.SignerID(id))
	}

	return names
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
		Self:    roster[owner],
		Roster:  roster,
		Version: demoVersion(),
		Suite:   unbuiltSuite,
	}, refusingTransport{t: t})

	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)

	// The empty suite is the shape a caller that forgot the field produces,
	// and it must not be read as "whatever this build happens to run".
	_, err = cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
		Self:    roster[owner],
		Roster:  roster,
		Version: demoVersion(),
		Suite:   "",
	}, refusingTransport{t: t})

	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrSuiteUnsupported)

	// And the same on the signing path, over material that is otherwise
	// perfectly well framed.
	material := secret.WrapBuf(framedUnder(demoRule(), []byte("KEYBLOB")))
	defer material.Zero()

	_, err = cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          roster[owner],
		Quorum:        []ids.SignerID{roster[owner], roster[limits]},
		Version:       demoVersion(),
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
			material := secret.WrapBuf(framedUnder(demoRule(), []byte("KEYBLOB")))
			defer material.Zero()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Version:       demoVersion(),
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
			material := secret.WrapBuf(framedUnder(demoRule(), []byte("KEYBLOB")))
			defer material.Zero()

			signatures, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Version:       demoVersion(),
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

			material := secret.WrapBuf(framedUnder(header, []byte("KEYBLOB")))
			defer material.Zero()

			_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          roster[owner],
				Quorum:        []ids.SignerID{roster[owner], roster[limits]},
				Version:       demoVersion(),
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
	intact := secret.WrapBuf(framedUnder(demoRule(), keyBlob))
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

	tampered := secret.WrapBuf(framedUnder(impossible, keyBlob))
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

// OwnPublicShare reads, for every holder of a key generation, the 33-byte
// public part of that holder's own share: the point cb-mpc itself reads out of
// the share's key blob. The material is borrowed and left as it was.
func TestOwnPublicShareIsThePublicPartOfTheHoldersShare(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	shares := runDKG(t, roster, demoRule())
	backend := cbmpc.New()

	for _, id := range roster {
		material := shares[id].Material
		before := bytes.Clone(material.Bytes())

		own, err := backend.OwnPublicShare(t.Context(), material)
		require.NoError(t, err)
		require.Len(t, own, 33)

		want, err := cbmpclib.ECDSAMPGetPublicShareCompressed(keyBlobOf(t, material))
		require.NoError(t, err)
		require.Equal(t, want, own, "the own public share of %s is not its share's", id)
		require.True(t, bytes.Equal(before, material.Bytes()), "reading the own public share changed the material")
		clear(before)
	}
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
		"the roster names a signer the version does not seat": {
			req: cbmpc.CreateShareRequest{
				Self:   roster[owner],
				Roster: roster,
				Suite:  builtSuite,
				Version: versionOf(accessrule.Rule{
					Required:  []uuid.UUID{roster[owner].UUID()},
					Optional:  []uuid.UUID{roster[limits].UUID(), stranger.UUID()},
					Threshold: 1,
				}),
			},
			// The manager is in the roster and holds no seat in a version
			// that seats a stranger instead: it has no name to be given.
			want: cbmpc.ErrInvalidRoster,
		},
		"the roster leaves out a party of the version": {
			req: cbmpc.CreateShareRequest{
				Self:    roster[owner],
				Roster:  []ids.SignerID{roster[owner], roster[limits]},
				Suite:   builtSuite,
				Version: demoVersion(),
			},
			// vks-core's own answer, propagated rather than relabelled.
			want: accessrule.ErrRuleInvalid,
		},
		"the rule's smallest authorized quorum is one signer": {
			req: cbmpc.CreateShareRequest{
				Self:   roster[owner],
				Roster: roster,
				Suite:  builtSuite,
				Version: versionOf(accessrule.Rule{
					Required:  nil,
					Optional:  []uuid.UUID{roster[owner].UUID(), roster[limits].UUID(), roster[manager].UUID()},
					Threshold: 1,
				}),
			},
			// vks-core accepts this rule and a DKG under it succeeds; what it
			// produces is a key no quorum can ever sign with. The sentinel is
			// this package's, the classification is domain/mpc's own.
			want:        cbmpc.ErrInvalidAccess,
			alsoCarries: mpc.ErrAccessRuleInvalid,
		},
		"this signer is not one of the parties": {
			req: cbmpc.CreateShareRequest{
				Self: stranger, Roster: roster, Version: demoVersion(), Suite: builtSuite,
			},
			want: cbmpc.ErrInvalidRoster,
		},
		"a signer is listed twice": {
			req: cbmpc.CreateShareRequest{
				Self:    roster[owner],
				Roster:  []ids.SignerID{roster[owner], roster[limits], roster[limits]},
				Version: demoVersion(),
				Suite:   builtSuite,
			},
			// cb-mpc needs unique party names, and a signer listed twice
			// would take one seat's name twice.
			want: cbmpc.ErrInvalidRoster,
		},
		"a party is the nil signer id": {
			req: cbmpc.CreateShareRequest{
				Self:    ids.SignerID{},
				Roster:  []ids.SignerID{{}, roster[limits], roster[manager]},
				Suite:   builtSuite,
				Version: demoVersion(),
			},
			// A valid version over a roster cb-mpc must not be given: the nil
			// id is the zero value of a struct field somebody forgot, and it
			// is refused as such before any seat is looked up for it.
			want: cbmpc.ErrInvalidRoster,
		},
		"there is no transport": {
			req: cbmpc.CreateShareRequest{
				Self: roster[owner], Roster: roster, Version: demoVersion(), Suite: builtSuite,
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
	framed := func() []byte { return framedUnder(demoRule(), []byte("KEYBLOB")) }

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
				Version:       demoVersion(),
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

	return runDKGUnder(t, roster, versionOf(rule))
}

// runDKGUnder is runDKG under a vault version the caller built, for the
// versions versionOf cannot express.
func runDKGUnder(
	t *testing.T, roster []ids.SignerID, version artifacts.VaultManifest,
) map[ids.SignerID]cbmpc.CreateShareResult {
	t.Helper()

	return runDKGOn(t, roster, version, cbmpc.New)
}

// runDKGOn is runDKGUnder with each party's backend taken from backendFor,
// which may hand every party the same one.
func runDKGOn(
	t *testing.T, roster []ids.SignerID, version artifacts.VaultManifest, backendFor func() *cbmpc.Backend,
) map[ids.SignerID]cbmpc.CreateShareResult {
	t.Helper()

	mesh := newMesh(roster)
	results := make([]cbmpc.CreateShareResult, len(roster))
	errs := make([]error, len(roster))

	var workers sync.WaitGroup

	for i, id := range roster {
		backend := backendFor()

		workers.Go(func() {
			results[i], errs[i] = backend.CreateShare(t.Context(), cbmpc.CreateShareRequest{
				Self:    id,
				Roster:  roster,
				Version: version,
				Suite:   builtSuite,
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

	return runSignUnder(t, shares, quorum, versionOf(rule), requests)
}

// runSignUnder is runSign under a vault version the caller built.
func runSignUnder(
	t *testing.T,
	shares map[ids.SignerID]cbmpc.CreateShareResult,
	quorum []ids.SignerID,
	version artifacts.VaultManifest,
	requests []chain.SigningRequest,
) signRun {
	t.Helper()

	return runSignOn(t, shares, quorum, version, requests, cbmpc.New)
}

// runSignOn is runSignUnder with each party's backend taken from backendFor.
func runSignOn(
	t *testing.T,
	shares map[ids.SignerID]cbmpc.CreateShareResult,
	quorum []ids.SignerID,
	version artifacts.VaultManifest,
	requests []chain.SigningRequest,
	backendFor func() *cbmpc.Backend,
) signRun {
	t.Helper()

	mesh := newMesh(quorum)
	sigs := make([][]chain.Signature, len(quorum))
	errs := make([]error, len(quorum))

	var workers sync.WaitGroup

	for i, id := range quorum {
		backend := backendFor()

		workers.Go(func() {
			sigs[i], errs[i] = backend.SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          id,
				Quorum:        quorum,
				Version:       version,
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

// oldPartyName is how a party of a layout-1 vault was named before parties
// were named by seat: "urn:vks:signer:" followed by its signer id. It is
// spelled out here rather than taken from ids.PartyName or SeatOf, so the
// tests below compare the seat path against the old naming as a literal, not
// against whatever the production helpers say today.
func oldPartyName(id ids.SignerID) string { return "urn:vks:signer:" + id.String() }

func oldPartyNames(members []uuid.UUID) []string {
	names := make([]string, len(members))
	for i, id := range members {
		names[i] = oldPartyName(ids.SignerID(id))
	}

	return names
}

// sharesUnderOldNames generates a key for rule over roster the way key
// generation did before parties were named by seat, without going through
// the adapter's naming at all: cb-mpc is called directly with the job's
// party names and the access tree's leaves spelled out by oldPartyName, in
// roster order, and every share is framed under a header carrying those same
// names. What comes back is what such a signer has stored.
//
// The tree has the shape accessTree builds (every required leaf, then a
// threshold node over the optional leaves, under an AND root), because the
// tree a share is signed with has to be the one it was generated under.
func sharesUnderOldNames(
	t *testing.T, roster []ids.SignerID, rule accessrule.Rule,
) map[ids.SignerID]cbmpc.CreateShareResult {
	t.Helper()

	names := make([]string, len(roster))
	for i, id := range roster {
		names[i] = oldPartyName(id)
	}

	required, optional := oldPartyNames(rule.Required), oldPartyNames(rule.Optional)
	slices.Sort(required)
	slices.Sort(optional)

	tree := oldNamesTree(required, optional, rule.Threshold)
	wire := newIndexMesh(len(roster))
	blobs := make([][]byte, len(roster))
	errs := make([]error, len(roster))

	var workers sync.WaitGroup

	for i := range roster {
		workers.Go(func() {
			job := cbmpclib.JobMP{Self: i, PartyNames: names, Transport: wire[i]}

			blob, _, err := cbmpclib.ECDSAMPDKGAC(t.Context(), job, cbmpclib.CurveSecp256k1, nil, tree, names)
			if err == nil {
				blobs[i] = slices.Clone(blob)
				cbmpclib.Zeroize(blob)
			}

			errs[i] = err
		})
	}

	workers.Wait()

	shares := make(map[ids.SignerID]cbmpc.CreateShareResult, len(roster))

	for i, id := range roster {
		require.NoErrorf(t, errs[i], "key generation under the old names failed for %s", id)

		material := secret.WrapBuf(cbmpc.EncodeBlobForTest(required, optional, rule.Threshold, blobs[i]))
		cbmpclib.Zeroize(blobs[i])
		t.Cleanup(material.Zero)

		key, err := cbmpc.New().PublicKey(t.Context(), builtSuite, material)
		require.NoErrorf(t, err, "PublicKey(%s)", id)

		shares[id] = cbmpc.CreateShareResult{Material: material, PublicKey: key}
	}

	assertOnePublicKey(t, roster, shares)

	return shares
}

// oldNamesTree is the access tree over literal party names.
func oldNamesTree(required, optional []string, threshold int) *cbmpclib.AccessStructure {
	leaf := func(name string) cbmpclib.AccessStructureNode {
		return cbmpclib.AccessStructureNode{Type: cbmpclib.AccessNodeLeaf, LeafName: name, ThresholdK: 0, Children: nil}
	}

	nodes := make([]cbmpclib.AccessStructureNode, 0, len(required)+len(optional)+2)
	root := make([]int, 0, len(required)+1)

	for _, name := range required {
		nodes = append(nodes, leaf(name))
		root = append(root, len(nodes)-1)
	}

	if len(optional) > 0 {
		children := make([]int, 0, len(optional))

		for _, name := range optional {
			nodes = append(nodes, leaf(name))
			children = append(children, len(nodes)-1)
		}

		nodes = append(nodes, cbmpclib.AccessStructureNode{
			Type: cbmpclib.AccessNodeThreshold, LeafName: "", ThresholdK: threshold, Children: children,
		})
		root = append(root, len(nodes)-1)
	}

	nodes = append(nodes, cbmpclib.AccessStructureNode{
		Type: cbmpclib.AccessNodeAnd, LeafName: "", ThresholdK: 0, Children: root,
	})

	return &cbmpclib.AccessStructure{Nodes: nodes, Root: len(nodes) - 1}
}

// indexMesh is the in-process wire for a job cb-mpc drives directly: it is
// addressed by party index, which is what cb-mpc's own transport speaks.
type indexMesh struct {
	self  int
	inbox []chan []byte
	peers []*indexMesh
}

func newIndexMesh(parties int) []*indexMesh {
	wire := make([]*indexMesh, parties)
	for i := range wire {
		inbox := make([]chan []byte, parties)
		for j := range inbox {
			inbox[j] = make(chan []byte, meshInboxSize)
		}

		wire[i] = &indexMesh{self: i, inbox: inbox, peers: nil}
	}

	for _, party := range wire {
		party.peers = wire
	}

	return wire
}

func (m *indexMesh) Send(ctx context.Context, toParty int, msg []byte) error {
	select {
	case m.peers[toParty].inbox[m.self] <- slices.Clone(msg):
		return nil
	case <-ctx.Done():
		return werr.Wrapf(ctx.Err(), "party %d: send to %d", m.self, toParty)
	case <-time.After(meshTimeout):
		return werr.Wrapf(errMesh, "party %d: send to %d blocked for %s", m.self, toParty, meshTimeout)
	}
}

func (m *indexMesh) Receive(ctx context.Context, fromParty int) ([]byte, error) {
	select {
	case msg := <-m.inbox[fromParty]:
		return msg, nil
	case <-ctx.Done():
		return nil, werr.Wrapf(ctx.Err(), "party %d: receive from %d", m.self, fromParty)
	case <-time.After(meshTimeout):
		return nil, werr.Wrapf(errMesh, "party %d: receive from %d blocked for %s", m.self, fromParty, meshTimeout)
	}
}

func (m *indexMesh) ReceiveAll(ctx context.Context, fromParties []int) ([][]byte, error) {
	msgs := make([][]byte, len(fromParties))

	for i, party := range fromParties {
		msg, err := m.Receive(ctx, party)
		if err != nil {
			return nil, err
		}

		msgs[i] = msg
	}

	return msgs, nil
}

func (*indexMesh) Close() error { return nil }

// assertQuorumSigns runs one signing session under version and checks that
// the receiver's one signature verifies under publicKey.
func assertQuorumSigns(
	t *testing.T,
	shares map[ids.SignerID]cbmpc.CreateShareResult,
	quorum []ids.SignerID,
	version artifacts.VaultManifest,
	publicKey []byte,
) {
	t.Helper()

	digest := digestOf("seat naming probe")

	run := runSignUnder(t, shares, quorum, version, []chain.SigningRequest{
		{Index: 0, Message: digest[:], Label: "transaction"},
	})

	for i, err := range run.errs {
		require.NoErrorf(t, err, "SignDigests(%s)", quorum[i])
	}

	require.Len(t, run.sigs[0], 1, "the quorum did not return one signature for one digest")
	require.NoError(t, coresecp256k1.Verify(publicKey, digest, run.sigs[0][0].Value),
		"the quorum's signature does not verify under the account key")
}

// newcomer is a signer that was not a participant of the demo vault's first
// version and takes over the owner's seat in a later one.
func newcomer() ids.SignerID {
	return ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-000000000004"))
}

// replacementVersion is the demo vault's second version, in layout 2: the
// newcomer holds the owner's seat, the other two keep theirs, and the rule
// still requires the owner's seat and one of the other two. The inherited
// seats are spelled out as the old party names.
func replacementVersion() artifacts.VaultManifest {
	roster := demoRoster()

	return artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           demoVaultID,
		Sequence:          1,
		PreviousVaultHash: demoVersion().Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants: []artifacts.Participant{
			participantOf(roster[limits].UUID(), oldPartyName(roster[limits])),
			participantOf(roster[manager].UUID(), oldPartyName(roster[manager])),
			participantOf(newcomer().UUID(), oldPartyName(roster[owner])),
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{newcomer().UUID()},
			Optional:  []uuid.UUID{roster[limits].UUID(), roster[manager].UUID()},
			Threshold: 1,
		},
		CreatedAtUnixMs: versionCreatedAtUnixMs,
		ExpiresAtUnixMs: versionExpiresAtUnixMs,
	}
}

// TestALayoutOneVersionKeepsTheNamesItsSharesWereMadeWith is the
// compatibility promise of naming parties by seat: in a layout-1 vault the
// seat of a signer is exactly the name its id gave it before, so shares made
// under the old names keep passing the same-ceremony check and keep signing,
// and shares made now are framed under the same header bytes.
//
// The shares are generated under the old names spelled out literally, with
// cb-mpc called directly, so the adapter's own naming has no part in making
// them. The signature is what proves the job's names as well as the header's:
// cb-mpc binds every share to the party name it was generated under and
// refuses a job that names the party otherwise.
func TestALayoutOneVersionKeepsTheNamesItsSharesWereMadeWith(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	version := demoVersion()
	require.NoError(t, version.Validate())

	for _, id := range roster {
		seat, ok := version.SeatOf(id.UUID())
		require.Truef(t, ok, "%s holds no seat in its own layout-1 vault", id)
		require.Equalf(t, oldPartyName(id), seat, "the layout-1 seat of %s is not its old party name", id)
	}

	old := sharesUnderOldNames(t, roster, demoRule())
	publicKey := old[roster[owner]].PublicKey

	assertQuorumSigns(t, old, []ids.SignerID{roster[owner], roster[limits]}, version, publicKey)
	assertQuorumSigns(t, old, []ids.SignerID{roster[manager], roster[owner]}, version, publicKey)

	// The stored header of a layout-1 vault is pinned by the framing golden,
	// which is the header followed by a placeholder key blob. A key generated
	// now through the seat path must be framed under exactly those header
	// bytes. Only this adapter's own framing is cut here: the four header
	// lines before the key blob, never the key blob itself.
	golden := readGolden(t, goldenPath)
	header, found := bytes.CutSuffix(golden, []byte("KEYBLOB"))
	require.True(t, found, "the framing golden no longer ends in its placeholder key blob")

	fresh := runDKGUnder(t, roster, version)

	for _, id := range roster {
		lines := splitFraming(t, fresh[id].Material)[:blobHeaderLines]
		got := append(bytes.Join(lines, []byte("\n")), '\n')

		require.Truef(t, bytes.Equal(got, header),
			"%s: a key generated now is framed under a different header than a layout-1 vault stores", id)
	}
}

// TestALayoutTwoVersionNamesPartiesBySeat covers the two ways a layout-2
// version names a party by something other than its signer id.
//
// A newcomer on an inherited seat signs with the share made for that seat,
// under the seat's old name: the header check compares the seat rule, the
// tree's leaves are seats, and the job calls the newcomer by the seat, or
// cb-mpc would refuse the share. A vault created in layout 2 names its parties
// by "urn:vks:seat:" seats, which share no prefix with a signer id.
func TestALayoutTwoVersionNamesPartiesBySeat(t *testing.T) {
	t.Parallel()

	t.Run("a newcomer on an inherited seat", func(t *testing.T) {
		t.Parallel()

		roster := demoRoster()
		version := replacementVersion()
		require.NoError(t, version.Validate())

		seatRule, err := version.SeatRule()
		require.NoError(t, err)

		first, err := demoVersion().SeatRule()
		require.NoError(t, err)
		require.True(t, seatRule.Equal(first), "the replacement does not keep the first version's seat rule")

		// The owner's share, made under the owner's old name, now held by
		// the newcomer.
		old := sharesUnderOldNames(t, roster, demoRule())
		publicKey := old[roster[owner]].PublicKey
		shares := map[ids.SignerID]cbmpc.CreateShareResult{
			newcomer():      old[roster[owner]],
			roster[limits]:  old[roster[limits]],
			roster[manager]: old[roster[manager]],
		}

		assertQuorumSigns(t, shares, []ids.SignerID{newcomer(), roster[limits]}, version, publicKey)
		assertQuorumSigns(t, shares, []ids.SignerID{roster[manager], newcomer()}, version, publicKey)
	})

	t.Run("a vault created with seats of its own", func(t *testing.T) {
		t.Parallel()

		version, roster := createdLayoutTwoVersion()
		require.NoError(t, version.Validate())

		shares := runDKGUnder(t, roster, version)

		want := make([]string, 0, len(version.Participants))
		for _, participant := range version.Participants {
			want = append(want, participant.Seat)
		}

		slices.Sort(want)

		for _, id := range roster {
			require.Truef(t, slices.Equal(headerNames(t, shares[id].Material), want),
				"%s: the material's header does not name the version's seats", id)
		}

		assertOnePublicKey(t, roster, shares)

		quorum := []ids.SignerID{
			ids.SignerID(version.AccessRule.Required[0]), ids.SignerID(version.AccessRule.Optional[0]),
		}
		assertQuorumSigns(t, shares, quorum, version, shares[roster[0]].PublicKey)
	})
}

// createdLayoutTwoVersion is a first version created in layout 2, whose seats
// are in the opposite order to its signer ids, and the roster in seat order.
func createdLayoutTwoVersion() (artifacts.VaultManifest, []ids.SignerID) {
	first := uuid.MustParse("00000000-0000-7000-8000-000000000011")
	second := uuid.MustParse("00000000-0000-7000-8000-000000000012")
	third := uuid.MustParse("00000000-0000-7000-8000-000000000013")

	version := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           uuid.MustParse("00000000-0000-7000-8000-0000000000b0"),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			participantOf(first, artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f3"))),
			participantOf(second, artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f2"))),
			participantOf(third, artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f1"))),
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{first},
			Optional:  []uuid.UUID{second, third},
			Threshold: 1,
		},
		CreatedAtUnixMs: versionCreatedAtUnixMs,
		ExpiresAtUnixMs: versionExpiresAtUnixMs,
	}

	return version, []ids.SignerID{ids.SignerID(third), ids.SignerID(second), ids.SignerID(first)}
}

// TestARosterMemberWithoutASeatIsRefused checks that a signer the version
// does not seat is never given a name: a key generation refuses it as a
// roster mistake and a signature as a signer outside the rule, both before a
// single frame. The replaced holder is the case that matters: it was a party
// of the vault, still has a share, and holds no seat in the new version.
func TestARosterMemberWithoutASeatIsRefused(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	stranger := ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-0000000000ff"))

	keygen := map[string]cbmpc.CreateShareRequest{
		"a stranger in the roster of the first version": {
			Self:    roster[owner],
			Roster:  []ids.SignerID{roster[owner], roster[limits], stranger},
			Version: demoVersion(),
			Suite:   builtSuite,
		},
		"the replaced holder in the roster of the replacement": {
			Self:    roster[limits],
			Roster:  roster,
			Version: replacementVersion(),
			Suite:   builtSuite,
		},
	}

	for name, req := range keygen {
		t.Run("keygen: "+name, func(t *testing.T) {
			t.Parallel()

			result, err := cbmpc.New().CreateShare(t.Context(), req, refusingTransport{t: t})
			if err == nil {
				t.Cleanup(result.Material.Zero)
				require.FailNow(t, "assertion failed", "CreateShare accepted a roster member without a seat")
			}

			require.ErrorIs(t, err, cbmpc.ErrInvalidRoster)
		})
	}

	t.Run("sign: the replaced holder in the quorum of the replacement", func(t *testing.T) {
		t.Parallel()

		material := secret.WrapBuf(framedUnder(demoRule(), []byte("KEYBLOB")))
		defer material.Zero()

		_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
			Self:          roster[limits],
			Quorum:        []ids.SignerID{roster[limits], roster[owner]},
			Version:       replacementVersion(),
			Suite:         builtSuite,
			MaterialSuite: builtSuite,
			Requests:      probeRequests(),
		}, material, refusingTransport{t: t})

		require.ErrorIs(t, err, cbmpc.ErrNotAParty)
	})
}

// TestAnInvalidVersionIsRefusedBeforeNaming checks that the backend validates
// a vault version before it asks the version for a single seat: a seat is
// only meaningful in a version that passed validation, and an invalid one can
// name two parties alike or carry a seat its hash does not cover.
//
// ErrInvalidAccess, and not a roster refusal, is the evidence of the order:
// the version that puts two holders on one seat would otherwise give two
// parties one name.
func TestAnInvalidVersionIsRefusedBeforeNaming(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		version func() artifacts.VaultManifest
		want    error
	}{
		"an unsupported layout": {
			version: func() artifacts.VaultManifest {
				version := demoVersion()
				version.Version = 3

				return version
			},
			want: artifacts.ErrUnsupported,
		},
		"a layout-1 version that stores a seat": {
			version: func() artifacts.VaultManifest {
				version := demoVersion()
				version.Participants[0].Seat = artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f1"))

				return version
			},
			want: artifacts.ErrInvalid,
		},
		"two holders on one seat": {
			version: func() artifacts.VaultManifest {
				version := replacementVersion()
				version.Participants[1].Seat = version.Participants[0].Seat

				return version
			},
			want: artifacts.ErrInvalid,
		},
		"a window that closes as it opens": {
			version: func() artifacts.VaultManifest {
				version := demoVersion()
				version.ExpiresAtUnixMs = version.CreatedAtUnixMs

				return version
			},
			want: artifacts.ErrInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			version := tc.version()
			require.Error(t, version.Validate(), "the case is meant to be an invalid version")

			parties := make([]ids.SignerID, len(version.Participants))
			for i, participant := range version.Participants {
				parties[i] = ids.SignerID(participant.SignerID)
			}

			result, err := cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
				Self: parties[0], Roster: parties, Version: version, Suite: builtSuite,
			}, refusingTransport{t: t})
			if err == nil {
				t.Cleanup(result.Material.Zero)
				require.FailNow(t, "assertion failed", "CreateShare accepted an invalid version")
			}

			require.ErrorIs(t, err, cbmpc.ErrInvalidAccess)
			require.ErrorIs(t, err, tc.want)

			material := secret.WrapBuf(framedUnder(demoRule(), []byte("KEYBLOB")))
			defer material.Zero()

			_, err = cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
				Self:          parties[0],
				Quorum:        parties[:2],
				Version:       version,
				Suite:         builtSuite,
				MaterialSuite: builtSuite,
				Requests:      probeRequests(),
			}, material, refusingTransport{t: t})

			require.ErrorIs(t, err, cbmpc.ErrInvalidAccess)
			require.ErrorIs(t, err, tc.want)
		})
	}
}
