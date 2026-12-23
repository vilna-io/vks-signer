package cbmpc_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// Authorization refusal and wrong-party key material must remain distinct.
// cb-mpc reports E_INSUFFICIENT for the former and E_BADARG for the latter;
// assert explicit classifications so expanding the error map cannot invert
// the distinction.
func TestAnAuthorizationRefusalIsDistinguishableFromAKeyConsistencyFailure(t *testing.T) {
	t.Parallel()

	shares := runDKG(t, demoRoster(), demoRule())

	forbidden := errFromForbiddenQuorum(t, shares)
	inconsistent := errFromMismatchedMaterial(t, shares)

	if !errors.Is(forbidden, mpc.ErrForbiddenQuorum) {
		require.Fail(t, "assertion failed", "authorization refusal = %v, want it to carry %v",
			forbidden, mpc.ErrForbiddenQuorum)
	}

	if !errors.Is(inconsistent, errorz.CeremonyPublicKeyMismatch) {
		require.Fail(t, "assertion failed", "key consistency failure = %v, want it to carry %v",
			inconsistent, errorz.CeremonyPublicKeyMismatch)
	}

	if errors.Is(forbidden, errorz.CeremonyPublicKeyMismatch) || errors.Is(inconsistent, mpc.ErrForbiddenQuorum) {
		require.FailNow(t, "assertion failed", "both refusals carry the same classification; the distinction is lost")
	}

	// The sentinels are the second half of the discriminator, and they are
	// checked in BOTH directions: a map that attached both sentinels to both
	// errors would satisfy the positive halves alone.
	assertSentinels(t, "the forbidden quorum", forbidden,
		cbmpc.ErrRefusedByBackend, cbmpc.ErrKeyMaterialMismatch)
	assertSentinels(t, "another party's material", inconsistent,
		cbmpc.ErrKeyMaterialMismatch, cbmpc.ErrRefusedByBackend)
}

// assertSentinels checks that err carries want and does not carry unwanted.
func assertSentinels(t *testing.T, path string, err error, want, unwanted error) {
	t.Helper()

	if !errors.Is(err, want) {
		require.Fail(t, "assertion failed", "%s refused with %v, want it to carry %v", path, err, want)
	}

	if errors.Is(err, unwanted) {
		require.Fail(
			t,
			"assertion failed",
			"%s refused with %v, which also carries %v -- the two are not distinguishable",
			path,
			err,
			unwanted,
		)
	}
}

// errFromForbiddenQuorum obtains a real access-refusal error from one party.
// The backend refuses before sending a frame; the rejecting transport verifies
// that boundary. Full-mesh cryptographic enforcement is tested separately.
func errFromForbiddenQuorum(t *testing.T, shares map[ids.SignerID]cbmpc.CreateShareResult) error {
	t.Helper()

	roster := demoRoster()

	_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          roster[limits],
		Quorum:        []ids.SignerID{roster[limits], roster[manager]},
		Version:       demoVersion(),
		Suite:         builtSuite,
		MaterialSuite: builtSuite,
		Requests:      oneRequest("forbidden quorum"),
	}, shares[roster[limits]].Material, refusingTransport{t: t})
	if err == nil {
		require.FailNow(t, "assertion failed", "the forbidden set produced a signature")
	}

	return err
}

// errFromMismatchedMaterial gives one party another party's real DKG share.
// The unchanged framing passes manifest checks; cb-mpc detects the mismatched
// key material and returns E_BADARG before sending.
//
// Same-party material from another account instead reaches a consistency check
// and returns a protocol failure. The additive-path Q != SUM(Qis) check is not
// reachable through this access-structure API without modifying serialization.
func errFromMismatchedMaterial(t *testing.T, shares map[ids.SignerID]cbmpc.CreateShareResult) error {
	t.Helper()

	roster := demoRoster()

	_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          roster[owner],
		Quorum:        []ids.SignerID{roster[owner], roster[limits]},
		Version:       demoVersion(),
		Suite:         builtSuite,
		MaterialSuite: builtSuite,
		Requests:      oneRequest("mismatched material"),
	}, shares[roster[manager]].Material, refusingTransport{t: t})
	if err == nil {
		require.FailNow(t, "assertion failed", "a party signed with another party's key material")
	}

	return err
}

func oneRequest(label string) []chain.SigningRequest {
	return []chain.SigningRequest{{Index: 0, Message: messageOf(label), Label: "transaction"}}
}

// Cancellation identity must survive the real native round trip, both when
// the shim observes a canceled context and when transport wraps cancellation.
// The result must retain CEREMONY_ABORTED and errors.Is(context.Canceled).
func TestACancelledCeremonyKeepsItsCancellation(t *testing.T) {
	t.Parallel()

	roster := demoRoster()

	cases := map[string]struct {
		// cancelBeforehand routes the cancellation through transportShim's own
		// ctx check; otherwise it arrives from the Transport.
		cancelBeforehand bool
	}{
		"cancelled through the context this adapter checks": {cancelBeforehand: true},
		"cancelled by the transport itself":                 {cancelBeforehand: false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			// The refusing transport is safe here and is doing a job: if the
			// cancellation is delivered by ctx, the adapter must never reach
			// the wire at all, and this fails the test if it does.
			var transport cbmpc.Transport = refusingTransport{t: t}

			if tc.cancelBeforehand {
				cancel()
			} else {
				transport = failingTransport{
					err: werr.Wrapf(context.Canceled, "the hub connection went away"),
				}
			}

			_, err := cbmpc.New().CreateShare(ctx, cbmpc.CreateShareRequest{
				Self:    roster[owner],
				Roster:  roster,
				Version: demoVersion(),
				Suite:   builtSuite,
			}, transport)
			if err == nil {
				require.FailNow(t, "assertion failed", "a cancelled DKG produced key material")
			}

			if !errors.Is(err, cbmpc.ErrTransport) {
				require.Fail(
					t,
					"assertion failed",
					"a cancelled run refused with %v, want it to carry %v",
					err,
					cbmpc.ErrTransport,
				)
			}

			// The half that shipped wrong. cb-mpc-go keeps the Go callback's
			// error value, not only its text, so this is a discrimination task
			// 23 may rely on -- and it is asserted rather than described.
			if !errors.Is(err, context.Canceled) {
				require.Fail(
					t,
					"assertion failed",
					"the cancellation did not survive the round trip through cb-mpc: %v",
					err,
				)
			}
		})
	}
}

// failingTransport answers every call with one error and fails no test.
//
// refusingTransport is the opposite instrument -- it exists to prove the
// adapter never reached the wire -- so a path whose whole subject is a wire
// that failed needs this one instead.
type failingTransport struct{ err error }

func (f failingTransport) Send(_ ids.SignerID, _ []byte) error { return f.err }

func (f failingTransport) Receive(_ ids.SignerID) ([]byte, error) { return nil, f.err }

// TestNoErrorMessageCarriesKeyMaterial sweeps every refusal this package can
// produce for the bytes it was holding when it refused.
//
// cb-mpc prints stack traces to stderr and cb-mpc-go substitutes fixed strings
// for error codes; neither carries key bytes today. This test is what would
// notice if a future change started attaching the blob to an error "for
// debugging" -- and the needles are REAL key material out of a real DKG, so it
// cannot pass by searching for something no error would ever contain.
//
// err.Error() is what a log line formats, and it is the one surface swept
// here: every sentinel in errors.go is a fixed sentence and this package
// never puts a manager-facing payload behind one of them, so a stored error's
// full text is the whole exposure to audit.
func TestNoErrorMessageCarriesKeyMaterial(t *testing.T) {
	t.Parallel()

	shares := runDKG(t, demoRoster(), demoRule())
	needles := keyMaterialNeedles(t, shares[demoRoster()[owner]].Material)
	paths := everyErrorPathThisPackageCanProduce(t, shares)

	// A count, not merely "not empty". An enumeration that lost a case would
	// otherwise keep passing while sweeping less than it claims to, which is
	// the failure mode this whole test exists to prevent in the code it
	// audits.
	const wantPaths = 20

	if len(paths) != wantPaths {
		require.FailNow(
			t,
			"assertion failed",
			"the enumeration has %d paths, want %d: adding one is a deliberate edit here, "+
				"losing one is how this test quietly stops sweeping",
			len(paths),
			wantPaths,
		)
	}

	for _, path := range paths {
		if path.err == nil {
			require.Fail(t, "assertion failed", "%s: the path stopped refusing, so nothing was swept", path.name)

			continue
		}

		assertNoKeyMaterial(t, path.name, []byte(path.err.Error()), needles)
	}
}

// errorPath is one refusal, named so a failure says which one leaked.
type errorPath struct {
	name string
	err  error
}

// everyErrorPathThisPackageCanProduce builds one refusal per way this package
// can refuse, each one holding REAL key material at the moment it refuses
// wherever the path admits any.
//
// Five of them are handed no key material at all (a roster check, two rule
// checks, a missing transport, an empty blob) and they are on the list anyway:
// what is being audited is that no path prints what it was given, and a path
// that was given nothing still has to be looked at when somebody later gives
// it something.
//
// # The two sentinels with no row, and why
//
// "Every" is the goal and not quite the fact, so the exceptions are named
// rather than left for a reader to notice.
//
//   - ErrSignatureRouting fires only if cb-mpc hands the finished signature to
//     a party this build does not expect. There is no way to make the library
//     do that from outside it, so a row here would have to be a call to
//     backendError with an invented error -- which would sweep a string this
//     test composed rather than one the adapter produced.
//   - ErrBackendUnclassified fires only on a cb-mpc-go category this adapter
//     does not know, and every category it declares today is known. Same
//     objection: the only reachable version is invented.
//
// What covers them instead is structural rather than swept, and it is weaker
// on exactly one surface: both are declared with a fixed message and no
// call site appends anything to them, so nothing unexpected reaches a
// manager-facing payload -- but err.Error(), which is what a log line
// formats, is not audited for them.
//
// ErrTransport IS on the list, and it is the row that earns the most: its
// message embeds an error this package did not write, so it is the one place a
// future hubclient could put frame bytes into a string the signer then logs.
func everyErrorPathThisPackageCanProduce(
	t *testing.T, shares map[ids.SignerID]cbmpc.CreateShareResult,
) []errorPath {
	t.Helper()

	roster := demoRoster()
	backend := cbmpc.New()
	ours := shares[roster[owner]].Material
	requests := oneRequest("error path sweep")

	// A rule the material's header cannot match, and a roster the rule cannot
	// describe. Both are built once here rather than inline, because each is
	// used by more than one path below.
	stranger := ids.SignerID(uuid.MustParse("00000000-0000-7000-8000-0000000000ff"))
	otherRule := accessrule.Rule{
		Required:  []uuid.UUID{roster[owner].UUID()},
		Optional:  []uuid.UUID{roster[limits].UUID(), stranger.UUID()},
		Threshold: 1,
	}

	impossible := demoRule()
	impossible.Threshold = 9

	// A rule vks-core accepts and no signing session could ever run: the
	// smallest set it authorizes is one signer.
	unsignable := accessrule.Rule{
		Required:  nil,
		Optional:  []uuid.UUID{roster[owner].UUID(), roster[limits].UUID(), roster[manager].UUID()},
		Threshold: 1,
	}

	quorum := []ids.SignerID{roster[owner], roster[limits]}

	paths := []errorPath{
		{"sign: the header disagrees with the manifest", signWith(t, ours, roster[owner],
			quorum, otherRule, requests)},
		{"sign: the header names another suite", signWith(t,
			mutateHeaderLine(t, ours, 1, string(unbuiltSuite)),
			roster[owner], quorum, demoRule(), requests)},
		{"sign: the framing magic is wrong", signWith(t, mutateHeaderLine(t, ours, 0, "VKSK9"),
			roster[owner], quorum, demoRule(), requests)},
		{"sign: the threshold is not a number", signWith(t, mutateHeaderLine(t, ours, 2, "not-a-number"),
			roster[owner], quorum, demoRule(), requests)},
		{"sign: the framing carries no key blob", signWith(t,
			secret.WrapBuf([]byte("VKSK1\n"+string(builtSuite)+"\n1\na\nb\n")), roster[owner],
			quorum, demoRule(), requests)},
		{"sign: the vault version is invalid", signWith(t, ours, roster[owner],
			quorum, impossible, requests)},
		{"sign: there is nothing to sign", signWith(t, ours, roster[owner],
			quorum, demoRule(), nil)},
		{"sign: a message is not an ECDSA digest", signWith(t, ours, roster[owner], quorum, demoRule(),
			[]chain.SigningRequest{{Index: 0, Message: []byte("short"), Label: "transaction"}})},
		{"sign: a quorum member is listed twice", signWith(t, ours, roster[owner],
			[]ids.SignerID{roster[owner], roster[owner]}, demoRule(), requests)},
		{"sign: a quorum member is not a party of the rule", signWith(t, ours, roster[owner],
			[]ids.SignerID{roster[owner], stranger}, demoRule(), requests)},
		{"sign: the quorum is not authorized", errFromForbiddenQuorum(t, shares)},
		{"sign: another party's key material", errFromMismatchedMaterial(t, shares)},
		{"sign: the wire failed with this signer holding real material",
			signOverAFailingWire(t, ours, roster[owner], quorum, requests)},
		{"public key: the header describes no party set", publicKeyOf(t, backend,
			secret.WrapBuf(framedUnder(impossible, keyBlobOf(t, ours))))},
		{"public key: the framing magic is wrong", publicKeyOf(t, backend,
			mutateHeaderLine(t, ours, 0, "VKSK9"))},
		{"keygen: the roster names a signer the version does not seat", createShareWith(t, roster[owner], roster,
			otherRule, refusingTransport{t: t})},
		{"keygen: the vault version is invalid", createShareWith(t, roster[owner], roster,
			impossible, refusingTransport{t: t})},
		{"keygen: this signer is not one of the parties", createShareWith(t, stranger, roster,
			demoRule(), refusingTransport{t: t})},
		{"keygen: the rule's smallest authorized quorum is one signer", createShareWith(t, roster[owner],
			roster, unsignable, refusingTransport{t: t})},
		{"a Blob asked to marshal itself to JSON", marshalBlob(t, keyBlobOf(t, ours))},
	}

	if len(paths) == 0 {
		require.FailNow(t, "assertion failed", "the enumeration is empty, so this test proves nothing")
	}

	return paths
}

// signWith runs one refusal on the signing path. The transport refuses, so any
// path here that reached the wire would fail the test rather than hang -- and
// the two paths that legitimately reach cb-mpc do so without sending anything.
func signWith(
	t *testing.T,
	material cbmpc.Material,
	self ids.SignerID,
	quorum []ids.SignerID,
	rule accessrule.Rule,
	requests []chain.SigningRequest,
) error {
	t.Helper()

	_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          self,
		Quorum:        quorum,
		Version:       versionOf(rule),
		Suite:         builtSuite,
		MaterialSuite: builtSuite,
		Requests:      requests,
	}, material, refusingTransport{t: t})

	return err
}

// signOverAFailingWire uses valid key material and an authorized quorum but
// fails transport with a fixed, non-secret message. The failure must not expose
// untrusted transport details through the adapter's public error.
func signOverAFailingWire(
	t *testing.T,
	material cbmpc.Material,
	self ids.SignerID,
	quorum []ids.SignerID,
	requests []chain.SigningRequest,
) error {
	t.Helper()

	_, err := cbmpc.New().SignDigests(t.Context(), cbmpc.SignDigestsRequest{
		Self:          self,
		Quorum:        quorum,
		Version:       demoVersion(),
		Suite:         builtSuite,
		MaterialSuite: builtSuite,
		Requests:      requests,
	}, material, failingTransport{err: errors.New("the relay dropped the connection")})

	return err
}

func publicKeyOf(t *testing.T, backend *cbmpc.Backend, material cbmpc.Material) error {
	t.Helper()

	_, err := backend.PublicKey(t.Context(), builtSuite, material)

	return err
}

func createShareWith(
	t *testing.T, self ids.SignerID, roster []ids.SignerID,
	rule accessrule.Rule, transport cbmpc.Transport,
) error {
	t.Helper()

	result, err := cbmpc.New().CreateShare(t.Context(), cbmpc.CreateShareRequest{
		Self:    self,
		Roster:  roster,
		Version: versionOf(rule),
		Suite:   builtSuite,
	}, transport)
	if err == nil {
		t.Cleanup(result.Material.Zero)
	}

	return err
}

// marshalBlob is the one refusal that is not a ceremony outcome: the guard
// that stops key material being base64-encoded into any JSON document that
// happens to contain it.
func marshalBlob(t *testing.T, keyBlob []byte) error {
	t.Helper()

	_, err := json.Marshal(cbmpc.Blob(keyBlob))
	if err == nil {
		require.FailNow(t, "assertion failed", "a Blob marshalled itself to JSON")
	}

	return err
}

// mutateHeaderLine rewrites one line of the framed header and leaves the key
// blob untouched, so the result still carries real key material.
//
// The returned buffer is a COPY and is zeroed when the test ends: it is a
// second copy of this party's key material, which is exactly what a test must
// not leave lying around.
func mutateHeaderLine(t *testing.T, material cbmpc.Material, line int, value string) *secret.Buf {
	t.Helper()

	parts := splitFraming(t, material)

	parts[line] = []byte(value)

	mutated := secret.WrapBuf(bytes.Join(parts, []byte("\n")))
	t.Cleanup(mutated.Zero)

	return mutated
}

// keyMaterialNeedles turns real key material into the byte strings a leak
// would look like.
//
// Whole-blob equality would be a weak test: a message that leaked half a share
// would pass it. So the needles are WINDOWS -- short runs taken from inside
// the key blob -- in every encoding a Go program reaches by accident: the raw
// bytes (%s and io.Writer), lowercase and uppercase hex (%x and %X), base64
// (encoding/json on a []byte) and the space-separated decimals fmt prints for
// %v and %d on a byte slice.
func keyMaterialNeedles(t *testing.T, material cbmpc.Material) [][]byte {
	t.Helper()

	keyBlob := keyBlobOf(t, material)

	// Short enough that a partial leak still contains one, long enough that it
	// cannot occur in an error message by chance: 8 bytes of key material is a
	// 1-in-2^64 coincidence.
	const windowLen = 8

	if len(keyBlob) < 4*windowLen {
		require.FailNow(
			t,
			"assertion failed",
			"the key blob is %d bytes, too short to take windows out of",
			len(keyBlob),
		)
	}

	// Three places rather than one: the front, where a length prefix would put
	// a leak, and two points inside the share itself.
	windows := [][]byte{
		keyBlob[:windowLen],
		keyBlob[len(keyBlob)/2 : len(keyBlob)/2+windowLen],
		keyBlob[len(keyBlob)-windowLen:],
	}

	needles := make([][]byte, 0, len(windows)*5)

	for _, window := range windows {
		needles = append(needles,
			bytes.Clone(window),
			[]byte(hex.EncodeToString(window)),
			[]byte(strings.ToUpper(hex.EncodeToString(window))),
			[]byte(base64.StdEncoding.EncodeToString(window)),
			[]byte(decimalBytes(window)),
		)
	}

	return needles
}

// decimalBytes renders a byte slice the way fmt's %v and %d do, without the
// enclosing brackets, so the needle matches wherever in a message it appears.
func decimalBytes(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = strconv.Itoa(int(v))
	}

	return strings.Join(parts, " ")
}

// assertNoKeyMaterial fails if text contains any needle. The needle itself is
// NEVER printed -- it is key material, and a failure message is a channel out
// of the process -- so what a failure says is which path leaked, in which
// encoding, and nothing more.
func assertNoKeyMaterial(t *testing.T, path string, text []byte, needles [][]byte) {
	t.Helper()

	if len(needles) == 0 {
		require.FailNow(t, "assertion failed", "nothing to search for: the needle set is empty")
	}

	for i, needle := range needles {
		if bytes.Contains(text, needle) {
			require.
				// The message is withheld along with the needle: it is the string
				// that was just shown to contain key material.
				Fail(t, "assertion failed", "%s: its error message carries key material (needle %d of %d); "+
					"neither the message nor the needle is printed", path, i+1, len(needles))
		}
	}
}
