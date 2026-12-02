package cbmpc_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// goldenPath holds the framing this adapter's suite string covers. See the
// file's own header for what a change to it obliges.
const goldenPath = "testdata/blob_framing.golden"

func TestBlobFramingIsByteIdenticalToTheSuiteItDeclares(t *testing.T) {
	t.Parallel()

	// The suite string cb-mpc/ecdsa-mp-ac/v1 covers this framing.
	// Changing the layout without changing
	// the suite leaves two different formats sharing one name -- exactly what
	// a suite string exists to prevent -- and changing the suite invalidates
	// three committed vectors in vks-core.
	//
	// So this test is not about the framing being good. It is about the
	// framing being the one already named.
	want := readGolden(t, goldenPath)

	got := cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB"))
	if !bytes.Equal(got, want) {
		require.
			// []byte(got) and not got: Blob's Format method redacts EVERY verb,
			// %x included, so a Blob printed as itself renders as a marker and a
			// failing golden test would show nothing to compare. Converting strips
			// the method, and it is safe HERE and nowhere else -- this blob's key
			// material is the literal "KEYBLOB".
			FailNow(t, "assertion failed", "blob framing changed:\n got %x\nwant %x\n\n"+
				"If this change is intended, protocol.Suite must change too, and "+
				"vks-core's manifest, attestation and certificate vectors regenerate.", []byte(got), want)
	}
}

// Canonical rule ordering must produce identical headers for equivalent
// member sets. A golden with already sorted members would not detect removal
// of canonicalization.
func TestEncodeBlobForTestCanonicalisesTheRule(t *testing.T) {
	t.Parallel()

	shuffled := demoRule()
	shuffled.Optional = []uuid.UUID{shuffled.Optional[1], shuffled.Optional[0]}

	if !bytes.Equal(
		cbmpc.EncodeBlobForTest(shuffled, []byte("KEYBLOB")),
		cbmpc.EncodeBlobForTest(demoRule(), []byte("KEYBLOB")),
	) {
		require.FailNow(
			t,
			"assertion failed",
			"two orderings of one rule frame differently: the header is not canonical",
		)
	}
}

func TestBlobDoesNotLeakThroughFormattingOrJSON(t *testing.T) {
	t.Parallel()

	// Inherited from the spike unchanged, and re-asserted here rather than
	// assumed: the type is new even though the code is not, and deleting the
	// spike deletes the only place this was ever proven.
	blob := cbmpc.Blob("SECRET-KEY-MATERIAL")
	for _, got := range []string{
		fmt.Sprintf("%v", blob), fmt.Sprintf("%s", blob), fmt.Sprintf("%#v", blob),
		fmt.Sprintf("%d", blob), fmt.Sprintf("%x", blob),
		fmt.Sprintf("%v", struct{ B cbmpc.Blob }{blob}),
		fmt.Errorf("wrapping %v", blob).Error(),
	} {
		if strings.Contains(got, "SECRET") {
			require.Fail(t, "assertion failed", "rendered as %q", got)
		}
	}

	_, err := json.Marshal(blob)
	if err == nil {
		require.Fail(t, "assertion failed", "json.Marshal(Blob) succeeded")
	}
}

// TestAPartyNameCannotCarryAFramingSeparator is the property the header's
// layout rests on, and it is a test rather than a runtime check on purpose.
//
// The spike validated every party name against the reserved set, because a
// name was a free string an operator typed. It no longer is: a name is
// ids.PartyName of a UUID, so the reserved characters are unreachable by
// construction -- and a runtime check nothing can trip is worse than no check
// at all, since it is counted as protection while never running. What is left
// to prove is the construction, which is what this asserts.
func TestAPartyNameCannotCarryAFramingSeparator(t *testing.T) {
	t.Parallel()

	// The header's own delimiters: line separator, list separator, and NUL --
	// which cb-mpc treats as a C string terminator.
	const reserved = "\n,\x00"

	const samples = 64

	roster := demoRoster()

	names := make([]string, 0, samples+len(roster))
	for _, id := range roster {
		names = append(names, ids.PartyName(id))
	}

	for range samples {
		id, err := ids.NewSignerID()
		if err != nil {
			require.FailNow(t, "assertion failed", "NewSignerID: %v", err)
		}

		names = append(names, ids.PartyName(id))
	}

	for _, name := range names {
		if strings.ContainsAny(name, reserved) {
			require.Fail(
				t,
				"assertion failed",
				"party name %q carries a character the blob header uses as a delimiter",
				name,
			)
		}
	}
}

// readGolden reads a hex golden file, ignoring the '#' comment lines that
// carry its rationale.
func readGolden(t *testing.T, path string) []byte {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "reading %s: %v", path, err)
	}

	encoded := strings.Builder{}

	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		_, _ = encoded.WriteString(line)
	}

	decoded, err := hex.DecodeString(encoded.String())
	if err != nil {
		require.FailNow(t, "assertion failed", "%s does not hold hex: %v", path, err)
	}

	return decoded
}
