package cbmpc

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
)

// Blob is one party's key material as this adapter frames it: opaque, secret,
// and meaningful only to the party that produced it.
//
// It is what encodeBlob produces and what a Material carries out of
// CreateShare. This type exists for the window between the two, plus the framing
// the golden test pins.
//
// The Format and MarshalJSON guards below come from the spike unchanged, and
// they cover every position fmt and encoding/json can reach: a bare Blob, a
// field of an exported struct, an element of a slice or map, behind a
// pointer, an argument to a formatted message. They cannot cover a Blob held in an
// UNEXPORTED struct field, because fmt will not call a method on a value it
// may not read: printing such a struct with %v yields the raw byte numbers.
// Hold key material in an exported field, or keep it out of anything printed.
type Blob []byte

// Format implements fmt.Formatter so that a Blob reaching a log line through
// any verb, %v and %d included, renders as a marker instead of key material.
func (Blob) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "cbmpc.Blob<redacted>")
}

// MarshalJSON refuses: a []byte-shaped type would otherwise be base64-encoded
// into any JSON document that happens to contain it.
func (Blob) MarshalJSON() ([]byte, error) {
	return nil, errNoSerialize
}

// EncodeBlobForTest exposes the framing to this package's tests and to
// nothing else.
//
// It is not part of any consumer-owned backend interface, and that is the point: how key
// material is framed is an implementation detail of this adapter, and the
// only reason it is reachable at all is that testdata/blob_framing.golden has
// to be able to see it. A production caller has a Material, never a Blob.
//
// It takes party names rather than a vault version so that a test can frame
// a header no valid version describes, which is what an attacker with disk
// access writes. The names are canonicalised exactly as CreateShare's are.
func EncodeBlobForTest(required, optional []string, threshold int, keyBlob []byte) Blob {
	return encodeBlob(canonicalAccess(accessStructure{
		required:  required,
		optional:  optional,
		threshold: threshold,
	}), keyBlob)
}

// Key material framing stores the access structure before cb-mpc's key blob:
//
//	VKSK1\n
//	<threshold>\n
//	<required names, comma separated>\n
//	<optional names, comma separated>\n
//	<backend key blob>
//
// The header is untrusted. SignDigests compares it with the signed vault
// manifest rather than using it as authorization.
//
// The suite is stored beside material, not in this framing. It is authenticated
// by the sealed share's AAD and checked against the account manifest through
// SignDigestsRequest.MaterialSuite.
//
// The suite's /v1 version covers this layout. Changing it requires a new suite
// constant and regenerated vectors; testdata/blob_framing.golden pins the bytes.
const (
	blobMagic     = "VKSK1"
	blobSeparator = "\n"
	blobListSep   = ","
	// blobHeaderLines is the number of header lines before the key blob.
	blobHeaderLines = 4
)

func encodeBlob(access accessStructure, keyBlob []byte) Blob {
	header := strings.Join([]string{
		blobMagic,
		strconv.Itoa(access.threshold),
		strings.Join(access.required, blobListSep),
		strings.Join(access.optional, blobListSep),
	}, blobSeparator) + blobSeparator

	blob := make(Blob, 0, len(header)+len(keyBlob))
	blob = append(blob, header...)
	blob = append(blob, keyBlob...)

	return blob
}

// decodeBlob splits framed key material into the access structure its header
// names and cb-mpc's own key blob.
//
// The key blob ALIASES the caller's memory: it is never copied, so there is
// no second buffer of key material for somebody to forget to zeroize. That
// makes the result's lifetime the material's -- see Material's ownership note.
func decodeBlob(material []byte) (accessStructure, []byte, error) {
	// Named rather than written inline at each return: a struct this package
	// fills is filled completely, and three zero-value literals would be three
	// places for a future field to be forgotten.
	empty := accessStructure{required: nil, optional: nil, threshold: 0}

	parts := bytes.SplitN(material, []byte(blobSeparator), blobHeaderLines+1)
	if len(parts) != blobHeaderLines+1 {
		return empty, nil, werr.Wrapf(ErrInvalidBlob, "truncated header")
	}

	if string(parts[0]) != blobMagic {
		return empty, nil, werr.Wrapf(ErrInvalidBlob, "not a %s blob", blobMagic)
	}

	threshold, err := strconv.Atoi(string(parts[1]))
	if err != nil {
		// Do not echo untrusted text from disk: strconv errors include their input.
		return empty, nil, werr.Wrapf(ErrInvalidBlob, "unreadable threshold")
	}

	// Canonicalised on the way in as well as on the way out: the header is
	// plain text, and a structure compared against the manifest's has to be in
	// the same form whoever wrote it.
	access := canonicalAccess(accessStructure{
		required:  splitNames(parts[2]),
		optional:  splitNames(parts[3]),
		threshold: threshold,
	})

	if len(parts[blobHeaderLines]) == 0 {
		return empty, nil, werr.Wrapf(ErrInvalidBlob, "no key material")
	}

	// Whether the header describes a POSSIBLE party set is deliberately not
	// asked here. Backend.SignDigests compares it against the manifest's rule,
	// and an impossible header disagrees with every valid rule -- so a
	// coherence check in this function would answer a bare INVALID_BLOB where
	// the caller needs MANIFEST_MISMATCH, for a header that is wrong in a
	// slightly different way. Backend.PublicKey, which has no rule to compare
	// against, asks the question there.
	return access, parts[blobHeaderLines], nil
}

func splitNames(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}

	return strings.Split(string(raw), blobListSep)
}
