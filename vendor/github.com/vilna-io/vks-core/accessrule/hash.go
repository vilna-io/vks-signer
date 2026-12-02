package accessrule

import (
	"fmt"
	"math"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
)

// canonicalVersion is the version Canonical writes as its first field and
// Decode requires. It is unexported because the encoding is this package's
// own: a caller that needed the number would be reimplementing one half of a
// format this package exists to keep single (SEC-12).
const canonicalVersion uint64 = 1

// Canonical sorts both member lists by ID before encoding: the hash is a
// property of the rule, not of the order a caller happened to build it in.
func (r Rule) Canonical() []byte {
	sorted := r.Canonicalize()

	return canonical.New().
		Uint64(canonicalVersion).
		Repeated(len(sorted.Required), func(i int, sub *canonical.Encoder) {
			sub.Bytes(sorted.Required[i][:])
		}).
		Uint64(uint64(sorted.Threshold)).
		Repeated(len(sorted.Optional), func(i int, sub *canonical.Encoder) {
			sub.Bytes(sorted.Optional[i][:])
		}).
		Finish()
}

// Decode reverses Canonical. It exists here, beside the encoder, for the
// reason canonical.Decoder exists at all: a second reader of this field order
// living wherever it happened to be needed is the silently diverging pair
// SEC-03 and SEC-12 forbid.
//
// It is the inverse of Canonical up to the ordering Canonical itself imposes.
// Canonical sorts both member lists before encoding, so what Decode returns
// is sorted whatever order the encoder was handed; the property that holds
// for every rule is therefore the byte-level one --
// Decode(r.Canonical()).Canonical() equals r.Canonical() -- and equality of
// the values themselves holds for a rule already in canonical order. An
// empty member list decodes to nil rather than to an empty slice, so a rule
// that named no optional signers at all round-trips to a value equal to the
// one encoded.
//
// Decode validates nothing beyond the shape of the encoding: a decoded rule
// is untrusted input that has been parsed, not a rule anyone has accepted.
// Validate is the caller's next call.
//
// Input arrives from an untrusted hub, so nothing here panics: every
// malformed shape -- a truncated field, a signer ID that is not sixteen
// bytes, a threshold too large for an int, trailing bytes -- is an
// error wrapping ErrMalformed.
func Decode(canonicalBytes []byte) (Rule, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return Rule{}, fmt.Errorf("%w: decoding an access rule: %w", ErrMalformed, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return Rule{}, fmt.Errorf("%w: reading the access rule version: %w", ErrMalformed, err)
	}

	if version != canonicalVersion {
		return Rule{}, fmt.Errorf(
			"%w: access rule encoding version %d, want %d", ErrMalformed, version, canonicalVersion)
	}

	required, err := decodeIDs(dec, "required")
	if err != nil {
		return Rule{}, err
	}

	threshold, err := decodeThreshold(dec)
	if err != nil {
		return Rule{}, err
	}

	optional, err := decodeIDs(dec, "optional")
	if err != nil {
		return Rule{}, err
	}

	err = dec.Finish()
	if err != nil {
		return Rule{}, fmt.Errorf("%w: finishing the access rule decode: %w", ErrMalformed, err)
	}

	return Rule{Required: required, Optional: optional, Threshold: threshold}, nil
}

// decodeIDs reads one Repeated field of raw sixteen-byte signer IDs. `list`
// names which of the two lists is being read, so a rejection says where it
// happened without echoing anything the sender supplied.
func decodeIDs(dec *canonical.Decoder, list string) ([]SignerID, error) {
	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the %s signer list: %w", ErrMalformed, list, err)
	}

	if len(elems) == 0 {
		return nil, nil
	}

	ids := make([]SignerID, len(elems))

	for i, raw := range elems {
		var id uuid.UUID

		id, err = uuid.FromBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: reading %s signer %d: %w", ErrMalformed, list, i, err)
		}

		ids[i] = id
	}

	return ids, nil
}

// decodeThreshold reads the threshold field and refuses a value an int
// cannot hold. Canonical writes it as a uint64, so a hostile encoder can
// name a number that would wrap around to a small -- or negative -- int and
// slip past the range check Validate performs afterwards.
func decodeThreshold(dec *canonical.Decoder) (int, error) {
	threshold, err := dec.Uint64()
	if err != nil {
		return 0, fmt.Errorf("%w: reading the threshold: %w", ErrMalformed, err)
	}

	if threshold > uint64(math.MaxInt) {
		return 0, fmt.Errorf(
			"%w: threshold %d exceeds the largest representable value", ErrMalformed, threshold)
	}

	return int(threshold), nil
}

// Hash is the access structure's identity: "sha256:<hex>" over Canonical,
// domain-separated as VKS_ACCESS_STRUCTURE_V1. The hub and each signer
// compute it independently from the same rule and must agree byte for byte —
// see the package README.
func (r Rule) Hash() string {
	return canonical.HashString(canonical.DomainAccessStructure, r.Canonical())
}
