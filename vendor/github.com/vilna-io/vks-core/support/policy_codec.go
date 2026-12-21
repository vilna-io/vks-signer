package support

import (
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// NewPolicy builds a policy at PolicyVersion, checks it with Validate and
// signs its canonical bytes under canonical.DomainSupportPolicy. The policy
// holds its own copy of lines.
func NewPolicy(priv identity.PrivateKey, hubID uuid.UUID, issuedAtUnixMs int64,
	lines []PolicyLine,
) (*Policy, error) {
	p := &Policy{
		Version:           PolicyVersion,
		HubID:             hubID,
		IssuedAtUnixMs:    issuedAtUnixMs,
		Lines:             slices.Clone(lines),
		IdentitySignature: nil,
	}

	err := p.Validate()
	if err != nil {
		return nil, err
	}

	sig, err := identity.Sign(priv, canonical.DomainSupportPolicy, p.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing support policy: %w", ErrInvalid, err)
	}

	p.IdentitySignature = sig

	return p, nil
}

// Canonical returns p's canonical encoding, excluding IdentitySignature,
// which stands over these bytes. Field order is the wire format: version,
// hub id, issued at, then the lines as one repeated field. Each line is
// itself an encoded body of major, minor, latest patch, released at,
// supported until, minimum patch, minimum patch from and detail.
func (p *Policy) Canonical() []byte {
	return canonical.New().
		Uint64(p.Version).
		Bytes(p.HubID[:]).
		Int64(p.IssuedAtUnixMs).
		Repeated(len(p.Lines), func(i int, sub *canonical.Encoder) {
			sub.Nested(p.Lines[i].canonical())
		}).
		Finish()
}

func (l PolicyLine) canonical() []byte {
	return canonical.New().
		Uint64(l.Line.Major).
		Uint64(l.Line.Minor).
		Uint64(l.LatestPatch).
		Int64(l.ReleasedAtUnixMs).
		Int64(l.SupportedUntilUnixMs).
		Uint64(l.MinimumPatch).
		Int64(l.MinimumPatchFromUnixMs).
		String(l.Detail).
		Finish()
}

// Verify checks the policy version and then p.IdentitySignature against
// p.Canonical() under pub. It does not run Validate: DecodePolicy and
// NewPolicy already have.
//
// A policy that verifies may still not be the one to apply. The caller checks
// that HubID is the hub it enrolled with, and does not replace a policy with
// one whose IssuedAtUnixMs is older: an intermediary can replay an older
// validly signed policy.
func (p *Policy) Verify(pub identity.PublicKey) error {
	if p.Version != PolicyVersion {
		return fmt.Errorf("%w: support policy version %d, want %d", ErrUnsupported, p.Version, PolicyVersion)
	}

	err := identity.Verify(pub, canonical.DomainSupportPolicy, p.Canonical(), p.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying support policy: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// DecodePolicy reverses Policy.Canonical and runs Validate on the result.
// IdentitySignature is nil because it is not part of the canonical bytes:
// callers attach the signature and call Verify before trusting the policy.
//
// Another version returns ErrUnsupported, checked before anything else is
// read; malformed bytes and a policy that fails Validate return ErrInvalid.
// The result shares no memory with canonicalBytes.
func DecodePolicy(canonicalBytes []byte) (*Policy, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a support policy: %w", ErrInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the support policy version: %w", ErrInvalid, err)
	}

	if version != PolicyVersion {
		return nil, fmt.Errorf("%w: support policy version %d, want %d", ErrUnsupported, version, PolicyVersion)
	}

	p := &Policy{
		Version:           PolicyVersion,
		HubID:             uuid.Nil,
		IssuedAtUnixMs:    0,
		Lines:             nil,
		IdentitySignature: nil,
	}

	err = decodePolicyBody(dec, p)
	if err != nil {
		return nil, err
	}

	err = p.Validate()
	if err != nil {
		return nil, err
	}

	return p, nil
}

// decodePolicyBody reads the fields after the version and finishes the
// decode.
func decodePolicyBody(dec *canonical.Decoder, p *Policy) error {
	rawHubID, err := dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading hub_id: %w", ErrInvalid, err)
	}

	// uuid.FromBytes copies into a fixed array.
	p.HubID, err = uuid.FromBytes(rawHubID)
	if err != nil {
		return fmt.Errorf("%w: reading hub_id: %w", ErrInvalid, err)
	}

	p.IssuedAtUnixMs, err = dec.Int64()
	if err != nil {
		return fmt.Errorf("%w: reading issued_at_unix_ms: %w", ErrInvalid, err)
	}

	elements, err := dec.Repeated()
	if err != nil {
		return fmt.Errorf("%w: reading the policy lines: %w", ErrInvalid, err)
	}

	// Validate refuses this too; checking first bounds the work spent on a
	// policy that is refused anyway.
	if len(elements) > MaxPolicyLines {
		return fmt.Errorf("%w: %d policy lines exceed the limit of %d", ErrInvalid, len(elements), MaxPolicyLines)
	}

	if len(elements) > 0 {
		p.Lines = make([]PolicyLine, len(elements))
	}

	for i, raw := range elements {
		p.Lines[i], err = decodePolicyLine(raw)
		if err != nil {
			return fmt.Errorf("decoding policy line %d: %w", i, err)
		}
	}

	err = dec.Finish()
	if err != nil {
		return fmt.Errorf("%w: finishing the support policy decode: %w", ErrInvalid, err)
	}

	return nil
}

// decodePolicyLine reads one line: exactly eight fields, no trailing bytes.
func decodePolicyLine(raw []byte) (PolicyLine, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return PolicyLine{}, fmt.Errorf("%w: decoding a policy line: %w", ErrInvalid, err)
	}

	reader := fieldReader{dec: dec, err: nil}

	var line PolicyLine

	line.Line.Major = reader.uint64("major")
	line.Line.Minor = reader.uint64("minor")
	line.LatestPatch = reader.uint64("latest_patch")
	line.ReleasedAtUnixMs = reader.int64("released_at_unix_ms")
	line.SupportedUntilUnixMs = reader.int64("supported_until_unix_ms")
	line.MinimumPatch = reader.uint64("minimum_patch")
	line.MinimumPatchFromUnixMs = reader.int64("minimum_patch_from_unix_ms")
	line.Detail = reader.string("detail")

	if reader.err != nil {
		return PolicyLine{}, reader.err
	}

	err = dec.Finish()
	if err != nil {
		return PolicyLine{}, fmt.Errorf("%w: finishing a policy line: %w", ErrInvalid, err)
	}

	return line, nil
}

// fieldReader reads fields in order and keeps the first error; once it has
// one, every later read returns a zero value.
type fieldReader struct {
	dec *canonical.Decoder
	err error
}

func (r *fieldReader) uint64(name string) uint64 {
	if r.err != nil {
		return 0
	}

	v, err := r.dec.Uint64()
	if err != nil {
		r.err = fmt.Errorf("%w: reading %s: %w", ErrInvalid, name, err)
	}

	return v
}

func (r *fieldReader) int64(name string) int64 {
	if r.err != nil {
		return 0
	}

	v, err := r.dec.Int64()
	if err != nil {
		r.err = fmt.Errorf("%w: reading %s: %w", ErrInvalid, name, err)
	}

	return v
}

func (r *fieldReader) string(name string) string {
	if r.err != nil {
		return ""
	}

	v, err := r.dec.String()
	if err != nil {
		r.err = fmt.Errorf("%w: reading %s: %w", ErrInvalid, name, err)
	}

	return v
}
