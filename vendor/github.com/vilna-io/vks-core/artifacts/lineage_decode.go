package artifacts

import (
	"fmt"

	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// DecodeLineageEntry reverses LineageEntry.Canonical. It refuses, with
// ErrInvalid, trailing bytes, a decision without acceptance bytes (the shape
// Canonical writes a nil acceptance as), and decisions that are not strictly
// ascending by signer id, which includes one signer deciding twice, and
// more decisions than a vault may have participants. The
// manifest's version is checked as DecodeVaultManifest checks it.
//
// It returns owned copies and validates nothing further: a decoded entry is
// parsed input, and VerifyLineage over the whole lineage is the caller's
// next call before trusting it.
func DecodeLineageEntry(canonicalBytes []byte) (*LineageEntry, error) {
	dec, err := canonical.NewDecoder(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: decoding a lineage entry: %w", ErrInvalid, err)
	}

	raw, err := dec.Nested()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the lineage entry manifest: %w", ErrInvalid, err)
	}

	manifest, err := DecodeVaultManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("reading the lineage entry manifest: %w", err)
	}

	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading the lineage entry decisions: %w", ErrInvalid, err)
	}

	decisions, err := decodeSignedVaultDecisions(elems)
	if err != nil {
		return nil, err
	}

	err = dec.Finish()
	if err != nil {
		return nil, fmt.Errorf("%w: finishing the lineage entry decode: %w", ErrInvalid, err)
	}

	return &LineageEntry{Manifest: *manifest, Acceptances: decisions}, nil
}

// decodeSignedVaultDecisions reads the decisions of a lineage entry and
// requires them strictly ascending by signer id. An empty list decodes to
// nil.
func decodeSignedVaultDecisions(elems [][]byte) ([]SignedVaultDecision, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	// One decision per participant, and no vault has more participants than
	// an access rule may cover.
	if len(elems) > accessrule.MaxParticipants {
		return nil, fmt.Errorf(
			"%w: a lineage entry carries %d decisions, more than the %d participants a vault may have",
			ErrInvalid,
			len(elems),
			accessrule.MaxParticipants,
		)
	}

	decisions := make([]SignedVaultDecision, len(elems))

	for i, raw := range elems {
		var err error

		decisions[i], err = decodeSignedVaultDecision(raw)
		if err != nil {
			return nil, fmt.Errorf("reading lineage decision %d: %w", i, err)
		}

		if i > 0 && compareDecisions(decisions[i-1], decisions[i]) >= 0 {
			return nil, fmt.Errorf("%w: lineage decisions are not strictly ascending by signer id at %d",
				ErrInvalid, i)
		}
	}

	return decisions, nil
}

// decodeSignedVaultDecision reads the acceptance canonical bytes, its
// identity signature and the identity public key.
func decodeSignedVaultDecision(raw []byte) (SignedVaultDecision, error) {
	var none SignedVaultDecision

	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return none, fmt.Errorf("%w: decoding a lineage decision: %w", ErrInvalid, err)
	}

	payload, err := dec.Bytes()
	if err != nil {
		return none, fmt.Errorf("%w: reading the lineage decision acceptance: %w", ErrInvalid, err)
	}

	if len(payload) == 0 {
		return none, fmt.Errorf("%w: a lineage decision has no acceptance", ErrInvalid)
	}

	signature, err := dec.Bytes()
	if err != nil {
		return none, fmt.Errorf("%w: reading the lineage decision signature: %w", ErrInvalid, err)
	}

	key, err := dec.Bytes()
	if err != nil {
		return none, fmt.Errorf("%w: reading the lineage decision identity public key: %w", ErrInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return none, fmt.Errorf("%w: finishing a lineage decision decode: %w", ErrInvalid, err)
	}

	acceptance, err := DecodeVaultAcceptance(payload)
	if err != nil {
		return none, fmt.Errorf("reading the lineage decision acceptance: %w", err)
	}

	acceptance.IdentitySignature = cloneBytes(signature)

	return SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: identity.PublicKey(cloneBytes(key))}, nil
}
