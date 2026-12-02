package evm

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
)

// ingredientVersion is the only wire version accepted by DecodeIngredient.
const ingredientVersion uint64 = 1

// ActionSignature carries a packed call and delegate nonce with an EIP-2098
// compact signature. VS stores recovery parity in its top bit and low-S in the
// remaining 255 bits.
type ActionSignature struct {
	UserOps       []byte
	DelegateNonce uint64
	R, VS         [32]byte
}

// Ingredient is the canonical result consumed by a sponsor's envelope.
// Action is absent for revocation; Authorization is absent when a sponsored
// account is already delegated. DecodeIngredient requires at least one of them.
// EncodeIngredient serializes fields without validating their meaning.
type Ingredient struct {
	Action        *ActionSignature
	Authorization *AuthorizationTuple
}

// EncodeIngredient serializes i with the canonical package -- the field
// order the plan names verbatim: version, a presence flag and Action's own
// fields when set, a presence flag and Authorization's own fields when set.
func EncodeIngredient(i Ingredient) []byte {
	enc := canonical.New().Uint64(ingredientVersion)

	if i.Action != nil {
		enc.Uint64(1).
			Bytes(i.Action.UserOps).
			Uint64(i.Action.DelegateNonce).
			Bytes(i.Action.R[:]).
			Bytes(i.Action.VS[:])
	} else {
		enc.Uint64(0)
	}

	if i.Authorization != nil {
		enc.Uint64(1).
			Uint64(i.Authorization.ChainID).
			String(i.Authorization.Delegate).
			Uint64(i.Authorization.Nonce).
			Uint64(uint64(i.Authorization.YParity)).
			Bytes(i.Authorization.R[:]).
			Bytes(i.Authorization.S[:])
	} else {
		enc.Uint64(0)
	}

	return enc.Finish()
}

// DecodeIngredient reverses EncodeIngredient and wraps defects in
// chain.ErrIntentInvalid. It requires the supported version, complete consumption,
// 32-byte signature components, int64-bounded numeric fields, valid recovery
// parity, low-S, and at least one action signature or authorization tuple.
func DecodeIngredient(raw []byte) (Ingredient, error) {
	dec, err := canonical.NewDecoder(raw)
	if err != nil {
		return Ingredient{}, fmt.Errorf("%w: decoding ingredient: %w", chain.ErrIntentInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return Ingredient{}, fmt.Errorf("%w: reading ingredient version: %w", chain.ErrIntentInvalid, err)
	}

	if version != ingredientVersion {
		return Ingredient{}, fmt.Errorf("%w: unsupported ingredient version %d, want %d",
			chain.ErrIntentInvalid, version, ingredientVersion)
	}

	var out Ingredient

	out.Action, err = decodeActionSignature(dec)
	if err != nil {
		return Ingredient{}, err
	}

	out.Authorization, err = decodeIngredientAuthorization(dec)
	if err != nil {
		return Ingredient{}, err
	}

	err = dec.Finish()
	if err != nil {
		return Ingredient{}, fmt.Errorf("%w: finishing ingredient decode: %w", chain.ErrIntentInvalid, err)
	}

	if out.Action == nil && out.Authorization == nil {
		return Ingredient{}, fmt.Errorf(
			"%w: ingredient carries neither an action signature nor an authorization tuple",
			chain.ErrIntentInvalid)
	}

	return out, nil
}

// decodeSignatureComponent reads the next field as a fixed 32-byte
// signature component, refusing any other length rather than panicking on
// the array conversion below it: input arrives from an untrusted hub, and
// [32]byte(b) panics for any b whose length is not exactly 32.
func decodeSignatureComponent(dec *canonical.Decoder, name string) ([32]byte, error) {
	b, err := dec.Bytes()
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: reading %s: %w", chain.ErrIntentInvalid, name, err)
	}

	if len(b) != signatureComponentBytes {
		return [32]byte{}, fmt.Errorf("%w: %s has length %d, want %d",
			chain.ErrIntentInvalid, name, len(b), signatureComponentBytes)
	}

	return [32]byte(b), nil
}

// decodeActionSignature reads Ingredient.Action's own presence flag and
// dispatches to decodeActionSignatureFields when it says the four fields
// follow -- the presence switch and the field reads are two different
// reasons to fail, kept in two functions so neither one's own complexity
// hides the other's.
func decodeActionSignature(dec *canonical.Decoder) (*ActionSignature, error) {
	hasAction, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading has_action: %w", chain.ErrIntentInvalid, err)
	}

	switch hasAction {
	case 0:
		return nil, nil //nolint:nilnil // absence IS the answer: a nil *ActionSignature with a nil error is "no action signature here", not a failure
	case 1:
		return decodeActionSignatureFields(dec)
	default:
		return nil, fmt.Errorf("%w: ingredient.has_action must be 0 or 1, got %d", chain.ErrIntentInvalid, hasAction)
	}
}

// decodeActionSignatureFields reads ActionSignature's own four fields, once
// decodeActionSignature's own presence flag says they are there: user_ops,
// delegate_nonce, r and vs, refusing a high-S vs the same way every other
// signature this package builds does (isLowSFromVS). It returns *ActionSignature
// directly (never a bare value) so its own caller can return its result
// without an intermediate variable that would shadow the outer err
// decodeActionSignature already declared.
func decodeActionSignatureFields(dec *canonical.Decoder) (*ActionSignature, error) {
	var (
		action ActionSignature
		err    error
	)

	action.UserOps, err = dec.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: reading action.user_ops: %w", chain.ErrIntentInvalid, err)
	}

	action.DelegateNonce, err = dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading action.delegate_nonce: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(action.DelegateNonce, "action.delegate_nonce")
	if err != nil {
		return nil, err
	}

	action.R, err = decodeSignatureComponent(dec, "action.r")
	if err != nil {
		return nil, err
	}

	action.VS, err = decodeSignatureComponent(dec, "action.vs")
	if err != nil {
		return nil, err
	}

	if !isLowSFromVS(action.VS) {
		return nil, fmt.Errorf("%w: action.vs carries a high-S value in its own low 255 bits", chain.ErrIntentInvalid)
	}

	return &action, nil
}

// decodeIngredientAuthorization reads Ingredient.Authorization's own
// presence flag and dispatches to decodeIngredientAuthorizationFields when
// it says the six fields follow -- the same split decodeActionSignature
// holds for the other half of the ingredient.
func decodeIngredientAuthorization(dec *canonical.Decoder) (*AuthorizationTuple, error) {
	hasAuth, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading has_authorization: %w", chain.ErrIntentInvalid, err)
	}

	switch hasAuth {
	case 0:
		return nil, nil //nolint:nilnil // absence IS the answer: a nil *AuthorizationTuple with a nil error is "no authorization tuple here", not a failure
	case 1:
		return decodeIngredientAuthorizationFields(dec)
	default:
		return nil, fmt.Errorf("%w: ingredient.has_authorization must be 0 or 1, got %d",
			chain.ErrIntentInvalid, hasAuth)
	}
}

// decodeIngredientAuthorizationFields reads AuthorizationTuple's own six
// fields, once decodeIngredientAuthorization's own presence flag says they
// are there -- the same shape authorization.go's AuthorizationTuple
// carries, canonically encoded rather than through that type's own
// setCodeAuthorization conversion (this codec is the ingredient's own wire
// form, not go-ethereum's RLP). It returns *AuthorizationTuple directly, the
// same reason decodeActionSignatureFields does: its caller returns its
// result without an intermediate variable that would shadow the outer err.
func decodeIngredientAuthorizationFields(dec *canonical.Decoder) (*AuthorizationTuple, error) {
	var (
		tuple AuthorizationTuple
		err   error
	)

	tuple.ChainID, err = dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading authorization.chain_id: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(tuple.ChainID, "authorization.chain_id")
	if err != nil {
		return nil, err
	}

	tuple.Delegate, err = dec.String()
	if err != nil {
		return nil, fmt.Errorf("%w: reading authorization.delegate: %w", chain.ErrIntentInvalid, err)
	}

	tuple.Nonce, err = dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading authorization.nonce: %w", chain.ErrIntentInvalid, err)
	}

	yParity, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: reading authorization.y_parity: %w", chain.ErrIntentInvalid, err)
	}

	err = checkAuthorizationTuple(yParity, tuple.Nonce)
	if err != nil {
		return nil, err
	}

	tuple.YParity = uint8(yParity)

	tuple.R, err = decodeSignatureComponent(dec, "authorization.r")
	if err != nil {
		return nil, err
	}

	tuple.S, err = decodeSignatureComponent(dec, "authorization.s")
	if err != nil {
		return nil, err
	}

	return &tuple, nil
}

// isLowSFromVS reports whether vs's own low 255 bits -- s, with the top bit
// (the recovery parity this codec packs there) masked off -- are at most
// half the secp256k1 group order: the same low-S convention every signature
// this package builds already holds (secp256k1.IsLowS), checked
// here on the packed vs form directly, because a canonical ingredient's vs
// never carries a DER encoding for IsLowS itself to parse.
func isLowSFromVS(vs [32]byte) bool {
	s := vs
	s[0] &^= 0x80

	value := new(big.Int).SetBytes(s[:])
	halfOrder := new(big.Int).Rsh(crypto.S256().Params().N, 1)

	return value.Cmp(halfOrder) <= 0
}
