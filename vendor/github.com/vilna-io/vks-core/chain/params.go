package chain

import (
	"reflect"

	"github.com/vilna-io/vks-core/protocol"
)

// Params is the structured description of what a caller wants signed, as
// NewIntent receives it. It is a marker, deliberately thin: Family, Kind and
// Form are all the seam itself ever reads.
//
// It is NOT the mechanism that keeps one family's params out of another's.
// Go has no cross-package sealed types -- an interface with an unexported
// method declared here could not be implemented by a type in chain/evm at
// all -- so the closure is the family's own work: NewIntent type-asserts p
// to the concrete Params type its package owns and answers ErrParamsForeign
// for everything else. The concrete implementations are the families'
// payload types: evm.TransferParams, tron.TransferParams,
// bitcoin.TransferParams.
//
// A payload field never carries a digest or a message to sign; the family
// computes those in Prepare, which is how the no-generic-signing-surface
// rule holds for every family at once.
type Params interface {
	// Family reports the family these params belong to. Redundant with the
	// type-assert above, but readable without it: the seam can refuse a
	// mismatch before knowing any concrete type.
	Family() protocol.Family

	// Kind reports what the intent asks for. An unsupported kind is the
	// family's ErrKindUnsupported answer from NewIntent.
	Kind() protocol.IntentKind

	// Form reports the assembly result: FormTransaction or FormIngredient.
	// It is derived from the params, not selected independently by the caller.
	Form() Form
}

// NilParams reports whether p carries no value: a nil interface, or a typed
// nil pointer, which a bare `p == nil` lets through to a value-receiver
// method that then dereferences it.
//
// Every family's NewIntent asks this before it reads Family(). A caller
// holding a (*evm.TransferParams)(nil) hands the seam an interface whose
// type word is set and whose value word is not, so `p == nil` is false and
// the very next method call panics inside the family -- where the caller is
// owed ErrParamsForeign, the same refusal any other value the family does
// not own earns. A panic at the construction door is not a refusal: nothing
// upstream can distinguish it from a defect in the family itself.
//
// The kinds beyond a pointer are the other ways a Params implementation can
// be nil-valued behind a non-nil interface -- a map, a slice, a func, a
// nested interface. None of them dereferences on a method call the way a
// pointer does, so none of them panics today; they are here because the
// question this function answers is "does p carry a value", and answering
// it for one kind only would leave the next implementation shape to
// rediscover the same hole.
func NilParams(p Params) bool {
	if p == nil {
		return true
	}

	v := reflect.ValueOf(p)

	return nilableKind(v.Kind()) && v.IsNil()
}

// nilableKind reports whether k is one of the kinds reflect.Value.IsNil may
// be asked about at all: it panics for every other kind, so the guard is
// not decoration.
func nilableKind(k reflect.Kind) bool {
	return k == reflect.Pointer || k == reflect.Map || k == reflect.Slice ||
		k == reflect.Func || k == reflect.Chan || k == reflect.Interface
}
