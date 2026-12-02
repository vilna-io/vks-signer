package chain

import "github.com/vilna-io/vks-core/protocol"

//go:generate go tool go-enum --values --template ../configs/go-enum-header.tmpl
// Form names the shape Assembled.Raw takes, and therefore what a manager --
// or a sponsor's envelope, on the ingredient side -- is meant to do with
// it. It is a property of a family's Params, reported by Params.Form
// before NewIntent ever runs, so the seam and a manager's View agree with
// what Assemble will eventually produce by construction, not by convention.
//
// The two members:
//
//   - FormTransaction: Assembled.Raw is a broadcast-ready transaction, and
//     Assembled.TxID its hash.
//   - FormIngredient: Assembled.Raw is a family codec a sponsor's envelope
//     consumes, and Assembled.TxID the action digest the ingredient's
//     signature answers -- not a hash a node would ever see.
//
// The generator is what closes the set. A hand-written const block left
// FormValues() to a test that could only restate its own literal, so a
// third spelling added to the block failed nothing; go-enum makes the list,
// the parser and the validity check follow the declaration.
/*
ENUM(
Transaction=transaction,
Ingredient=ingredient
).
*/
type Form string

// View describes a transaction intent for review before approval. Digests follow
// SigningPlan.Requests order. Body is family-owned JSON matching the signer
// contract for Kind; this package treats it as opaque bytes.
type View struct {
	Kind    protocol.IntentKind
	Form    Form
	Digests [][]byte
	Body    []byte
}
