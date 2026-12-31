package transfer

// Outcome is what a judgement of a change manifest says:
//
//   - admitted: every rule holds; the node admits the change as a new run;
//   - refused: a rule failed; the decision's Reason names it;
//   - repeat: the frame repeats the request of the node's run under its
//     attempt id, and is answered from that run;
//   - verify_proofs: the frame lists proofs of a spent key epoch the node has
//     not verified, and every rule before the proof rule holds; the node
//     verifies them (VerifyProofs) and judges the frame again. It is neither
//     an admission nor a refusal, and nothing answers it.
//
// ENUM(admitted, refused, repeat, verify_proofs)
//
//go:generate go tool go-enum --values
type Outcome string
