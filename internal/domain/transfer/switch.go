package transfer

// SwitchOutcome is what taking a final certificate of an account above key
// epoch 0 came to:
//
//   - switched: the certificate is the account's state on the node; the
//     node's own acceptance in it is the answer;
//   - stored: the node holds the account's certificate row of this very
//     certificate already, and answers the acceptance that row holds;
//   - history: the node does not take the certificate as the account's
//     state: it holds no seat in the certificate's version, no share to
//     carry into it, or a state the certificate does not supersede. The
//     certificate is kept as the account's history when the history takes
//     it, and nothing is answered;
//   - not_yet: the node cannot judge the certificate yet, because it holds
//     no certificate the certificate continues, or its rows moved while it
//     judged; nothing is stored or answered, and the hub sends it again;
//   - refused: a check failed or the certificate conflicts with what the
//     node holds or accepted; nothing is stored, and the refusal is
//     answered.
//
// ENUM(switched, stored, history, not_yet, refused)
//
//go:generate go tool go-enum --values
type SwitchOutcome string

// Switched is the answer to a final certificate the switch judged.
// Acceptance is the node's own encoded signed acceptance of the certificate,
// set for switched and stored only; Refusal is set for refused only.
type Switched struct {
	Outcome    SwitchOutcome
	Acceptance []byte
	Refusal    *Refusal
}
