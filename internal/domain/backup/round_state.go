package backup

// RoundState says where a backup round stands for this node:
//
//   - started: the node takes part in the round and stored its own signed
//     copy, when it holds the account;
//   - attested: the node signed its attestation of the copies it verified;
//   - confirmed: the node verified the round's result from the holders'
//     attestations.
//
// The states are ordered: started, then attested, then confirmed. This
// package only names them; the code that moves a stored round keeps it to
// that order.
//
// ENUM(started, attested, confirmed)
//
//go:generate go tool go-enum --values
type RoundState string
