package transfer

// Recorded is what keeping a final certificate as the history of an account
// came to:
//
//   - stored: the certificate verified, and the account has a history row
//     for its key epoch; the first row stored for an epoch stays;
//   - repeated: the account has a history row of this very certificate, so
//     nothing was verified again;
//   - refused: a check failed and nothing was stored;
//   - not_yet: the node cannot judge the certificate yet, because it does
//     not hold its version as final yet. It is answered with no frame, and
//     the hub sends the certificate again.
//
// ENUM(stored, repeated, refused, not_yet)
//
//go:generate go tool go-enum --values
type Recorded string
