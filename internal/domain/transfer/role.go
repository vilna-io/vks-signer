package transfer

// Role is the part the node plays in a try for its own seat:
//
//   - kept: it holds the same seat in the base certificate's version, so it
//     has the account's state and keeps its share;
//   - new: the base certificate's version seats another holder on its seat;
//     the node holds no share of the account for it.
//
// ENUM(kept, new)
//
//go:generate go tool go-enum --values
type Role string
