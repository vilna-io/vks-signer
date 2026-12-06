package vault

// OrderBy is the closed storage-order vocabulary for manager vault lists.
//
// ENUM(received_at, expires_at, state)
//
//go:generate go tool go-enum --values
type OrderBy string
