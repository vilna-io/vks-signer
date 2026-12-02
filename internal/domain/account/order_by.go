package account

// OrderBy is the closed storage-order vocabulary for manager account lists.
//
// ENUM(created_at, state)
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type OrderBy string
