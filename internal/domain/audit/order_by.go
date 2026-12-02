package audit

// OrderBy is the closed storage-order vocabulary for manager audit-event lists.
//
// ENUM(created_at, sequence)
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type OrderBy string
