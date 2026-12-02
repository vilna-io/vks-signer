package secret

// Kind separates ciphertext purposes in canonical AAD.
//
// ENUM(identity="IDENTITY", encryption="ENCRYPTION", material="MATERIAL")
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type Kind string
