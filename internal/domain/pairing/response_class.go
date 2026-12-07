package pairing

// ResponseClass names one signer control response. Each is the committed
// answer to the announcement it pairs with.
//
// ENUM(vault_acceptance, DKGAttestation=dkg_attestation, activation_attestation, certificate_acceptance, transaction_approval, transaction_result)
//
//go:generate go tool go-enum --values --noprefix --prefix Response
type ResponseClass string
