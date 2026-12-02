package ids

// PartyNamePrefix is the signer URN prefix used by the protocol and vks-core.
// Production callers derive complete names with PartyName.
const PartyNamePrefix = "urn:vks:signer:"

// PartyName derives a globally unique, stable cb-mpc party name from a signer
// identifier, matching vks-core's artifacts.PartyName. Vault-local role names
// must not substitute for this identity. The database enforces the same relation
// through signer_identity_party_name_check.
func PartyName(id SignerID) string { return PartyNamePrefix + id.String() }
