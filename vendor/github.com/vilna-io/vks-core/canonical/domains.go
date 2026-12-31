package canonical

const (
	DomainVaultManifest         Domain = "VKS_VAULT_MANIFEST_V1"
	DomainVaultAcceptance       Domain = "VKS_VAULT_ACCEPTANCE_V1"
	DomainAccountManifest       Domain = "VKS_ACCOUNT_MANIFEST_V1"
	DomainActivationChallenge   Domain = "VKS_ACTIVATION_CHALLENGE_V1"
	DomainActivationAttestation Domain = "VKS_ACTIVATION_ATTESTATION_V1"
	DomainAccountCertificate    Domain = "VKS_ACCOUNT_CERTIFICATE_V1"
	DomainCertificateAcceptance Domain = "VKS_CERTIFICATE_ACCEPTANCE_V1"
	DomainRelayEnvelope         Domain = "VKS_RELAY_ENVELOPE_V1"
	DomainAuditEvent            Domain = "VKS_AUDIT_EVENT_V1"
	DomainTxIntent              Domain = "VKS_TX_INTENT_V1"
	DomainTransactionApproval   Domain = "VKS_TX_APPROVAL_V1"
	DomainTransactionResult     Domain = "VKS_TX_RESULT_V1"
	DomainAccessStructure       Domain = "VKS_ACCESS_STRUCTURE_V1"
	DomainSignerHello           Domain = "VKS_SIGNER_HELLO_V1"
	DomainHubHello              Domain = "VKS_HUB_HELLO_V1"
	DomainEnrollmentChallenge   Domain = "VKS_ENROLLMENT_CHALLENGE_V1"
	DomainSupportPolicy         Domain = "VKS_SUPPORT_POLICY_V1"
	DomainSupportRefusal        Domain = "VKS_SUPPORT_REFUSAL_V1"
	DomainKeyAttestation        Domain = "VKS_KEY_ATTESTATION_V1"
	DomainCertificateStored     Domain = "VKS_CERTIFICATE_STORED_V1"
)

// Domains lists every registered separator. Adding or changing one changes
// the signing vocabulary and requires protocol review.
func Domains() []Domain {
	return []Domain{
		DomainVaultManifest,
		DomainVaultAcceptance,
		DomainAccountManifest,
		DomainActivationChallenge,
		DomainActivationAttestation,
		DomainAccountCertificate,
		DomainCertificateAcceptance,
		DomainRelayEnvelope,
		DomainAuditEvent,
		DomainTxIntent,
		DomainTransactionApproval,
		DomainTransactionResult,
		DomainAccessStructure,
		DomainSignerHello,
		DomainHubHello,
		DomainEnrollmentChallenge,
		DomainSupportPolicy,
		DomainSupportRefusal,
		DomainKeyAttestation,
		DomainCertificateStored,
	}
}
