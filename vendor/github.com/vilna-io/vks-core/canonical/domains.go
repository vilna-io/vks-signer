package canonical

const (
	DomainVaultManifest         Domain = "VKS_VAULT_MANIFEST_V1"
	DomainVaultAcceptance       Domain = "VKS_VAULT_ACCEPTANCE_V1"
	DomainAccountManifest       Domain = "VKS_ACCOUNT_MANIFEST_V1"
	DomainDKGAttestation        Domain = "VKS_DKG_ATTESTATION_V1"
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
	DomainRecoveryKey           Domain = "VKS_RECOVERY_KEY_V1"
	DomainRecoveryKeySet        Domain = "VKS_RECOVERY_KEY_SET_V1"
	DomainShareBackup           Domain = "VKS_SHARE_BACKUP_V1"
	// DomainShareBackupHash names a share backup by its hash. It differs
	// from DomainShareBackup so that a backup's hash is never the digest its
	// signature stands over.
	DomainShareBackupHash   Domain = "VKS_SHARE_BACKUP_HASH_V1"
	DomainShareBackupLabel  Domain = "VKS_SHARE_BACKUP_LABEL_V1"
	DomainBackupAttestation Domain = "VKS_BACKUP_ATTESTATION_V1"
	// DomainRestorePartEnvelope is the domain of the sender signature of
	// an envelope that carries a restore part, and the first field of its
	// HPKE info. It differs from DomainRelayEnvelope so that a restore part
	// never opens as a round message and a round message never opens as a
	// restore part.
	DomainRestorePartEnvelope     Domain = "VKS_RESTORE_PART_ENVELOPE_V1"
	DomainShareRestorePart        Domain = "VKS_SHARE_RESTORE_PART_V1"
	DomainShareRestoreAttestation Domain = "VKS_SHARE_RESTORE_ATTESTATION_V1"
)

// Domains lists every registered separator. Adding or changing one changes
// the signing vocabulary and requires protocol review.
func Domains() []Domain {
	return []Domain{
		DomainVaultManifest,
		DomainVaultAcceptance,
		DomainAccountManifest,
		DomainDKGAttestation,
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
		DomainRecoveryKey,
		DomainRecoveryKeySet,
		DomainShareBackup,
		DomainShareBackupHash,
		DomainShareBackupLabel,
		DomainBackupAttestation,
		DomainRestorePartEnvelope,
		DomainShareRestorePart,
		DomainShareRestoreAttestation,
	}
}
