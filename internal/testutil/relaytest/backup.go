package relaytest

import (
	"time"

	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The backup frames a Hub sends, rendered onto the wire from the product's
// own shape. Like HubHelloFrame, they exist because the production adapter
// only decodes this direction. Each renders the fields its class carries and
// nothing else, exactly as given: whether they verify is the signer's to
// decide.

// BackupRoundStartFrame renders the start of a round: the account, the round,
// the vault version's hash, the recovery key announcements, the account
// certificate when frame carries one, and the round's deadline.
func BackupRoundStartFrame(frame pairing.BackupFrame, deadline time.Time) *relayv1.HubFrame {
	accountID, roundID := frame.AccountID.UUID(), frame.RoundID.UUID()

	keys := make([]*relayv1.RecoveryKeyAnnouncement, 0, len(frame.RecoveryKeys))
	for _, key := range frame.RecoveryKeys {
		keys = append(keys, relayv1.RecoveryKeyAnnouncement_builder{
			Canonical: key.Canonical, IdentitySignature: key.IdentitySignature,
		}.Build())
	}

	wire := &relayv1.HubFrame{}
	wire.SetBackupRoundStart(relayv1.BackupRoundStart_builder{
		AccountId:           accountID[:],
		RoundId:             roundID[:],
		VaultHash:           []byte(frame.VaultHash),
		RecoveryKeys:        keys,
		AccountCertificate:  certificateOf(frame.Certificate),
		RoundDeadlineUnixMs: new(deadline.UnixMilli()),
	}.Build())

	return wire
}

// ShareBackupsFrame renders the copies of a round the Hub relays.
func ShareBackupsFrame(frame pairing.BackupFrame) *relayv1.HubFrame {
	accountID, roundID := frame.AccountID.UUID(), frame.RoundID.UUID()

	copies := make([]*relayv1.ShareBackup, 0, len(frame.Backups))
	for _, copied := range frame.Backups {
		copies = append(copies, relayv1.ShareBackup_builder{
			Canonical: copied.Canonical, IdentitySignature: copied.IdentitySignature,
		}.Build())
	}

	wire := &relayv1.HubFrame{}
	wire.SetShareBackups(relayv1.ShareBackups_builder{
		AccountId: accountID[:], RoundId: roundID[:], VaultHash: []byte(frame.VaultHash), Backups: copies,
	}.Build())

	return wire
}

// BackupRoundResultFrame renders the result of a round: the vault, account
// and round it names, the two hashes it routes by, and the holders'
// attestations, each with the identity key the Hub says signed it.
func BackupRoundResultFrame(frame pairing.BackupFrame) *relayv1.HubFrame {
	vaultID, accountID, roundID := frame.VaultID.UUID(), frame.AccountID.UUID(), frame.RoundID.UUID()

	attestations := make([]*relayv1.SignedBackupAttestation, 0, len(frame.Attestations))
	for _, attestation := range frame.Attestations {
		attestations = append(attestations, relayv1.SignedBackupAttestation_builder{
			Canonical:         attestation.Canonical,
			IdentitySignature: attestation.IdentitySignature,
			IdentityPublicKey: attestation.IdentityPublicKey,
		}.Build())
	}

	wire := &relayv1.HubFrame{}
	wire.SetBackupRoundResult(relayv1.BackupRoundResult_builder{
		VaultId: vaultID[:], AccountId: accountID[:], RoundId: roundID[:],
		VaultHash: []byte(frame.VaultHash), KeySetHash: []byte(frame.KeySetHash), Attestations: attestations,
	}.Build())

	return wire
}

// certificateOf renders an account certificate with its acceptances, or
// nothing when certificate is nil.
func certificateOf(certificate *pairing.CertificateFrame) *relayv1.AccountCertificate {
	if certificate == nil {
		return nil
	}

	acceptances := make([]*relayv1.CertificateAcceptance, 0, len(certificate.Acceptances))
	for _, acceptance := range certificate.Acceptances {
		acceptances = append(acceptances, relayv1.CertificateAcceptance_builder{
			Canonical: acceptance.Canonical, IdentitySignature: acceptance.IdentitySignature,
		}.Build())
	}

	return relayv1.AccountCertificate_builder{
		CertificateCanonical: certificate.Canonical, Acceptances: acceptances,
	}.Build()
}
