package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Manager           = (*postgres.Manager)(nil)
	_ VaultLocker       = (*postgres.VaultRepo)(nil)
	_ Versions          = (*postgres.VaultVersionRepo)(nil)
	_ AccountReader     = (*postgres.AccountRepo)(nil)
	_ Materials         = (*postgres.MaterialRepo)(nil)
	_ Certificates      = (*postgres.CertificateRepo)(nil)
	_ Acceptances       = (*postgres.AcceptanceRepo)(nil)
	_ Settings          = (*postgres.SettingsRepo)(nil)
	_ TryStore          = (*postgres.TransferRepo)(nil)
	_ OwnShares         = (*postgres.OwnShareRepo)(nil)
	_ RestoreStore      = (*postgres.TransferRepo)(nil)
	_ HistoryStore      = (*postgres.HistoryRepo)(nil)
	_ SelfTestStore     = (*postgres.SelfTestRepo)(nil)
	_ SelfTestLifecycle = (*postgres.SelfTestRepo)(nil)
	_ CeremonyLookup    = (*postgres.CeremonyAttemptRepo)(nil)
	_ CopyStore         = (*postgres.BackupRepo)(nil)
	_ KeyStore          = (*postgres.RecoveryKeyRepo)(nil)
	_ Auditor           = (*auditservice.Chain)(nil)
	_ AuditLookup       = (*postgres.AuditEventRepo)(nil)
	_ Signer            = (*keyprotector.SignerCustodian)(nil)
	_ AccountSwitcher   = (*postgres.AccountRepo)(nil)
	_ EpochWriter       = (*postgres.EpochRepo)(nil)
	_ MaterialWriter    = (*postgres.MaterialRepo)(nil)
	_ CertificateWriter = (*postgres.CertificateRepo)(nil)
	_ TransactionCloser = (*postgres.TransactionRepo)(nil)
	_ HistoryRecorder   = (*Histories)(nil)
)
