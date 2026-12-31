package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// CertificateRepo persists the node's certificates of its accounts, one row
// per account and key epoch: the node's acceptance, the final file and the
// node's stored statement. A row is never deleted or moved to another
// account, key epoch, vault or certificate; the file and the stored
// statement are set once, on a row that holds neither. Every writer holds
// the account's vault row (VaultRepo.GetLockByVaultID), and nothing is
// stored under a joining vault.
type CertificateRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewCertificateRepo(handle Handle) *CertificateRepo {
	return &CertificateRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Get reads the row of the account at the key epoch; false when the node
// stores none there.
func (r *CertificateRepo) Get(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.CertificateRow, bool, error) {
	row, found, err := lookup(r.sql.AccountCertificateFind(ctx, r.Client(ctx), sqlc.AccountCertificateFindParams{
		AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
	}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account certificate")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.Certificate(row), true, nil
}

// ByHash reads the row of the certificate hash; false when the node stores
// none of it.
func (r *CertificateRepo) ByHash(ctx context.Context, hash string) (*account.CertificateRow, bool, error) {
	row, found, err := lookup(r.sql.AccountCertificateFindByHash(ctx, r.Client(ctx), hash))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account certificate by hash")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.Certificate(row), true, nil
}

// GreatestAccepted reads the node's floor of the account: the greatest key
// epoch it signed an acceptance of; false when it signed none.
func (r *CertificateRepo) GreatestAccepted(ctx context.Context, accountID ids.AccountID) (uint64, bool, error) {
	keyEpoch, found, err := lookup(r.sql.AccountCertificateGreatestAccepted(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return 0, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the greatest accepted key epoch")
	}

	if !found {
		return 0, false, nil
	}

	if keyEpoch < 0 {
		return 0, false, werr.Wrapf(errorz.StorageFailure, "stored key epoch %d is out of range", keyEpoch)
	}

	return uint64(keyEpoch), true, nil
}

// LatestFinal reads the final certificate of the account at its greatest key
// epoch; false when the node holds no final of the account.
func (r *CertificateRepo) LatestFinal(
	ctx context.Context,
	accountID ids.AccountID,
) (*account.CertificateRow, bool, error) {
	row, found, err := lookup(r.sql.AccountCertificateLatestFinal(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting the latest final certificate")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.Certificate(row), true, nil
}

// PutAcceptance stores the node's acceptance as a new row and reports
// whether it did: false when a row of the account and key epoch or of the
// certificate hash is stored already, or the vault is joining or not stored.
// Each leaves the stored rows as they were.
func (r *CertificateRepo) PutAcceptance(ctx context.Context, row *account.CertificateRow) (bool, error) {
	params, err := r.encoder.CertificateAcceptance(row)
	if err != nil {
		return false, werr.Wrapf(err, "encoding an account acceptance")
	}

	affected, err := r.sql.AccountCertificatePutAcceptance(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing an account acceptance")
	}

	return affected == 1, nil
}

// PutFinal stores a final certificate and reports whether it did: as a new
// row, or as the file and the stored statement on the row of the same
// certificate and vault version that holds no file yet. False when the row
// holds another certificate or a file already, or the vault is joining or
// not stored; each leaves the stored row as it was. A row of the same
// certificate hash under another account or key epoch is refused by the
// table.
func (r *CertificateRepo) PutFinal(ctx context.Context, row *account.CertificateRow) (bool, error) {
	params, err := r.encoder.CertificateFinal(row)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a final account certificate")
	}

	affected, err := r.sql.AccountCertificatePutFinal(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a final account certificate")
	}

	return affected == 1, nil
}
