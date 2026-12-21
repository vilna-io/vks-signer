package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// HubSupportRepo persists what the worker learned about the paired Hub's
// support for this build: the last announcement and answer, and the latest
// verified policy. The worker's role writes it and the API's role only reads
// it (migration 000024's grants), which is how the API process sees what the
// worker's session heard.
type HubSupportRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewHubSupportRepo(handle Handle) *HubSupportRepo {
	return &HubSupportRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// RecordAnswer stores the announcement and the Hub's answer to it, creating
// the row on the first answer. It replaces every answer column, clearing the
// ones the other kind of answer carries, and leaves the stored policy as it
// was. A value the table cannot hold is stored in a form it can (see
// encode.HubSupportAnswer), so every answer the signer accepted is stored.
// hubID must be the paired Hub's: the row's foreign key refuses any other.
func (r *HubSupportRepo) RecordAnswer(
	ctx context.Context,
	hubID ids.HubID,
	announcement pairing.Announcement,
	answer pairing.SupportAnswer,
) error {
	params, err := r.encoder.HubSupportAnswer(hubID, announcement, answer)
	if err != nil {
		return werr.Wrapf(err, "encoding the Hub's support answer")
	}

	err = r.sql.HubSupportRecordAnswer(ctx, r.Client(ctx), params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording the Hub's support answer")
	}

	return nil
}

// RecordPolicy stores a verified policy when no policy is stored or the new
// one was issued strictly later, and says what it did. The comparison and the
// write are one statement. It writes nothing before RecordAnswer has created
// the row (PolicyRecordUnanswered): the policy is fetched after a handshake
// outcome, which is recorded first.
func (r *HubSupportRepo) RecordPolicy(
	ctx context.Context,
	hubID ids.HubID,
	policy pairing.SupportPolicy,
) (pairing.PolicyRecord, error) {
	row, err := r.sql.HubSupportRecordPolicy(ctx, r.Client(ctx), r.encoder.HubSupportPolicy(hubID, policy))
	if err != nil {
		return "", werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording the Hub's support policy")
	}

	switch {
	case row.Stored:
		return pairing.PolicyRecordStored, nil
	case row.Answered:
		return pairing.PolicyRecordNotNewer, nil
	default:
		return pairing.PolicyRecordUnanswered, nil
	}
}

// Get reports the stored record, or false while the worker has recorded no
// answer from the paired Hub.
func (r *HubSupportRepo) Get(ctx context.Context) (*pairing.HubSupport, bool, error) {
	row, found, err := lookup(r.sql.HubSupportFind(ctx, r.Client(ctx)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting the Hub support record")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.HubSupport(row)
	if err != nil {
		return nil, false, werr.Wrapf(err, "decoding the Hub support record")
	}

	return stored, true, nil
}
