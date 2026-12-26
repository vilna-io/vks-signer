package encode

import (
	"slices"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// TransferSelfTestInsert carries the self-test of a try, adopted pending.
func (e *Encoder) TransferSelfTestInsert(selfTest transfer.SelfTest) (sqlc.TransferSelfTestInsertParams, error) {
	keyEpoch, err := e.TransferKeyEpoch(selfTest.KeyEpoch)
	if err != nil {
		return sqlc.TransferSelfTestInsertParams{}, err
	}

	return sqlc.TransferSelfTestInsertParams{
		AttemptID:       selfTest.AttemptID.UUID(),
		AccountID:       selfTest.AccountID.UUID(),
		KeyEpoch:        keyEpoch,
		TryAttemptID:    selfTest.TryAttemptID.UUID(),
		QuorumSignerIds: e.Quorum(selfTest.Quorum),
		RequestBytes:    selfTest.RequestBytes,
		RequestHash:     selfTest.RequestHash,
		ExpiresAt:       pgconv.Timestamptz(selfTest.ExpiresAt),
		ParentExpiresAt: pgconv.Timestamptz(selfTest.ParentExpiresAt),
		CreatedAt:       pgconv.Timestamptz(selfTest.CreatedAt),
	}, nil
}

// Quorum carries a quorum as the sorted array the table keys it by, so one
// set of signers is one key whatever order it was named in.
func (*Encoder) Quorum(quorum []ids.SignerID) []string {
	sorted := slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare)

	values := make([]string, 0, len(sorted))
	for _, signerID := range sorted {
		values = append(values, signerID.UUID().String())
	}

	return values
}

// TransferSelfTestSucceed carries the response of a self-test that ran.
func (*Encoder) TransferSelfTestSucceed(
	attemptID ids.AttemptID, response []byte, responseHash string, endedAt time.Time,
) sqlc.TransferSelfTestSucceedParams {
	return sqlc.TransferSelfTestSucceedParams{
		ResponseBytes: response, ResponseHash: pgconv.Text(responseHash), EndedAt: pgconv.Timestamptz(endedAt),
		AttemptID: attemptID.UUID(),
	}
}

// TransferSelfTestFail carries the terminal state of a self-test that did
// not succeed. A state other than failed, expired and native_state_lost is
// a storage failure: no other state ends a live self-test without a
// response. An empty detail is none.
func (*Encoder) TransferSelfTestFail(
	attemptID ids.AttemptID, state account.AttemptState, code, detail string, endedAt time.Time,
) (sqlc.TransferSelfTestFailParams, error) {
	if !slices.Contains([]account.AttemptState{
		account.AttemptStateFailed, account.AttemptStateExpired, account.AttemptStateNativeStateLost,
	}, state) {
		return sqlc.TransferSelfTestFailParams{}, werr.Wrapf(errorz.StorageFailure,
			"a self-test does not end in state %q without a response", state)
	}

	return sqlc.TransferSelfTestFailParams{
		State: string(state), ErrorCode: pgconv.Text(code),
		ErrorDetail: pgtype.Text{String: detail, Valid: detail != ""}, EndedAt: pgconv.Timestamptz(endedAt),
		AttemptID: attemptID.UUID(),
	}, nil
}
