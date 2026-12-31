package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// refusedWith is the error frame for reason.
func refusedWith(reason transfer.Reason) transfer.Outcome {
	return refusedAs(&transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason})
}

func refusedAs(refusal *transfer.Refusal) transfer.Outcome {
	return transfer.Outcome{KeyAttestation: nil, Refusal: refusal, Mark: nil, Acceptance: nil, Silent: ""}
}

func silentWith(reason transfer.Reason) transfer.Outcome {
	return transfer.Outcome{KeyAttestation: nil, Refusal: nil, Mark: nil, Acceptance: nil, Silent: reason}
}

func signedOf(signed artifact.Signed) transfer.Signed {
	return transfer.Signed{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}
