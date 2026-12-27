package announcementresponder

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// DedupeCapacity is dedupeCapacity, for the external test suite in this
// directory.
//
// The bound is worth measuring against a ceremony that actually ran, and the
// tests that run one live in package signer_test. Aliased rather than
// restated there so a change to the production constant moves the assertion
// with it: an attempt that reaches this ceiling ends permanently and cannot
// be reminted, so a ceiling quietly lowered under a real ceremony's own
// envelope count is an account that dies mid-DKG.
const DedupeCapacity = dedupeCapacity

// TransferFaultLogBudget is transferFaultLogBudget, for the external tests
// that bound the log lines of transfer faults: aliased so the bound a test
// checks moves with the production constant.
const TransferFaultLogBudget = transferFaultLogBudget

// TransferRefusalWords are the signer's own words for reason, for the
// external tests of the frames a refused transfer frame is answered with.
func TransferRefusalWords(reason transfer.Reason) string { return transferRefusals()[reason] }

// ProtocolCodeForTest exposes the production resolver to external tests
// without duplicating its classification table.
func ProtocolCodeForTest(err error) pairing.ErrorCode { return protocolCode(err) }

// LocalCertificateForTest is localCertificate, for the external tests of what
// the certificate checks read from this signer's own storage.
func (w *Worker) LocalCertificateForTest(
	ctx context.Context, existing *account.Account, certificate *artifacts.AccountCertificate,
) (artifact.Local, error) {
	return w.localCertificate(ctx, existing, certificate)
}

// DeadlineUnixMsForTest reads the ONE deadline a live attempt is currently
// bounded by (attempt.go's deadlineUnixMs, under its own lock), for the
// external test suite's Worker.ExtendLease cases.
//
// It exists because the alternative -- waiting on a real Receive to time out
// or not -- races the Go scheduler against whatever else this package's
// other tests are doing at the same moment, and this package also runs real
// native cb-mpc computations on ten-plus OS threads apiece: a wall-clock
// margin generous enough to survive that contention makes the suite slow, and
// one that is not generous enough is an intermittent failure with no defect
// behind it. Reading the exact value ExtendLease computed removes the race
// instead of budgeting around it. The second return is false for an attempt
// this process is not running, which "the deadline is 0" cannot distinguish
// from "the deadline really is zero".
func (r *Relay) DeadlineUnixMsForTest(attemptID ids.AttemptID) (int64, bool) {
	attempt, live := r.attemptFor(attemptID)
	if !live {
		return 0, false
	}

	return attempt.deadline(), true
}

// LineageRequestBudget is lineageRequestBudget, for the external tests of the
// vault plane's memory bound.
const LineageRequestBudget = lineageRequestBudget

// TrackedLineageRequests reports how many vaults the attached session
// remembers having asked about, zero with no session attached.
func (p *VaultPlane) TrackedLineageRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.current == nil {
		return 0
	}

	return len(p.current.asked)
}

// AwaitAttachPass waits until the attach pass of attachment has returned, so
// a test reads what it sent without polling.
func AwaitAttachPass(attachment VaultAttachment) {
	attached, ok := attachment.(*vaultAttachment)
	if !ok {
		panic("not an attachment of the vault plane")
	}

	<-attached.done
}
