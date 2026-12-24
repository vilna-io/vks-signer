package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// Decide commits a manager's accept or reject.
//
// The order is the architecture's and every step of it is load bearing:
//
//  1. the vault is loaded and the decision is settled against it — an unknown,
//     expired or already-decided vault is answered here, before an identity
//     signature is ever spent;
//  2. the proposed artifact is built from that vault and signed OUTSIDE any
//     database transaction. No remote call, no KMS call and no signature
//     computation happens inside Manager.Do;
//  3. ONE short transaction locks the row, settles again against what the lock
//     found, revalidates the axes the signature stands over, and stores the
//     decision, its time, its exact bytes, the new state, the MANAGER source
//     and the audit event together.
//
// If the row moved between (1) and (3) the signature produced in (2) is
// discarded unused: what comes back is the stored decision or the same stable
// conflict, never a second artifact written over the first.
//
// Success means committed locally. It says nothing about any other party —
// nothing in this path talks to a Hub at all; the artifact is stored so the
// manager's own surface and any later resend read one committed fact.

// DecideAuthenticated revalidates the session before settlement and before the final write.
func (s *Service) DecideAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	dto DecideDTO,
) (DecideResp, error) {
	// Before the vault is even read: an unknown verdict compared against a
	// stored one would read as "different", and a manager's typo would come
	// back as a conflict on a decision nobody made.
	decision, err := s.domainMapper.ToDecision(dto)
	if err != nil {
		return DecideResp{}, werr.Wrapf(err, "reading the manager's verdict")
	}

	effects, err := effectsOf(decision)
	if err != nil {
		return DecideResp{}, err
	}

	signedAt := decisionInstant(s.now())
	vaultID := ids.VaultID(dto.VaultID)

	current, settled, err := s.readAuthenticated(ctx, principal, vaultID, decision, signedAt)
	if err != nil {
		return DecideResp{}, err
	}

	if settled {
		return s.decidedInvitation(ctx, vaultID)
	}

	proposed := newProposedDecision(current, decision, signedAt)

	signedBytes, err := s.sign(ctx, proposed, effects.verdict)
	if err != nil {
		return DecideResp{}, err
	}

	stored := storedAcceptance(proposed, signedBytes)

	updated, decided, err := s.commitAndRead(ctx, principal, proposed, effects, stored)
	if err != nil {
		return DecideResp{}, werr.Wrapf(err, "recording the vault decision")
	}

	// A use case that answered neither a projection nor a refusal is a bug in
	// this process, not a client error: commit's own contract is to return a
	// vault whenever it returns a nil error, and a transport boundary trusting
	// that without a check is exactly the nil dereference this line prevents.
	if updated == nil {
		return DecideResp{}, werr.Wrapf(
			errorz.BackendFailure,
			"the vault decision produced neither a projection nor a refusal",
		)
	}

	return DecideResp{Item: decided}, nil
}

// commitAndRead commits a decision and reads the invitation it answers with
// in the same transaction: a read that fails takes the decision down with it,
// so a decision is never committed beside an answer that failed.
func (s *Service) commitAndRead(
	ctx context.Context, principal auth.Principal, proposed proposedDecision, effects decisionEffects,
	stored *vault.StoredAcceptance,
) (*vault.Vault, view.InvitationView, error) {
	var (
		updated *vault.Vault
		decided view.InvitationView
	)

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		actor, authErr := s.authorize(ctx, principal)
		if authErr != nil {
			return authErr
		}

		var err error

		updated, err = s.commit(ctx, proposed, effects, stored, actor)
		if err != nil || updated == nil {
			return err
		}

		decided, err = s.lookupInvitation(ctx, ids.InvitationID(updated.VaultID), null.From(vault.InvitationKindVault),
			newInvitationReader(s, null.Null[ids.SignerID]{}))

		return err
	})
	if err != nil {
		return nil, view.InvitationView{}, werr.Wrapf(err, "committing the decision with its answer")
	}

	return updated, decided, nil
}

// decidedInvitation answers a decision that was committed before this call,
// the stored one, with its invitation as the managers' list shows it. Nothing
// was written by this call, so a read that fails leaves nothing behind, and
// asking again returns the same stored decision.
func (s *Service) decidedInvitation(ctx context.Context, vaultID ids.VaultID) (DecideResp, error) {
	decided, err := s.readInvitation(ctx, ids.InvitationID(vaultID), null.From(vault.InvitationKindVault),
		null.Null[ids.SignerID]{})
	if err != nil {
		return DecideResp{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "reading the decided invitation")
	}

	return decided, nil
}

// settle answers every situation in which no new decision is written.
//
// It returns (value, true, nil) when the answer is the stored decision,
// (nil, false, err) when it is a refusal, and (nil, false, nil) when the caller
// should go on and decide; present says whether the row exists at all.
// It runs twice per decision — once on the unlocked read, once on the locked
// row — because those are two different questions: the first avoids spending a
// signature, the second is the authoritative one.
//
// The order of the cases is the contract. A committed decision is answered
// BEFORE the expiry check, so a decision stays readable as itself after its
// window closes: the artifact a resend puts on the wire is the one that was
// committed, and a refusal here would make that resend impossible.
//
// The refusals are errorz-only: the vault domain declares no sentinel errors of
// its own (unlike the invitation domain it replaced), so the code IS the
// contract and no second, weaker equality rides beside it.
func settle(
	value *vault.Vault,
	present bool,
	decision vault.Decision,
	now time.Time,
) (*vault.Vault, bool, error) {
	switch {
	case !present:
		return nil, false, werr.Wrapf(errorz.VaultNotFound, "this signer has no vault with that identifier")

	case value.Acceptance != nil && verdictOf(value.State) == decision:
		return value.Clone(), true, nil

	case value.Acceptance != nil:
		return nil, false, werr.Wrapf(
			errorz.VaultDecisionConflict,
			"this vault already carries a different manager decision",
		)

	case value.State.Expired(), !now.Before(value.ExpiresAt):
		return nil, false, werr.Wrapf(errorz.VaultExpired, "this vault's window has closed")

	case !value.State.AwaitingDecision():
		return nil, false, werr.Wrapf(errorz.VaultNotInvited, "this vault is not pending a manager decision")

	default:
		// false is this function's "there is nothing to answer, go on and
		// decide" signal, and it is the one the two callers already branch on.
		// A sentinel error instead would put an error on the happy path that
		// both of them would have to unwrap and discard.
		return nil, false, nil
	}
}

// verdictOf maps a decided state back to the verdict that produced it. It is
// the settle path's idempotency test: same verdict answered with the stored
// row, a different one with a conflict.
//
// It is only ever called on a row that carries a stored acceptance, and the
// schema's lifecycle shape check pairs a decided state with exactly that — so
// the default branch answers a row the database cannot produce today, and the
// fall-through is "not the verdict asked about" rather than anything a caller
// could mistake for the verdict itself.
func verdictOf(state vault.State) vault.Decision {
	if state.Accepted() {
		return vault.DecisionAccepted
	}

	return vault.DecisionRejected
}

// commit writes the business decision inside its caller's transaction.
// Authenticated callers already hold settings, ordered users and session locks.
//
// Lock ordering, and it is a rule rather than an accident: this transaction
// takes the vault's own row lock then the audit chain's advisory lock
// second, inside Append. The pairing use case takes the pairing lock before
// the audit lock for the same reason, and a decision never takes the pairing
// lock at all — so no two transactions here can hold the same two locks in
// opposite orders.
func (s *Service) commit(
	ctx context.Context,
	proposed proposedDecision,
	effects decisionEffects,
	stored *vault.StoredAcceptance,
	actor audit.Actor,
) (*vault.Vault, error) {
	locked, present, err := s.lockDecidable(ctx, proposed.VaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "locking the vault")
	}

	// The clock is read AGAIN, here, under the lock, and it is not the instant
	// the artifact was signed at.
	//
	// Producing a signature takes an unbounded amount of wall time — a
	// custodian that has to unseal a key, a machine that swaps — so a vault
	// whose window was open when signing STARTED can be long closed by the
	// time this transaction opens. Settling against the earlier reading would
	// let a decision commit arbitrarily far past its own deadline, and the
	// manager would be told a decision was committed that its own window had
	// already forbidden.
	now := decisionInstant(s.now())

	// The row may also have moved since the read the signature was produced
	// from. Settling again against the locked row is what discards that
	// signature unused instead of writing it over somebody else's committed
	// decision.
	settled, isSettled, err := settle(locked, present, proposed.Decision, now)
	if err != nil || isSettled {
		return settled, err
	}

	if !sameVaultAxes(locked, proposed) {
		return nil, werr.Wrapf(
			errorz.VaultImmutableMismatch,
			"this vault's axes are not the ones the decision was signed over",
		)
	}

	// The settle above guaranteed the vault was still awaiting a decision, so
	// the command cannot refuse here; effectsOf validated the verdict before
	// anything was signed.
	decideErr := effects.decide(locked, stored, proposed.DecidedAt)
	if decideErr != nil {
		return nil, werr.Wrapf(decideErr, "the vault refuses the decision")
	}

	affected, err := s.repo.UpdateDecision(ctx, locked)
	if err != nil {
		return nil, werr.Wrapf(err, "updating the vault decision")
	}

	if affected != 1 {
		return nil, werr.Wrapf(errorz.StorageFailure, "the vault decision updated an unexpected number of rows")
	}

	// Same transaction, by contract: an audit append that fails rolls the whole
	// decision back. The event names the artifact by
	// hash — the chain records that a decision happened, never what was in it.
	// proposed.DecidedAt, not now: the chain records the decision that
	// was signed, at the instant its artifact says it was made.
	_, err = s.auditor.AppendWithActor(
		ctx,
		audit.VaultSubject(locked.VaultID),
		effects.auditEvent,
		stored.ArtifactHash,
		proposed.DecidedAt,
		actor,
	)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the vault decision audit event")
	}

	// Return the committed aggregate. decisionInstant and the storage scan
	// location keep this projection identical to a later database read.
	return locked.Clone(), nil
}

// sign builds the typed core artifact and has its canonical body signed.
//
// What is returned is the pair container: canonical bytes plus the signature
// over them. VaultAcceptance.Canonical excludes IdentitySignature by
// construction, so canonical bytes alone could not be resent without
// re-signing, which the architecture forbids.
func (s *Service) sign(
	ctx context.Context,
	proposed proposedDecision,
	verdict artifacts.Decision,
) ([]byte, error) {
	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer identity for the vault decision")
	}

	acceptance := artifacts.VaultAcceptance{
		Version:           artifacts.VaultAcceptanceVersion,
		VaultHash:         proposed.VaultHash,
		SignerID:          metadata.SignerID.UUID(),
		Decision:          verdict,
		DecidedAtUnixMs:   proposed.DecidedAt.UnixMilli(),
		IdentitySignature: nil,
	}

	canonicalBytes := acceptance.Canonical()

	signature, err := s.identity.SignVaultDecisionCanonical(
		ctx, domainsigner.VaultDecisionCanonical(canonicalBytes))
	if err != nil {
		return nil, werr.Wrapf(err, "signing the vault decision")
	}

	// A container is non-empty whatever it holds, so the schema's own length
	// check would accept a pair with no signature in it. The refusal belongs
	// here, where the missing half is still visible as one.
	if len(signature) == 0 {
		return nil, werr.Wrapf(
			errorz.BackendFailure,
			"the identity custodian returned no signature for the vault decision",
		)
	}

	return artifact.Signed{Canonical: canonicalBytes, IdentitySignature: signature}.Encode(), nil
}

// decisionInstant is the one representation a decision time may have: UTC,
// truncated to a whole millisecond.
//
// Truncation is not tidiness. The signed artifact carries DecidedAtUnixMs, the
// column carries microseconds, and the clock carries nanoseconds — so an
// untruncated instant is stored as one value, signed as a second and returned
// as a third, and the three disagree for the life of the row. Truncating to
// the coarsest of them makes all three the same instant.
//
// UTC for the same reason: the column is a timestamptz read back in the
// process's own location, and a decision that renders as "12:00:00Z" once and
// "15:00:00+03:00" later is one decision shown two ways.
//
// Each decision service owns its own copy of these three lines because the two
// packages may not import one another (the architecture forbids app -> app).
func decisionInstant(now time.Time) time.Time {
	return now.UTC().Truncate(time.Millisecond)
}

// proposedDecision is the local shape the artifact is built from and the
// commit re-checks. It carries exactly the two axes the signature stands over
// — which vault, by both its id and its hash — plus the verdict and instant
// being signed.
type proposedDecision struct {
	VaultID   ids.VaultID
	VaultHash string
	Decision  vault.Decision
	DecidedAt time.Time
}

func newProposedDecision(value *vault.Vault, decision vault.Decision, now time.Time) proposedDecision {
	return proposedDecision{
		VaultID:   value.VaultID,
		VaultHash: value.VaultHash,
		Decision:  decision,
		DecidedAt: now,
	}
}

func storedAcceptance(proposed proposedDecision, signedBytes []byte) *vault.StoredAcceptance {
	return &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: signedBytes,
		ArtifactHash:  artifact.Hash(signedBytes),
		DecidedAt:     proposed.DecidedAt,
	}
}

func sameVaultAxes(value *vault.Vault, proposed proposedDecision) bool {
	return value.VaultID == proposed.VaultID && value.VaultHash == proposed.VaultHash
}

// decisionEffects is everything a verdict means: the domain command it
// commits through, the artifact verdict signed into the acceptance, and the
// audit event that records it.
type decisionEffects struct {
	decide     func(*vault.Vault, *vault.StoredAcceptance, time.Time) error
	verdict    artifacts.Decision
	auditEvent audit.EventType
}

// effectsOf resolves all three together, once, and refuses by default.
//
// One switch rather than three is the point. Three would each have their own
// default, and the cheapest wrong default — falling through to the accept
// branch — would record a rejection under VAULT_ACCEPTED while storing an
// accepted artifact for a manager who pressed reject. A verdict this package
// does not know stops here instead.
func effectsOf(decision vault.Decision) (decisionEffects, error) {
	switch decision {
	case vault.DecisionAccepted:
		return decisionEffects{
			decide:     (*vault.Vault).Accept,
			verdict:    artifacts.DecisionAccepted,
			auditEvent: audit.EventTypeVaultAccepted,
		}, nil
	case vault.DecisionRejected:
		return decisionEffects{
			decide:     (*vault.Vault).Reject,
			verdict:    artifacts.DecisionRejected,
			auditEvent: audit.EventTypeVaultRejected,
		}, nil
	default:
		return decisionEffects{}, werr.Wrapf(
			errorz.VaultDecisionInvalid,
			"a vault decision is either an acceptance or a rejection",
		)
	}
}

// lockDecidable locks the vault a manager decision is about, the one read
// both halves of a decision go through. A vault this signer is only joining
// through a later version is no vault of its own: it reads as absent, so the
// answer for its id is the answer for an id this signer never saw.
func (s *Service) lockDecidable(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	value, present, err := s.repo.GetLockByVaultID(ctx, vaultID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "locking the vault")
	}

	if !present || value.State == vault.StateJoining {
		return nil, false, nil
	}

	return value, true, nil
}

// readAuthenticated authorizes and settles under one short transaction before signing.
func (s *Service) readAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	vaultID ids.VaultID,
	decision vault.Decision,
	signedAt time.Time,
) (*vault.Vault, bool, error) {
	var current, settled *vault.Vault

	var present, isSettled bool

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authErr := s.authorize(ctx, principal)
		if authErr != nil {
			return authErr
		}
		var readErr error
		current, present, readErr = s.lockDecidable(ctx, vaultID)
		if readErr != nil {
			return werr.Wrapf(readErr, "reading decision under authorization")
		}
		settled, isSettled, readErr = settle(current, present, decision, signedAt)

		return readErr
	})
	if err != nil {
		return nil, false, werr.Wrapf(err, "settling authorized decision")
	}

	if isSettled {
		return settled, true, nil
	}

	return current, false, nil
}
