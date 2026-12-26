package artifacts

import (
	"bytes"
	"fmt"

	"github.com/vilna-io/vks-core/chain"
)

// VerifySuccessor checks next against the predecessor certificate it names. It runs
// Verify on both, never stops at the first failure and never panics.
//
// Verify proves that one certificate holds together; it cannot tell whether a
// later certificate really continues an earlier one, because a certificate
// names its predecessor by hash only. VerifySuccessor is that comparison, so a
// verifier holding both files can follow one account key through a change of
// holders. Its seven checks, in order:
//
//   - "both certificates verify": prev and next each pass Verify under set,
//     and next is layout 2, the only layout that can continue a key;
//   - "successor names its predecessor": next's previous certificate hash is
//     prev's hash;
//   - "account, key and address are unchanged": the same account id, public
//     key, address, address format and protocol block;
//   - "key epoch increases": next's key epoch is greater than prev's;
//   - "predecessor lineage is a proper prefix": prev's vault lineage is
//     shorter than next's and every one of its versions is, by hash, the
//     version at the same depth of next's lineage. A layout-1 predecessor's
//     lineage is its own vault version alone. Two lineages that agree up to a
//     version and then diverge are siblings, and each can be valid on its own:
//     only this check refuses a successor from a sibling history, and it
//     also refuses a successor at the predecessor's own version;
//   - "origins match holder changes": for every seat of next's vault version,
//     the key attestation of that seat is by its holder, and is carried when
//     the holder is prev's holder of the seat (the same signer id and key
//     fingerprints) and restored otherwise;
//   - "own public shares are unchanged": when prev is layout 2, every seat's
//     own public share in next equals the one prev's key attestation of that
//     seat records. A layout-1 predecessor records no own public shares, so
//     there is nothing to compare and the check passes.
//
// An own public share is each holder's own signed claim about its share.
// This function checks only that a seat's share stays the same between the
// two certificates; it cannot tell whether a claimed share is the one the
// holder actually holds.
//
// Two different successors of one predecessor, on sibling vault versions of
// the same depth, can each pass against it. Choosing between them is the
// caller's job.
//
// Each check is evaluated on its own, whatever the others found. A nil
// certificate fails every check. A nil key attestation fails "both
// certificates verify", since Verify refuses it; the origin and own-share
// checks skip it, and fail only for a seat left with no key attestation.
func VerifySuccessor(prev, next *AccountCertificate, set chain.Set) VerifyResult {
	return VerifyResult{Checks: append([]Check{
		checkBothCertificatesVerify(prev, next, set),
	}, successorRelationChecks(prev, next)...)}
}

// VerifySuccessorDraft checks a successor that does not carry its acceptances
// yet against the predecessor certificate it names. A holder runs it before it
// signs its acceptance of next, and whoever assembles next runs it before
// asking for one.
//
// VerifySuccessor cannot do this: its first check runs Verify on next, which
// requires every holder's acceptance. VerifySuccessorDraft replaces that
// check with two and runs the six relation checks of VerifySuccessor
// unchanged, in the same order, so a draft and the final certificate are held
// to the same relation with the predecessor. Its eight checks:
//
//   - "predecessor verifies": prev passes Verify under set. The predecessor
//     is a final certificate, never a draft;
//   - "successor verifies as a draft": next passes VerifyDraft under set and
//     is layout 2, the only layout that can continue a key;
//   - the six checks VerifySuccessor lists after its first, under the same
//     names.
//
// VerifySuccessorDraft does not read next's acceptances: next passes with
// none, with some and with all of them, valid or not. Passing therefore says
// nothing about whether next is final. Check a certificate that is to
// replace its predecessor with VerifySuccessor.
//
// What VerifySuccessor says about own public shares and about sibling
// successors holds here as well. Like VerifySuccessor, it evaluates each
// check on its own, fails every check for a nil certificate and never
// panics. A nil key attestation fails "predecessor verifies" or "successor
// verifies as a draft", whichever certificate carries it; the origin and
// own-share checks treat it as they do in VerifySuccessor.
func VerifySuccessorDraft(prev, next *AccountCertificate, set chain.Set) VerifyResult {
	return VerifyResult{Checks: append([]Check{
		checkPredecessorVerifies(prev, next, set),
		checkSuccessorVerifiesAsDraft(prev, next, set),
	}, successorRelationChecks(prev, next)...)}
}

// successorRelationChecks is the comparison of a successor with its
// predecessor that a draft and a final certificate share. It reads no
// acceptance of either certificate.
func successorRelationChecks(prev, next *AccountCertificate) []Check {
	return []Check{
		checkSuccessorNamesPredecessor(prev, next),
		checkAccountKeyAndAddressUnchanged(prev, next),
		checkKeyEpochIncreases(prev, next),
		checkPredecessorLineageIsProperPrefix(prev, next),
		checkOriginsMatchHolderChanges(prev, next),
		checkOwnPublicSharesUnchanged(prev, next),
	}
}

// missingCertificate is the detail of every successor check when prev or
// next is nil; "" when both are present.
func missingCertificate(prev, next *AccountCertificate) string {
	switch {
	case prev == nil && next == nil:
		return "both certificates are missing"
	case prev == nil:
		return "the predecessor certificate is missing"
	case next == nil:
		return "the successor certificate is missing"
	}

	return ""
}

func checkBothCertificatesVerify(prev, next *AccountCertificate, set chain.Set) Check {
	const name = "both certificates verify"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if detail := predecessorFailure(prev.Verify(set)); detail != "" {
		return Check{name, false, detail}
	}

	if detail := successorFailure(next, next.Verify(set)); detail != "" {
		return Check{name, false, detail}
	}

	return Check{name, true, ""}
}

func checkPredecessorVerifies(prev, next *AccountCertificate, set chain.Set) Check {
	const name = "predecessor verifies"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if detail := predecessorFailure(prev.Verify(set)); detail != "" {
		return Check{name, false, detail}
	}

	return Check{name, true, ""}
}

func checkSuccessorVerifiesAsDraft(prev, next *AccountCertificate, set chain.Set) Check {
	const name = "successor verifies as a draft"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if detail := successorFailure(next, next.VerifyDraft(set)); detail != "" {
		return Check{name, false, detail}
	}

	return Check{name, true, ""}
}

// predecessorFailure is the detail of the first check the predecessor's own
// verification failed; "" when it passed.
func predecessorFailure(verified VerifyResult) string {
	if failure, failed := verified.FirstFailure(); failed {
		return fmt.Sprintf("the predecessor fails %q: %s", failure.Name, failure.Detail)
	}

	return ""
}

// successorFailure is the detail of the first check next's own verification
// failed, or of its layout when that cannot continue a key; "" when verified
// passed and next is layout 2. verified is the result of Verify for a final
// certificate and of VerifyDraft for a draft.
func successorFailure(next *AccountCertificate, verified VerifyResult) string {
	if failure, failed := verified.FirstFailure(); failed {
		return fmt.Sprintf("the successor fails %q: %s", failure.Name, failure.Detail)
	}

	if next.Version != AccountCertificateVersion2 {
		return fmt.Sprintf(
			"the successor is layout %d, only layout %d continues a key", next.Version, AccountCertificateVersion2)
	}

	return ""
}

func checkSuccessorNamesPredecessor(prev, next *AccountCertificate) Check {
	const name = "successor names its predecessor"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if prevHash := prev.Hash(); next.PreviousCertificateHash != prevHash {
		return Check{name, false, fmt.Sprintf(
			"the successor continues certificate %q, the predecessor is %s", next.PreviousCertificateHash, prevHash)}
	}

	return Check{name, true, ""}
}

func checkAccountKeyAndAddressUnchanged(prev, next *AccountCertificate) Check {
	const name = "account, key and address are unchanged"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	nextProtocol := encodeProtocolBlock(next.AccountManifest.Protocol)
	prevProtocol := encodeProtocolBlock(prev.AccountManifest.Protocol)

	var detail string

	switch {
	case next.AccountID != prev.AccountID:
		detail = fmt.Sprintf("the successor certifies account %s, the predecessor %s", next.AccountID, prev.AccountID)
	case !bytes.Equal(next.PublicKey, prev.PublicKey):
		detail = "the successor's public key is not the predecessor's"
	case next.Address != prev.Address:
		detail = fmt.Sprintf("the successor's address is %s, the predecessor's %s", next.Address, prev.Address)
	case next.AccountManifest.AddressFormat != prev.AccountManifest.AddressFormat:
		detail = fmt.Sprintf("the successor's address format is %q, the predecessor's %q",
			next.AccountManifest.AddressFormat, prev.AccountManifest.AddressFormat)
	case !bytes.Equal(nextProtocol, prevProtocol):
		detail = "the successor's protocol block is not the predecessor's"
	default:
		return Check{name, true, ""}
	}

	return Check{name, false, detail}
}

func checkKeyEpochIncreases(prev, next *AccountCertificate) Check {
	const name = "key epoch increases"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if next.KeyEpoch <= prev.KeyEpoch {
		return Check{name, false, fmt.Sprintf(
			"the successor is at key epoch %d, not after the predecessor's %d", next.KeyEpoch, prev.KeyEpoch)}
	}

	return Check{name, true, ""}
}

// predecessorLineage is the lineage a certificate's successor must extend:
// in layout 2 its own, otherwise the certificate's vault version alone.
func predecessorLineage(c *AccountCertificate) []LineageEntry {
	if c.Version == AccountCertificateVersion2 {
		return c.Lineage
	}

	return []LineageEntry{{Manifest: c.VaultManifest, Acceptances: nil}}
}

func checkPredecessorLineageIsProperPrefix(prev, next *AccountCertificate) Check {
	const name = "predecessor lineage is a proper prefix"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	before := predecessorLineage(prev)
	if len(before) == 0 {
		return Check{name, false, "the predecessor has no lineage"}
	}

	if len(before) >= len(next.Lineage) {
		return Check{name, false, fmt.Sprintf(
			"the successor's lineage has %d versions, it must extend the predecessor's %d",
			len(next.Lineage), len(before))}
	}

	for i, entry := range before {
		if got, want := next.Lineage[i].Manifest.Hash(), entry.Manifest.Hash(); got != want {
			return Check{name, false, fmt.Sprintf(
				"at depth %d the successor's lineage has version %s, the predecessor's %s", i, got, want)}
		}
	}

	return Check{name, true, ""}
}

// keyAttestationOfSeat returns the first non-nil key attestation of c that
// names seat.
func keyAttestationOfSeat(c *AccountCertificate, seat string) (*KeyAttestation, bool) {
	for _, a := range c.KeyAttestations {
		if a != nil && a.Seat == seat {
			return a, true
		}
	}

	return nil, false
}

func checkOriginsMatchHolderChanges(prev, next *AccountCertificate) Check {
	const name = "origins match holder changes"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	if len(next.VaultManifest.Participants) == 0 {
		return Check{name, false, "the successor's vault version names no participant"}
	}

	for _, holder := range next.VaultManifest.Participants {
		if detail := originDetail(prev, next, holder); detail != "" {
			return Check{name, false, detail}
		}
	}

	return Check{name, true, ""}
}

// originDetail checks the origin holder attests in next for its seat.
func originDetail(prev, next *AccountCertificate, holder Participant) string {
	seat, ok := next.VaultManifest.SeatOf(holder.SignerID)
	if !ok {
		return fmt.Sprintf("participant %s holds no seat in the successor's vault version", holder.SignerID)
	}

	attestation, ok := keyAttestationOfSeat(next, seat)
	if !ok {
		return fmt.Sprintf("seat %q has no key attestation in the successor", seat)
	}

	if attestation.SignerID != holder.SignerID {
		return fmt.Sprintf("the key attestation of seat %q is by %s, the seat's holder is %s",
			seat, attestation.SignerID, holder.SignerID)
	}

	want, why := KeyOriginRestored, "changed"
	if held, kept := prev.VaultManifest.HolderOf(seat); kept && sameHolder(held, holder) {
		want, why = KeyOriginCarried, "is unchanged"
	}

	if attestation.Origin != want {
		return fmt.Sprintf("seat %q attests a %q share, want %q: its holder %s since the predecessor",
			seat, attestation.Origin, want, why)
	}

	return ""
}

func checkOwnPublicSharesUnchanged(prev, next *AccountCertificate) Check {
	const name = "own public shares are unchanged"
	if detail := missingCertificate(prev, next); detail != "" {
		return Check{name, false, detail}
	}

	switch prev.Version {
	case AccountCertificateVersion1:
		return Check{name, true, ""}
	case AccountCertificateVersion2:
	default:
		return Check{name, false, fmt.Sprintf("the predecessor's layout %d is not supported", prev.Version)}
	}

	if len(next.VaultManifest.Participants) == 0 {
		return Check{name, false, "the successor's vault version names no participant"}
	}

	for _, holder := range next.VaultManifest.Participants {
		if detail := ownShareDetail(prev, next, holder); detail != "" {
			return Check{name, false, detail}
		}
	}

	return Check{name, true, ""}
}

// ownShareDetail compares the own public share of holder's seat in next
// with the one prev records for that seat.
func ownShareDetail(prev, next *AccountCertificate, holder Participant) string {
	seat, ok := next.VaultManifest.SeatOf(holder.SignerID)
	if !ok {
		return fmt.Sprintf("participant %s holds no seat in the successor's vault version", holder.SignerID)
	}

	now, ok := keyAttestationOfSeat(next, seat)
	if !ok {
		return fmt.Sprintf("seat %q has no key attestation in the successor", seat)
	}

	before, ok := keyAttestationOfSeat(prev, seat)
	if !ok {
		return fmt.Sprintf("seat %q has no key attestation in the predecessor", seat)
	}

	if !bytes.Equal(now.OwnPublicShare, before.OwnPublicShare) {
		return fmt.Sprintf("the own public share of seat %q differs from the predecessor's", seat)
	}

	return ""
}
