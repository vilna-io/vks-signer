package transferservice

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// The domain strings of the keys the audit chain records a transfer fact
// under, one per event, so that keys of two events never agree.
const (
	partKeyDomain     = "vks-signer:restore-part-issued:v1"
	shareKeyDomain    = "vks-signer:share-restored:v1"
	limitKeyDomain    = "vks-signer:transfer-refused-at-limit:v1"
	keyAttestedDomain = "vks-signer:transfer-key-attested:v1"
	acceptedKeyDomain = "vks-signer:transfer-certificate-accepted:v1"
)

// PartKey is the key the audit chain records a restore part the node issued
// under: the account, the target version, the key epoch, the seat and the
// copy the part was made from. The attempt and the manifest are left out:
// the hub mints both freely, and a key over them would let it add an event
// per try of the same facts.
func PartKey(accountID ids.AccountID, targetHash string, keyEpoch uint64, seat, backupHash string) string {
	return restoreKey(partKeyDomain, accountID, targetHash, keyEpoch, seat, backupHash)
}

// ShareKey is the key the audit chain records a share the node restored
// under, over the same facts as PartKey, for the same reason.
func ShareKey(accountID ids.AccountID, targetHash string, keyEpoch uint64, seat, backupHash string) string {
	return restoreKey(shareKeyDomain, accountID, targetHash, keyEpoch, seat, backupHash)
}

// LimitKey is the key the audit chain records a try refused at the account
// limit under: the account, the target version and the key epoch. A refusal
// redelivered, or repeated under a fresh attempt, is the same fact.
func LimitKey(accountID ids.AccountID, targetHash string, keyEpoch uint64) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(limitKeyDomain, accountID, targetHash, keyEpoch)

	return sum.key()
}

// KeyAttested is the fact a try's key attestation is recorded under on the
// audit chain: the account, the target version, the key epoch, the seat, the
// origin, the own public share it attests and the base certificate. The
// attempt, the manifest and the signing time are no part of it: the hub
// mints the first two freely and the node picks the third, so a key over
// them would add an event per try of the same facts.
type KeyAttested struct {
	AccountID           ids.AccountID
	TargetHash          string
	KeyEpoch            uint64
	Seat                string
	Origin              artifacts.KeyOrigin
	OwnPublicShare      []byte
	BaseCertificateHash string
}

// KeyAttestedKey is the key the audit chain records fact under.
func KeyAttestedKey(fact KeyAttested) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(keyAttestedDomain, fact.AccountID, fact.TargetHash, fact.KeyEpoch)
	sum.field([]byte(fact.Seat))
	sum.field([]byte(fact.Origin))
	sum.field(fact.OwnPublicShare)
	sum.field([]byte(fact.BaseCertificateHash))

	return sum.key()
}

// AcceptedKey is the key the audit chain records the node's acceptance of a
// successor's draft under: the account, the key epoch and the certificate
// accepted. The node signs one acceptance per account and key epoch, so a
// redelivered draft, answered from storage, is the same fact; the signing
// time, which the node picks, is no part of it. The certificate's hash
// takes the place the target version's takes in the other keys: it names
// that version too.
func AcceptedKey(accountID ids.AccountID, keyEpoch uint64, certificateHash string) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(acceptedKeyDomain, accountID, certificateHash, keyEpoch)

	return sum.key()
}

func restoreKey(
	domain string, accountID ids.AccountID, targetHash string, keyEpoch uint64, seat, backupHash string,
) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(domain, accountID, targetHash, keyEpoch)
	sum.field([]byte(seat))
	sum.field([]byte(backupHash))

	return sum.key()
}

// keyWriter writes the fields of a key, each behind its length, so that two
// different splits of the same bytes never hash alike.
type keyWriter struct{ hash.Hash }

func (w keyWriter) facts(domain string, accountID ids.AccountID, targetHash string, keyEpoch uint64) {
	account := accountID.UUID()

	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], keyEpoch)

	w.field([]byte(domain))
	w.field(account[:])
	w.field([]byte(targetHash))
	w.field(epoch[:])
}

func (w keyWriter) field(part []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(part)))
	_, _ = w.Write(length[:])
	_, _ = w.Write(part)
}

// key is the digest in the form the audit chain stores a payload hash in.
func (w keyWriter) key() string {
	return "sha256:" + hex.EncodeToString(w.Sum(nil))
}
