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
	limitKeyDomain    = "vks-signer:transfer-refused-at-limit:v1"
	keyAttestedDomain = "vks-signer:transfer-key-attested:v1"
	acceptedKeyDomain = "vks-signer:transfer-certificate-accepted:v1"
	switchedKeyDomain = "vks-signer:account-switched:v1"
)

// LimitKey is the key the audit chain records a try refused at the account
// limit under: the account and the target version. A refusal redelivered,
// or repeated under a fresh attempt or at another key epoch, is the same
// fact.
func LimitKey(accountID ids.AccountID, targetHash string) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(limitKeyDomain, accountID, targetHash)

	return sum.key()
}

// KeyAttested is the fact a try's key attestation is recorded under on the
// audit chain: the account, the target version, the seat, the origin, the
// own public share it attests and the base certificate. The attempt, the
// manifest, the key epoch and the signing time are no part of it: the hub
// chooses the first three and the node picks the fourth, so a key over them
// would add an event per try of the same facts.
type KeyAttested struct {
	AccountID           ids.AccountID
	TargetHash          string
	Seat                string
	Origin              artifacts.KeyOrigin
	OwnPublicShare      []byte
	BaseCertificateHash string
}

// KeyAttestedKey is the key the audit chain records fact under.
func KeyAttestedKey(fact KeyAttested) string {
	sum := keyWriter{Hash: sha256.New()}
	sum.facts(keyAttestedDomain, fact.AccountID, fact.TargetHash)
	sum.field([]byte(fact.Seat))
	sum.field([]byte(fact.Origin))
	sum.field(fact.OwnPublicShare)
	sum.field([]byte(fact.BaseCertificateHash))

	return sum.key()
}

// AcceptedKey is the key the audit chain records the node's acceptance of a
// successor's draft under: the account, the certificate accepted and the
// key epoch. The node signs one acceptance per account and key epoch, so a
// redelivered draft, answered from storage, is the same fact; the signing
// time, which the node picks, is no part of it. The key epoch stays in this
// key: account.MaxAcceptancesPerCount bounds the acceptances, and so the
// events, of an account. The certificate's hash takes the place the target
// version's takes in the other keys: it names that version too.
func AcceptedKey(accountID ids.AccountID, keyEpoch uint64, certificateHash string) string {
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], keyEpoch)

	sum := keyWriter{Hash: sha256.New()}
	sum.facts(acceptedKeyDomain, accountID, certificateHash)
	sum.field(epoch[:])

	return sum.key()
}

// SwitchedKey is the key the audit chain records the node's switch of an
// account to a later certificate under: the account, the certificate it
// switched to and that certificate's key epoch. A final certificate
// delivered again, on the control lane or with a backup round, is answered
// from storage and is the same fact. The key epoch stays in this key for
// the reason AcceptedKey keeps it: the node switches only to a certificate
// it accepted, so account.MaxAcceptancesPerCount bounds these events too.
func SwitchedKey(accountID ids.AccountID, keyEpoch uint64, certificateHash string) string {
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], keyEpoch)

	sum := keyWriter{Hash: sha256.New()}
	sum.facts(switchedKeyDomain, accountID, certificateHash)
	sum.field(epoch[:])

	return sum.key()
}

// keyWriter writes the fields of a key, each behind its length, so that two
// different splits of the same bytes never hash alike.
type keyWriter struct{ hash.Hash }

func (w keyWriter) facts(domain string, accountID ids.AccountID, targetHash string) {
	account := accountID.UUID()

	w.field([]byte(domain))
	w.field(account[:])
	w.field([]byte(targetHash))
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
