package transferservice_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// The keys the audit chain records a transfer fact under name only facts the
// node holds: two tries of the same facts under different attempts,
// manifests and key epochs give one key, so a hub that opens fresh tries
// adds no event, and every fact the key names changes it.
func TestTheEventKeysNameOnlyFactsTheHubCannotMint(t *testing.T) {
	t.Parallel()

	first := transfer.Try{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), KeyEpoch: 3,
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), ManifestHash: "sha256:" + hexOf("a"),
		TargetHash: "sha256:" + hexOf("b"), OwnSeat: "seat-1",
	}
	second := first
	second.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	second.ManifestHash = "sha256:" + hexOf("c")
	second.KeyEpoch = 4

	backup := "sha256:" + hexOf("d")

	keys := func(try transfer.Try, seat, backupHash string) [3]string {
		return [3]string{
			transferservice.PartKey(try.AccountID, try.TargetHash, seat, backupHash),
			transferservice.ShareKey(try.AccountID, try.TargetHash, seat, backupHash),
			transferservice.LimitKey(try.AccountID, try.TargetHash),
		}
	}

	base := keys(first, first.OwnSeat, backup)
	require.Equal(t, base, keys(second, second.OwnSeat, backup),
		"the attempt, the manifest and the key epoch are not facts of a key")

	shape := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	for _, key := range base {
		require.Regexp(t, shape, key, "a key is a payload hash the audit chain stores")
	}

	require.NotEqual(t, base[0], base[1], "a part and a restored share are recorded under keys of their own")

	otherVersion := first
	otherVersion.TargetHash = "sha256:" + hexOf("e")
	otherAccount := first
	otherAccount.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))

	for name, changed := range map[string][3]string{
		"another version": keys(otherVersion, first.OwnSeat, backup),
		"another account": keys(otherAccount, first.OwnSeat, backup),
	} {
		for index := range base {
			require.NotEqual(t, base[index], changed[index], "%s gives key %d of its own", name, index)
		}
	}

	for name, changed := range map[string][3]string{
		"another seat":   keys(first, "seat-2", backup),
		"another backup": keys(first, first.OwnSeat, "sha256:"+hexOf("f")),
	} {
		require.NotEqual(t, base[0], changed[0], "%s gives a part key of its own", name)
		require.NotEqual(t, base[1], changed[1], "%s gives a share key of its own", name)
		require.Equal(t, base[2], changed[2], "%s is no fact of the limit key", name)
	}
}

// The key a try's key attestation is recorded under names the account, the
// target, the seat, the origin, the own public share and the base, and
// nothing else: the attempt, the manifest, the key epoch and the signing
// time are no field of it, so a fresh try of the same facts adds no event,
// and each of the facts gives a key of its own.
func TestTheKeyAttestedKeyNamesOnlyFactsTheHubCannotMint(t *testing.T) {
	t.Parallel()

	first := transferservice.KeyAttested{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), TargetHash: "sha256:" + hexOf("a"),
		Seat: "seat-1", Origin: artifacts.KeyOriginCarried, OwnPublicShare: []byte{2, 1, 1},
		BaseCertificateHash: "sha256:" + hexOf("b"),
	}
	key := transferservice.KeyAttestedKey

	base := key(first)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, base, "a key is a payload hash the audit chain stores")

	require.NotEqual(t,
		transferservice.ShareKey(first.AccountID, first.TargetHash, first.Seat, first.BaseCertificateHash),
		base, "a key attestation is recorded under a key of its own")

	for name, change := range map[string]func(*transferservice.KeyAttested){
		"another account": func(f *transferservice.KeyAttested) { f.AccountID = ids.AccountID(uuid.Must(uuid.NewV7())) },
		"another target":  func(f *transferservice.KeyAttested) { f.TargetHash = "sha256:" + hexOf("c") },
		"another seat":    func(f *transferservice.KeyAttested) { f.Seat = "seat-2" },
		"another origin":  func(f *transferservice.KeyAttested) { f.Origin = artifacts.KeyOriginRestored },
		"another share":   func(f *transferservice.KeyAttested) { f.OwnPublicShare = []byte{2, 1, 2} },
		"another base":    func(f *transferservice.KeyAttested) { f.BaseCertificateHash = "sha256:" + hexOf("d") },
	} {
		changed := first
		change(&changed)
		require.NotEqual(t, base, key(changed), "%s gives a key of its own", name)
	}
}

// The key the node's acceptance of a successor's draft is recorded under
// names the account, the key epoch and the certificate, each a fact of its
// own, and no key of another event.
func TestTheAcceptedKeyNamesTheAccountTheEpochAndTheCertificate(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	certificate := "sha256:" + hexOf("a")

	base := transferservice.AcceptedKey(accountID, 1, certificate)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, base, "a key is a payload hash the audit chain stores")
	require.Equal(t, base, transferservice.AcceptedKey(accountID, 1, certificate))
	require.NotEqual(t, transferservice.LimitKey(accountID, certificate), base,
		"an acceptance is recorded under a key of its own")

	for name, changed := range map[string]string{
		"another account":     transferservice.AcceptedKey(ids.AccountID(uuid.Must(uuid.NewV7())), 1, certificate),
		"another epoch":       transferservice.AcceptedKey(accountID, 2, certificate),
		"another certificate": transferservice.AcceptedKey(accountID, 1, "sha256:"+hexOf("b")),
	} {
		require.NotEqual(t, base, changed, "%s gives a key of its own", name)
	}
}

// The key the node's switch of an account is recorded under names the
// account, the key epoch and the certificate, each a fact of its own, and no
// key of another event: an acceptance of the same certificate included.
func TestTheSwitchedKeyNamesTheAccountTheEpochAndTheCertificate(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	certificate := "sha256:" + hexOf("a")

	base := transferservice.SwitchedKey(accountID, 1, certificate)
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, base, "a key is a payload hash the audit chain stores")
	require.Equal(t, base, transferservice.SwitchedKey(accountID, 1, certificate))
	require.NotEqual(t, transferservice.AcceptedKey(accountID, 1, certificate), base,
		"a switch is recorded under a key of its own")

	for name, changed := range map[string]string{
		"another account":     transferservice.SwitchedKey(ids.AccountID(uuid.Must(uuid.NewV7())), 1, certificate),
		"another epoch":       transferservice.SwitchedKey(accountID, 2, certificate),
		"another certificate": transferservice.SwitchedKey(accountID, 1, "sha256:"+hexOf("b")),
	} {
		require.NotEqual(t, base, changed, "%s gives a key of its own", name)
	}
}

// hexOf is 64 hex characters made of one repeated digit.
func hexOf(digit string) string { return strings.Repeat(digit, 64) }
