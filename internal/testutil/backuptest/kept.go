package backuptest

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// masterKeyFile is the file keyprotector keeps a signer's master key in,
// under the signer's data directory: keyprotector's masterKeyFilename, which
// it does not export. A wrong name here fails every KeptParty.Open, whose
// custodian then finds no master key.
const masterKeyFile = "master.key"

// The modes a reopened party's data directory and master key file are
// written with: the widest keyprotector opens.
const (
	dataDirMode   os.FileMode = 0o700
	keyFileMode   os.FileMode = 0o600
	keyFileAccess             = os.O_WRONLY | os.O_CREATE | os.O_EXCL
)

// KeptParty is what a build keeps of a party for every test of the binary:
// its signer id, the path of its master key file in the build's directory,
// a copy of its identity bundle, and what it knows of its vaults' lineages
// as canonical bytes. It holds no custodian, backend or open key; Open makes
// a party of it that shares nothing with another test's.
type KeptParty struct {
	id      ids.SignerID
	keyFile string
	bundle  *domainsigner.Bundle
	known   map[string][][]byte
	invited map[string][][]byte
}

// Keep is what b keeps of p once p's part in the build is done: a lineage p
// learns later is not kept.
func (p Party) Keep(b *pgtest.Build) KeptParty {
	b.Helper()

	bundle, found, err := p.identities.Get(b.Context())
	require.NoError(b, err)
	require.True(b, found, "party %s holds no identity", p.ID)

	p.lineages.mu.Lock()
	defer p.lineages.mu.Unlock()

	return KeptParty{
		id:      p.ID,
		keyFile: filepath.Join(p.dataDir, masterKeyFile),
		bundle:  bundle,
		known:   encodeLineages(p.lineages.known),
		invited: encodeLineages(p.lineages.invited),
	}
}

// KeyFile is the path of the kept party's master key file in the build's
// run directory, which every Open copies and no test may change.
func (k KeptParty) KeyFile() string { return k.keyFile }

// Open is the kept party as t's own: a data directory of t's own holding a
// copy of the master key file, an identity store holding a copy of the
// bundle, its lineages decoded anew, its custodians opened over them and
// closed when t ends, and a backend of its own. It fails t if the custodian
// opens another identity than the kept one.
func (k KeptParty) Open(t *testing.T) Party {
	t.Helper()

	cleanup := context.WithoutCancel(t.Context())
	dataDir := filepath.Join(t.TempDir(), "signer")
	copyKeyFile(t, k.keyFile, dataDir)

	store := &identityStore{mu: sync.Mutex{}, bundle: k.bundle.Clone()}

	custodian, err := keyprotector.OpenSigner(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custodian.Close(cleanup)) })

	decisions, err := keyprotector.OpenAPI(t.Context(), dataDir, store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, decisions.Close(cleanup)) })

	identity, err := custodian.Metadata(t.Context())
	require.NoError(t, err)
	require.Equal(t, k.id, identity.SignerID, "the reopened custodian holds another identity than the kept party's")

	lineages := newLineageMemory()
	lineages.known = decodeLineages(t, k.known)
	lineages.invited = decodeLineages(t, k.invited)

	return Party{
		ID:         k.id,
		Custodian:  custodian,
		Backend:    cbmpc.New(),
		Identity:   identity,
		decisions:  decisions,
		identities: store,
		lineages:   lineages,
		dataDir:    dataDir,
	}
}

// copyKeyFile writes a copy of the master key file at from into a new data
// directory, with the modes keyprotector requires. The key's bytes are zeroed
// once written.
func copyKeyFile(t *testing.T, from, dataDir string) {
	t.Helper()

	//nolint:forbidigo // a test's own temporary directory, not a container's filesystem.
	require.NoError(t, os.Mkdir(dataDir, dataDirMode))

	key, err := os.ReadFile(from) //nolint:gosec // G304: the build's own key file in the harness's run directory.
	require.NoError(t, err)

	defer clear(key)

	//nolint:forbidigo,gosec // a test's own temporary directory; G304: a path the test made.
	file, err := os.OpenFile(filepath.Join(dataDir, masterKeyFile), keyFileAccess, keyFileMode)
	require.NoError(t, err)

	_, err = file.Write(key)
	closeErr := file.Close()

	require.NoError(t, err)
	require.NoError(t, closeErr)
}

func encodeLineages(lineages map[string][]artifacts.LineageEntry) map[string][][]byte {
	encoded := make(map[string][][]byte, len(lineages))

	for hash, lineage := range lineages {
		entries := make([][]byte, 0, len(lineage))
		for _, entry := range lineage {
			entries = append(entries, entry.Canonical())
		}

		encoded[hash] = entries
	}

	return encoded
}

func decodeLineages(t *testing.T, encoded map[string][][]byte) map[string][]artifacts.LineageEntry {
	t.Helper()

	lineages := make(map[string][]artifacts.LineageEntry, len(encoded))

	for hash, entries := range encoded {
		lineage := make([]artifacts.LineageEntry, 0, len(entries))

		for _, canonical := range entries {
			entry, err := artifacts.DecodeLineageEntry(canonical)
			require.NoError(t, err)

			lineage = append(lineage, *entry)
		}

		lineages[hash] = lineage
	}

	return lineages
}

// KeptAccount is what a build keeps of an account for every test of the
// binary: its manifest's canonical bytes, its certificate as a certificate
// file, acceptances included, each holder's key attestation as signed bytes,
// and, for every holder whose node the build did not store, its share sealed
// by that holder's own material custodian, as the row it would store. It
// holds no open share.
type KeptAccount struct {
	manifest    []byte
	certificate []byte
	attested    map[ids.SignerID]artifact.Signed
	sealed      map[ids.SignerID][]byte
}

// KeepAccount is what b keeps of account, each share of the holders in
// unstored sealed by the holder's material custodian.
func KeepAccount(b *pgtest.Build, account Account, unstored []Party) KeptAccount {
	b.Helper()

	var attested map[ids.SignerID]artifact.Signed

	if account.Attested != nil {
		attested = make(map[ids.SignerID]artifact.Signed, len(account.Attested))
		for id, signed := range account.Attested {
			attested[id] = cloneSigned(signed)
		}
	}

	sealed := make(map[ids.SignerID][]byte, len(unstored))
	for _, holder := range unstored {
		sealed[holder.ID] = sealedMaterial(b, holder, &account, now(b)).SealedBytes
	}

	return KeptAccount{
		manifest:    account.Manifest.Canonical(),
		certificate: account.Certificate.EncodeFile(),
		attested:    attested,
		sealed:      sealed,
	}
}

// Open is the kept account as t's own, its shares those of parties, the
// account's holders reopened for t. The share of a holder in stored is its
// material row, read over the handle to that holder's node and opened by its
// own custodian; any other holder's is its kept sealed bytes, opened by its
// own custodian. Every share is zeroed when t ends.
func (k KeptAccount) Open(t *testing.T, parties []Party, stored map[ids.SignerID]postgres.Handle) Account {
	t.Helper()

	manifest, err := artifacts.DecodeAccountManifest(k.manifest)
	require.NoError(t, err)

	certificate, err := artifacts.DecodeAccountCertificateFile(k.certificate)
	require.NoError(t, err)

	account := Account{
		ID: ids.AccountID(manifest.AccountID), Manifest: *manifest,
		Shares: make(map[ids.SignerID]mpc.Material, len(parties)), Certificate: certificate, Attested: nil,
	}

	if k.attested != nil {
		account.Attested = make(map[ids.SignerID]artifact.Signed, len(k.attested))
		for id, signed := range k.attested {
			account.Attested[id] = cloneSigned(signed)
		}
	}

	for _, holder := range parties {
		sealedBytes, kept := k.sealed[holder.ID]

		if handle, ok := stored[holder.ID]; ok {
			sealedBytes = storedShare(t, handle, account)
		} else {
			require.True(t, kept, "party %s is no holder of the kept account", holder.ID)
		}

		share := openShare(t, holder, account, bytes.Clone(sealedBytes))
		t.Cleanup(share.Zero)

		account.Shares[holder.ID] = share
	}

	return account
}

// storedShare is the sealed bytes of the account's active share row at its
// key epoch, read over handle.
func storedShare(t *testing.T, handle postgres.Handle, account Account) []byte {
	t.Helper()

	row, found, err := postgres.NewMaterialRepo(handle).GetByAccountIDAndKeyEpoch(
		t.Context(), account.ID, int64(account.Manifest.KeyEpoch))
	require.NoError(t, err)
	require.True(t, found, "the node holds no share of account %s", account.ID)

	return row.SealedBytes
}

// openShare opens sealedBytes, a share of account sealed by holder's material
// custodian, with that custodian.
func openShare(t *testing.T, holder Party, account Account, sealedBytes []byte) mpc.Material {
	t.Helper()

	sealed, err := secret.DecodeSealed(sealedBytes)
	require.NoError(t, err)

	block := account.Manifest.Protocol
	share, err := holder.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID: account.ID, KeyEpoch: account.Manifest.KeyEpoch,
		Suite: block.Suite, BackendVersion: block.BackendVersion,
	}, sealed)
	require.NoError(t, err, "party %s cannot open its share", holder.ID)

	return share
}

func cloneSigned(signed artifact.Signed) artifact.Signed {
	return artifact.Signed{
		Canonical: bytes.Clone(signed.Canonical), IdentitySignature: bytes.Clone(signed.IdentitySignature),
	}
}
