package cbmpc

import (
	"bytes"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
)

// AccessTreeForTest and KeyBlobForTest are exposed to tests in other packages
// and to nothing else, as EncodeBlobForTest is.
//
// They let a test restore a share backup with cb-mpc's own decrypting calls,
// which production code makes only through DecryptRestorePart and
// RestoreShare (restore.go): the tree and leaf names are the ones
// EncryptShare encrypts to, and the key blob is the one a restored share has
// to equal. Neither decrypts anything, and neither is part of any consumer's
// backend interface. A production caller has a Material and a vault version,
// never these.

// AccessTreeForTest returns the access tree EncryptShare builds for version
// and its leaf names, in the order EncryptShare lists the leaves' keys.
func AccessTreeForTest(version artifacts.VaultManifest) (*cbmpc.AccessStructure, []string, error) {
	access, err := accessFrom(version)
	if err != nil {
		return nil, nil, err
	}

	tree, err := accessTree(access)
	if err != nil {
		return nil, nil, err
	}

	return tree, leafNames(access), nil
}

// KeyBlobForTest returns a copy of cb-mpc's own key blob inside material,
// without the framing around it. The copy is the caller's to zero; the
// material is borrowed and left as it is.
func KeyBlobForTest(material Material) ([]byte, error) {
	_, keyBlob, err := decodeBlob(material.Bytes())
	if err != nil {
		return nil, werr.Wrapf(err, "key blob")
	}

	return bytes.Clone(keyBlob), nil
}
