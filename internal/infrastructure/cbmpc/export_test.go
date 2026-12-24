package cbmpc

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"
)

// Observer watches a backend from this package's tests: Waiting runs before a
// call asks for the library gate, Held and Released as it is taken and given
// back, each with the context of the call, Scalar sees a private scalar while
// it is live (EncryptShare's detached one, RestoreShare's restored one) and
// Blob the key blob RestoreShare attaches and Part the library's buffer of
// the part DecryptRestorePart decrypts. A nil field is not called.
type Observer struct {
	Waiting  func(ctx context.Context)
	Held     func(ctx context.Context)
	Released func(ctx context.Context)
	Scalar   func(scalar []byte)
	Blob     func(blob []byte)
	Part     func(part []byte)
}

// NewObserved returns a backend with its own gate, watched by o.
func NewObserved(o Observer) *Backend {
	backend := New()
	backend.observe = observer{
		waiting: o.Waiting, held: o.Held, released: o.Released, scalar: o.Scalar, blob: o.Blob, part: o.Part,
	}

	return backend
}

// HoldForTest takes b's library gate as a library call would.
func (b *Backend) HoldForTest(ctx context.Context) (func(), error) { return b.hold(ctx) }

// CeremonyOfForTest reads material as a ceremony under version reads it: its
// framing must name the version's seat rule.
func CeremonyOfForTest(material Material, version artifacts.VaultManifest) error {
	_, _, err := ceremonyOf(material, version)

	return err
}
