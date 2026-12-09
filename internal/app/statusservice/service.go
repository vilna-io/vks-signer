package statusservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// PairingState is the Hub relationship as the status needs it: the committed
// state and whether an enrollment is waiting for confirmation.
type PairingState struct {
	State   pairing.State
	Pending bool
}

// SettingsStatus is the signer's own name with the Hub's answer about it.
type SettingsStatus struct {
	Name          string
	HubName       string
	HubNameStatus string
}

// PairingReader reads the Hub relationship for a principal.
type PairingReader interface {
	Read(ctx context.Context, principal auth.Principal) (PairingState, error)
}

// SettingsReader reads the names the status exposes.
type SettingsReader interface {
	Read(ctx context.Context, principal auth.Principal) (SettingsStatus, error)
}

// IdentityReader is the public half of this signer's identity: transport
// never holds, and cannot ask for, a private key.
type IdentityReader interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// Lifecycle tells whether the process is stopping, so a manager sees the
// routing delay of a withdrawal rather than only an orchestrator.
type Lifecycle interface {
	Draining() bool
}

// Params is New's argument.
type Params struct {
	Pairing   PairingReader
	Settings  SettingsReader
	Identity  IdentityReader
	Lifecycle Lifecycle
	Now       func() time.Time
}

// Service assembles the status.
type Service struct {
	pairing   PairingReader
	settings  SettingsReader
	identity  IdentityReader
	lifecycle Lifecycle
	now       func() time.Time
}

func New(params Params) *Service {
	return &Service{
		pairing:   params.Pairing,
		settings:  params.Settings,
		identity:  params.Identity,
		lifecycle: params.Lifecycle,
		now:       params.Now,
	}
}

// StatusResp is the assembled status. PairingState and PairingPending are the
// two facts the wire's three-valued pairing state is projected from.
type StatusResp struct {
	Draining              bool
	SignerID              uuid.UUID
	IdentityFingerprint   string
	EncryptionFingerprint string
	Name                  string
	HubName               string
	HubNameStatus         string
	PairingState          pairing.State
	PairingPending        bool
	ObservedAt            time.Time
}

// Get reads, per request and never from a cache, the pairing state, the
// identity and the names, in that order: a status answered from a snapshot is
// a status that can be wrong at exactly the moment someone asks.
//
// ObservedAt is the one timestamp in this process that may come straight from
// the clock: nothing branches on it, no row stores it and no artifact binds
// it. It says when this answer was assembled, to the millisecond.
func (s *Service) Get(ctx context.Context, principal auth.Principal) (StatusResp, error) {
	pairingState, err := s.pairing.Read(ctx, principal)
	if err != nil {
		return StatusResp{}, werr.Wrapf(err, "reading Hub pairing")
	}

	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return StatusResp{}, werr.Wrapf(err, "reading signer identity")
	}

	names, err := s.settings.Read(ctx, principal)
	if err != nil {
		return StatusResp{}, werr.Wrapf(err, "reading signer settings")
	}

	return StatusResp{
		Draining:              s.lifecycle.Draining(),
		SignerID:              metadata.SignerID.UUID(),
		IdentityFingerprint:   string(metadata.IdentityFingerprint),
		EncryptionFingerprint: string(metadata.EncryptionFingerprint),
		Name:                  names.Name,
		HubName:               names.HubName,
		HubNameStatus:         names.HubNameStatus,
		PairingState:          pairingState.State,
		PairingPending:        pairingState.Pending,
		ObservedAt:            s.now().UTC().Truncate(time.Millisecond),
	}, nil
}
