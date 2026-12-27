package hubclient

import (
	"context"
	"errors"
	"slices"

	"buf.build/go/protovalidate"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ResolveSigners requests exactly the named signer keys on this authenticated
// session. Correlation and roster shape are checked here; VerifyRoster checks
// the returned keys against the accepted manifest before they can be used.
func (s *Stream) ResolveSigners(
	ctx context.Context, signerIDs []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	if ctx.Err() != nil {
		return nil, directoryUnavailable()
	}
	requested := slices.Clone(signerIDs)
	if !validDirectoryIDs(requested) {
		return nil, directoryRefused()
	}
	requestID, err := uuid.NewRandom()
	if err != nil {
		return nil, directoryUnavailable()
	}
	call := &lookupCall{requested: requested, result: make(chan lookupResult, 1)}
	if !s.registerLookup(requestID, call) {
		return nil, directoryUnavailable()
	}
	defer s.removeLookup(requestID, call)
	frame := pairing.SignerFrame{
		Kind:          pairing.SignerFrameDirectoryRequest,
		Hello:         nil,
		Heartbeat:     nil,
		Response:      nil,
		Envelope:      nil,
		RelayAccepted: nil,
		Error:         nil,
		DirectoryRequest: &pairing.SignerDirectoryRequest{
			RequestID: ids.DirectoryRequestID(requestID),
			SignerIDs: requested,
		},
		LineageRequest: nil,
		ConflictReport: nil,
		Artifact:       nil,
		Attached:       nil,
		Inventory:      nil,
		Follow:         nil,
	}
	if !s.queueLookup(ctx, frame) {
		return nil, directoryUnavailable()
	}

	select {
	case result := <-call.result:
		return result.bundles, result.err
	case <-ctx.Done():
		return nil, directoryUnavailable()
	case <-s.done:
		return nil, directoryUnavailable()
	}
}

func directoryUnavailable() error {
	return werr.Wrapf(
		errors.Join(pairing.ErrDirectoryUnreachable, errorz.BackendFailure),
		"the authenticated Hub directory did not acknowledge the lookup",
	)
}
func directoryRefused() error {
	return werr.Wrapf(
		errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch),
		"the authenticated Hub directory answer cannot be used",
	)
}
func (s *Stream) removeLookup(id uuid.UUID, call *lookupCall) {
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	if s.pending[id] == call {
		delete(s.pending, id)
	}
}

type lookupCall struct {
	requested []ids.SignerID
	result    chan lookupResult
}
type lookupResult struct {
	bundles []pairing.SignerBundle
	err     error
}

func (s *Stream) DirectoryRequests() <-chan pairing.SignerFrame { return s.requests }

func encodeSignerIDs(signerIDs []ids.SignerID) [][]byte {
	encoded := make([][]byte, len(signerIDs))
	for index, id := range signerIDs {
		encoded[index] = encodeUUID(id.UUID())
	}

	return encoded
}

// decodeBundles reads the answer, refusing the whole response on a malformed
// identifier rather than dropping the entry it belongs to: a bundle nobody can
// name is one the roster check could not account for either way, and silently
// shortening the answer would turn a broken Hub into a missing participant.
func decodeBundles(wire []*relayv1.SignerBundle) ([]pairing.SignerBundle, error) {
	bundles := make([]pairing.SignerBundle, 0, len(wire))

	for _, bundle := range wire {
		signerID, err := decodeSignerID(bundle.GetSignerId(), "signer_id")
		if err != nil {
			// pairing.ErrRosterUntrusted plus errorz.CeremonyPublicKeyMismatch:
			// the same classification VerifyRoster's own refusals carry,
			// because this signer cannot use a resolve answer it cannot even
			// parse any more than one that failed a fingerprint check.
			return nil, werr.Wrapf(
				errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch, err),
				"the Hub answered a resolve request with a malformed signer id",
			)
		}

		bundles = append(bundles, pairing.SignerBundle{
			SignerID:            signerID,
			IdentityPublicKey:   identity.PublicKey(bundle.GetIdentityPublicKey()),
			EncryptionPublicKey: envelope.EncryptionPublicKey(bundle.GetEncryptionPublicKey()),
		})
	}

	return bundles, nil
}

// acceptLookup hands one directory answer to the lookup waiting for it. An
// answer that names no lookup this stream is waiting for is refused as
// undecodable: the Hub may answer a lookup that already gave up, or answer
// twice, and neither is a reason to end anything but that one frame.
func (s *Stream) acceptLookup(result *relayv1.SignerBundleResult) error {
	if result == nil {
		return undecodable("directory response has no result")
	}
	requestID, err := uuid.FromBytes(result.GetRequestId())
	if err != nil || requestID == uuid.Nil {
		return undecodable("directory response has invalid correlation")
	}
	s.lookupMu.Lock()
	call, found := s.pending[requestID]
	if found {
		delete(s.pending, requestID)
	}
	s.lookupMu.Unlock()
	if !found {
		return undecodable("directory response does not match a pending lookup")
	}
	answer := lookupResult{bundles: nil, err: directoryRefused()}
	if protovalidate.Validate(result) == nil && result.WhichOutcome() == relayv1.SignerBundleResult_Response_case {
		bundles, decodeErr := decodeBundles(result.GetResponse().GetBundles())
		if decodeErr == nil && matchesRequested(call.requested, bundles) {
			answer = lookupResult{bundles: bundles, err: nil}
		}
	}
	call.result <- answer

	return nil
}
func matchesRequested(requested []ids.SignerID, bundles []pairing.SignerBundle) bool {
	if len(requested) != len(bundles) {
		return false
	}
	expected := make(map[ids.SignerID]struct{}, len(requested))
	for _, id := range requested {
		expected[id] = struct{}{}
	}
	for _, bundle := range bundles {
		if _, ok := expected[bundle.SignerID]; !ok {
			return false
		}
		delete(expected, bundle.SignerID)
	}

	return len(expected) == 0
}

const directoryCapacity = 64

func validDirectoryIDs(requested []ids.SignerID) bool {
	if len(requested) == 0 || len(requested) > directoryCapacity {
		return false
	}
	seen := make(map[ids.SignerID]struct{}, len(requested))
	for _, id := range requested {
		if id.IsZero() {
			return false
		}
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
	}

	return true
}

func (s *Stream) registerLookup(id uuid.UUID, call *lookupCall) bool {
	s.lookupMu.Lock()
	defer s.lookupMu.Unlock()
	if len(s.pending) >= directoryCapacity {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
	}
	s.pending[id] = call

	return true
}

func (s *Stream) queueLookup(ctx context.Context, frame pairing.SignerFrame) bool {
	select {
	case s.requests <- frame:
		return true
	case <-ctx.Done():
		return false
	case <-s.done:
		return false
	}
}
