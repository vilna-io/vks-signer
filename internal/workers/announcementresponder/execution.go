package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// AttemptExecution is the native half of an adopted attempt: the one seam in
// this package that runs a multi-party computation.
//
// The split is deliberate and is where this task stops. THIS package owns
// everything derived from committed state — adopting the Hub-minted attempt
// id, persisting what an attempt produced, resending exact stored bytes and
// answering for an attempt whose native state is gone. The implementation
// behind this port owns the cb-mpc job and the relay traffic it needs, and
// nothing else: it is handed the attempt this signer has already adopted and
// the artifact the Hub announced, and it hands back the artifact to store and
// the material to seal.
//
// Implementations must be concurrency-safe, including across session reconnects.
// The relay registry prevents duplicate native execution of one attempt.
//
// A non-nil release retains that registry slot after native work finishes.
// Callers release only after outcome persistence has finished, or immediately
// when no outcome write is needed. Errors, including retryable storage failures,
// may occur after registration, so an error never implies a nil release.
type AttemptExecution interface {
	RunDKG(ctx context.Context, request DKGRequest) (DKGResult, func(), error)
	RunActivationSelfTest(ctx context.Context, request ActivationRequest) (ActivationResult, func(), error)
	RunSigning(ctx context.Context, request SigningRequest) (SigningResult, func(), error)
	RunChange(ctx context.Context, request ChangeRun) (ChangeResult, func(), error)
}

// The request and result shapes live in internal/domain/mpc, which is what
// lets the adapter behind this port name them without importing this package.
// They are aliased rather than redeclared: one
// type, two names, and no conversion to lose a roster order in.
type (
	// DKGRequest is one adopted DKG attempt and the manifest it runs under.
	DKGRequest = mpc.DKGRequest
	// DKGResult is what a finished distributed key generation produced.
	DKGResult = mpc.DKGResult
	// ActivationRequest is one adopted activation attempt.
	ActivationRequest = mpc.ActivationRequest
	// ActivationResult is what a finished self-test produced.
	ActivationResult = mpc.ActivationResult
	// SigningRequest is one adopted signing attempt.
	SigningRequest = mpc.SigningRequest
	// SigningResult is what a finished signature produced.
	SigningResult = mpc.SigningResult
	// ChangeRun is one admitted run of a change of access and what it runs
	// under.
	ChangeRun = mpc.ChangeRun
	// ChangeResult is what a finished change of access produced.
	ChangeResult = mpc.ChangeResult
)

// UnimplementedExecution is what a process that has composed no MPC backend
// runs with. It refuses loudly rather than being nil or a silent no-op: a nil
// port turns "nothing is composed" into a panic in whichever announcement
// found it first, and a no-op would make an unanswered ceremony look like a
// handled one.
type UnimplementedExecution struct{}

func (UnimplementedExecution) RunDKG(context.Context, DKGRequest) (DKGResult, func(), error) {
	return DKGResult{}, nil, notComposed("distributed key generation")
}

func (UnimplementedExecution) RunActivationSelfTest(
	context.Context,
	ActivationRequest,
) (ActivationResult, func(), error) {
	return ActivationResult{}, nil, notComposed("activation self-test")
}

func (UnimplementedExecution) RunSigning(
	context.Context, SigningRequest,
) (SigningResult, func(), error) {
	return SigningResult{}, nil, notComposed("transaction signing")
}

func (UnimplementedExecution) RunChange(context.Context, ChangeRun) (ChangeResult, func(), error) {
	return ChangeResult{}, nil, notComposed("change of access")
}

func notComposed(work string) error {
	return werr.Wrapf(errorz.BackendFailure, "no MPC backend is composed to run %s in this process", work)
}
