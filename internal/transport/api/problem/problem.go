package problem

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/go-faster/jx"
	"github.com/ogen-go/ogen/ogenerrors"
	"github.com/ogen-go/ogen/validate"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/report"
)

// problemMediaType is RFC 9457's, and it is what every failure this API
// produces is written as — including the ones ogen refuses before a handler
// runs, so a client parses one error shape rather than two.
const problemMediaType = "application/problem+json"

// Every problem's "type" URI is "urn:vks:signer:error:<CODE>". There is no
// documentation site to dereference, so the identifier is a URN in the
// namespace this project already uses for party names,
// derived from the code rather than written per call site.
const (
	problemTypeScheme    = "urn"
	problemTypeNamespace = "vks:signer:error:"
)

// Transport-owned codes for failures that never reach a use case and therefore
// carry no entity code of their own. They keep the registry's entity.reason
// shape because a client matches them the same way it matches any other code.
const (
	codeNotFound             = "request.not_found"
	codeNotImplemented       = "request.not_implemented"
	codeUnsupportedMediaType = "request.unsupported_media_type"
	// Distinct Unavailable codes separate deadline expiry from caller cancellation.
	codeRequestTimeout  = "request.timeout"
	codeRequestCanceled = "request.canceled"
)

// ResolveDefault converts an error returned by a handler into the contract's
// default Problem response, and is what Handler.NewError answers with. It
// classifies a request the boundary itself stopped first
// (unavailableFromContext), then resolves through errorz, which is where
// this service's code-to-kind mapping for actual use-case outcomes lives.
//
// An error nothing classified resolves to nil and is answered as this
// service's own defect — backend.failure's status, code and curated detail —
// never the error's own text: an unwrapped cause chain is precisely where a
// secret reaches a response body. It is reported once, here, where it stops.
func ResolveDefault(ctx context.Context, err error) *oas.ProblemStatusCode {
	fromContext := unavailableFromContext(err)
	if fromContext != nil {
		// An expired budget is a 503 this service sent: reported once. A caller
		// that left is not a failure to serve and is not reported.
		if errors.Is(err, context.DeadlineExceeded) {
			report.Error(ctx, err, "request exceeded its budget")
		}

		return fromContext
	}

	if errors.Is(err, ogenerrors.ErrSecurityRequirementIsNotSatisfied) {
		return ResolveDefault(ctx, errorz.AuthUnauthorized)
	}
	resolved := errorz.Resolve(err)
	reported := false
	if resolved == nil {
		reportUnclassified(ctx, err)

		reported = true
		resolved = errorz.Resolve(errorz.BackendFailure)
	}

	status := kindStatus(resolved.Kind)
	if status >= http.StatusInternalServerError && !reported {
		// A sentinel answered with a 5xx is a failure to serve, however deliberate:
		// reported once, where the answer is chosen.
		report.Error(ctx, err, "public server error answered")
	}

	return newProblem(status, resolved.Code, resolved.Detail)
}

// ResolveOr returns classified public metadata or the named fallback.
// Domain-only errors can cross application boundaries without an errorz wrapper;
// the fallback keeps their wire response in this API's error vocabulary.
func ResolveOr(err error, fallback *errorz.Error) *errorz.Resolved {
	if resolved := errorz.Resolve(err); resolved != nil {
		return resolved
	}

	return errorz.Resolve(fallback)
}

// statusClientClosedRequest answers a request the caller abandoned. net/http
// has no constant and no reason phrase for it.
const (
	statusClientClosedRequest = 499
	clientClosedRequestTitle  = "Client Closed Request"
)

// unavailableFromContext answers the two ways a request can end without any
// handler-owned outcome: its own budget expired, or the caller
// disconnected before the handler finished. Neither is a domain error any
// use case declared, so checked here, before errorz: a bare
// context.DeadlineExceeded or context.Canceled would otherwise fall through
// errorz.Resolve's nil branch and be answered as backend.failure / 500 —
// reporting a bound working exactly as designed as though it were this
// service's own defect, and burying a genuine 500 in the same unclassified
// bucket. Every operation handler's error return
// reaches this function (the generated server calls Handler.NewError on all
// twenty dispatch sites), including the ones that classify their own domain
// sentinels first and fall through to a bare wrapped error otherwise
// (vaultDecisionRefusal and its sibling in transactions.go), so this is
// the one place that needs the check rather than one per handler.
func unavailableFromContext(err error) *oas.ProblemStatusCode {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return newProblem(http.StatusServiceUnavailable, codeRequestTimeout,
			"the request exceeded its own time budget")
	case errors.Is(err, context.Canceled):
		return newProblem(statusClientClosedRequest, codeRequestCanceled,
			"the caller disconnected before the request finished")
	default:
		return nil
	}
}

// ErrorHandler answers the failures the generated server refuses before any
// handler runs: an undecodable body, an unsupported media type, an operation
// that is not implemented yet, an unroutable path.
//
// It exists because ogen's default writes the underlying error's own text into
// the response. Measured, that text is the operation name, the decoder chain,
// a byte offset into the rejected body and — for a malformed value — a quoted
// byte of it, on the one operation whose body carries an enrollment token.
// None of it is something a client can act on, and all of it describes input
// this API must not reflect. Only the classified status crosses this boundary;
// the detail is fixed per status and is derived from nothing the caller sent.
func ErrorHandler(ctx context.Context, w http.ResponseWriter, _ *http.Request, err error) {
	status := ogenerrors.ErrorCode(err)
	if resolved := errorz.Resolve(err); resolved != nil {
		writeProblem(w, newProblem(kindStatus(resolved.Kind), resolved.Code, resolved.Detail))

		return
	}
	if status == http.StatusUnauthorized {
		writeProblem(w, ResolveDefault(ctx, errorz.AuthUnauthorized))

		return
	}

	// A 400 the generated VALIDATOR produced knows which fields it refused,
	// and saying so is the difference between an answer a manager can act on
	// and "the request could not be decoded". The schema's bounds equal the
	// domain's, so this boundary is where every out-of-range value is refused:
	// without the names, the field-bearing arm below the handler is
	// unreachable from a real request.
	//
	// The STATUS is half the condition, and not a belt-and-braces one:
	// InvalidRequestProblem is the contract's 400 shape and nothing else, so
	// writing it under any other status would answer with a body that status
	// does not declare. An error that wrapped a validate.Error and classified
	// elsewhere is not one this surface produces today; keying on both is what
	// keeps that true if one appears.
	if fields := refusedFields(err); status == http.StatusBadRequest && len(fields) > 0 {
		writeBody(w, status, &oas.InvalidRequestProblem{
			Type:     Type(TransportCode(status)),
			Title:    http.StatusText(status),
			Status:   status,
			Code:     TransportCode(status),
			Detail:   TransportDetail(status),
			Instance: oas.OptString{Value: "", Set: false},
			Fields:   fields,
		})

		return
	}

	// What is left is a failure of this service's own (a 5xx), or a status the
	// transport fixed itself: only the first is a defect worth a report.
	if status >= http.StatusInternalServerError {
		reportUnclassified(ctx, err)
	}

	writeProblem(w, newProblem(status, TransportCode(status), TransportDetail(status)))
}

// fieldRefusalReason is what every named field entry says, and it is fixed for
// the reason every other detail on this boundary is: the validator's own text
// quotes the rejected VALUE ("int 0 less than minimum 1"), and a response is
// not where anything the caller sent belongs. The name is the actionable half;
// the rule it broke is in the contract the client already has.
const fieldRefusalReason = "this field's value is not one the contract accepts"

// refusedFields names the fields a generated refusal was about, and NOTHING
// else about them.
//
// Two shapes produce a name. A body that decoded but failed its schema carries
// a validate.Error listing the fields; a query or path parameter the decoder
// refused carries a DecodeParamError naming the parameter. Everything else —
// a body that is not JSON at all, a value of the wrong type — names no field,
// and the answer stays the fixed 400 rather than a guess about which field the
// caller meant.
//
// Only names cross: no rejected value, no bound, no decoder text. A nested
// object's field is spelled parent.child, which is the path a client edits.
func refusedFields(err error) []oas.ProblemFieldsItem {
	if invalid, ok := errors.AsType[*validate.Error](err); ok {
		return namedFields(invalid, "")
	}

	if param, ok := errors.AsType[*ogenerrors.DecodeParamError](err); ok {
		return []oas.ProblemFieldsItem{{Name: param.Name, Reason: fieldRefusalReason}}
	}

	return nil
}

func namedFields(invalid *validate.Error, prefix string) []oas.ProblemFieldsItem {
	fields := make([]oas.ProblemFieldsItem, 0, len(invalid.Fields))

	for _, field := range invalid.Fields {
		name := prefix + field.Name

		if nested, ok := errors.AsType[*validate.Error](field.Error); ok {
			fields = append(fields, namedFields(nested, name+".")...)

			continue
		}

		fields = append(fields, oas.ProblemFieldsItem{Name: name, Reason: fieldRefusalReason})
	}

	return fields
}

// NotFoundRoute answers a path the generated router does not serve. ogen's
// own default is net/http's plain-text 404.
func NotFoundRoute(w http.ResponseWriter, _ *http.Request) {
	writeProblem(w, newProblem(http.StatusNotFound, codeNotFound, TransportDetail(http.StatusNotFound)))
}

func newProblem(status int, code, detail string) *oas.ProblemStatusCode {
	title := http.StatusText(status)
	if status == statusClientClosedRequest {
		title = clientClosedRequestTitle
	}

	return &oas.ProblemStatusCode{
		StatusCode: status,
		Response: oas.Problem{
			Type:     Type(code),
			Title:    title,
			Status:   status,
			Code:     code,
			Detail:   detail,
			Instance: oas.OptString{Value: "", Set: false},
		},
	}
}

// Type builds the stable identifier for a problem class. A code is a
// closed vocabulary of lower-case, dot-joined identifiers, so it needs no
// escaping; url.URL is what the generated schema requires, and building it
// here keeps every call site from parsing one.
func Type(code string) url.URL {
	return url.URL{
		Scheme: problemTypeScheme,
		Opaque: problemTypeNamespace + code,
	}
}

// TransportCode names the class of a refusal the generated server — or a
// middleware in front of it — made on its own. These are transport facts, not use-case outcomes, which is why they are
// local codes rather than entity sentinels; the one exception is the 400,
// which is the registry's own request.invalid because that is exactly what it
// names.
func TransportCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return errorz.RequestInvalid.Code()
	case http.StatusUnsupportedMediaType:
		return codeUnsupportedMediaType
	case http.StatusNotFound:
		return codeNotFound
	case http.StatusNotImplemented:
		return codeNotImplemented
	default:
		return errorz.BackendFailure.Code()
	}
}

// TransportDetail is fixed per status and derived from nothing the caller
// sent. That is the point: the request is what must not come back.
func TransportDetail(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "the request could not be decoded"
	case http.StatusUnsupportedMediaType:
		return "this operation accepts application/json only"
	case http.StatusNotFound:
		return "no such resource"
	case http.StatusNotImplemented:
		return "this operation is not implemented"
	default:
		return "internal error"
	}
}

// writeProblem is the one place a Problem reaches the wire outside the
// generated encoder, so the media type is spelled once.
func writeProblem(w http.ResponseWriter, problem *oas.ProblemStatusCode) {
	writeBody(w, problem.StatusCode, &problem.Response)
}

// Write is what a middleware answers with: a Problem written straight to the
// wire, because a request refused before the generated router runs has no
// operation and therefore no typed response to be. The three arguments are
// the refusal itself — an HTTP status, a code from the entity.reason
// vocabulary, and a detail derived from nothing the caller sent.
func Write(w http.ResponseWriter, status int, code, detail string) {
	writeProblem(w, newProblem(status, code, detail))
}

// problemBody is what the contract's problem shapes have in common here: each
// writes itself with the generated encoder. The 400 this boundary produces is
// an InvalidRequestProblem when it can name fields and the base Problem
// otherwise, and both reach the wire through one function.
type problemBody interface {
	Encode(e *jx.Encoder)
}

func writeBody(w http.ResponseWriter, status int, body problemBody) {
	w.Header().Set("Content-Type", problemMediaType)
	w.WriteHeader(status)

	// The contract's own encoder, the same one the generated responses use:
	// encoding/json would reach the schema's optional wrappers by reflection
	// and render the type URI as a struct instead of a string.
	//
	// The write result is dropped because the status line has already gone out
	// and a broken connection is not this function's to report.
	encoder := new(jx.Encoder)
	body.Encode(encoder)
	_, _ = encoder.WriteTo(w)
}

// The four typed problem builders. Each takes the code and detail from the
// resolved error, so a body says the same thing whichever route produced it,
// and fixes the status from the contract response it is: the status is the
// operation's classification, not the code's.
//
// InvalidRequest is variadic in its field entries because exactly two
// refusals on this surface carry one: the settings update's, naming the axis
// the manager must fix. Every other caller passes none, and a nil-or-slice
// parameter would make that absence a decision at each call site instead of
// the default.

func InvalidRequest(
	resolved *errorz.Resolved, fields ...oas.ProblemFieldsItem,
) *oas.InvalidRequestProblem {
	return &oas.InvalidRequestProblem{
		Type:     Type(resolved.Code),
		Title:    http.StatusText(http.StatusBadRequest),
		Status:   http.StatusBadRequest,
		Code:     resolved.Code,
		Detail:   resolved.Detail,
		Instance: oas.OptString{Value: "", Set: false},
		Fields:   fields,
	}
}

// InvalidRequestField is InvalidRequest naming the one field the refusal is
// about, with the refusal's own detail as the reason.
func InvalidRequestField(resolved *errorz.Resolved, field string) *oas.InvalidRequestProblem {
	return InvalidRequest(resolved, oas.ProblemFieldsItem{Name: field, Reason: resolved.Detail})
}

func Conflict(resolved *errorz.Resolved) *oas.ConflictProblem {
	return &oas.ConflictProblem{
		Type:     Type(resolved.Code),
		Title:    http.StatusText(http.StatusConflict),
		Status:   http.StatusConflict,
		Code:     resolved.Code,
		Detail:   resolved.Detail,
		Instance: oas.OptString{Value: "", Set: false},
	}
}

func Precondition(resolved *errorz.Resolved) *oas.PreconditionProblem {
	return &oas.PreconditionProblem{
		Type:     Type(resolved.Code),
		Title:    http.StatusText(http.StatusUnprocessableEntity),
		Status:   http.StatusUnprocessableEntity,
		Code:     resolved.Code,
		Detail:   resolved.Detail,
		Instance: oas.OptString{Value: "", Set: false},
		Fields:   nil,
	}
}

func Unavailable(resolved *errorz.Resolved) *oas.UnavailableProblem {
	return &oas.UnavailableProblem{
		Type:     Type(resolved.Code),
		Title:    http.StatusText(http.StatusServiceUnavailable),
		Status:   http.StatusServiceUnavailable,
		Code:     resolved.Code,
		Detail:   resolved.Detail,
		Instance: oas.OptString{Value: "", Set: false},
	}
}

// NotFound is the contract's answer for a resource that does not exist.
// Absence is a state of the collection, not a failure of the request, which is
// why it is a typed response rather than an error the default handler renders.
func NotFound() *oas.NotFoundProblem {
	return &oas.NotFoundProblem{
		Type:     Type(codeNotFound),
		Title:    http.StatusText(http.StatusNotFound),
		Status:   http.StatusNotFound,
		Code:     codeNotFound,
		Detail:   TransportDetail(http.StatusNotFound),
		Instance: oas.OptString{Value: "", Set: false},
	}
}

// NotFoundAs is NotFound under the entity code an operation names for the
// resource it addresses: the code and the curated detail of the resolved
// sentinel, never anything the request carried.
func NotFoundAs(resolved *errorz.Resolved) *oas.NotFoundProblem {
	return &oas.NotFoundProblem{
		Type:     Type(resolved.Code),
		Title:    http.StatusText(http.StatusNotFound),
		Status:   http.StatusNotFound,
		Code:     resolved.Code,
		Detail:   resolved.Detail,
		Instance: oas.OptString{Value: "", Set: false},
	}
}
