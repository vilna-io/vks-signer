package httpchain

import "net/http"

// ResponseRecorder wraps an [http.ResponseWriter] and remembers the first
// final status, the number of body bytes and whether the response is
// committed. [RequestLogger] and [Recovery] are built on it; it is exported so
// a service's own tests and middleware can read the same facts.
//
// An informational status (1xx other than 101) is passed on and not recorded:
// the status of a response is the first one a client can act on. The recorder
// implements Unwrap and FlushError, so [http.ResponseController] keeps
// reaching Flush, Hijack and the per-request deadlines behind it.
type ResponseRecorder struct {
	http.ResponseWriter

	status int
	bytes  int64
}

// NewResponseRecorder wraps w.
func NewResponseRecorder(w http.ResponseWriter) *ResponseRecorder {
	return &ResponseRecorder{ResponseWriter: w, status: 0, bytes: 0}
}

// WriteHeader records the first final status and passes every call on.
func (r *ResponseRecorder) WriteHeader(code int) {
	r.ResponseWriter.WriteHeader(code)

	if r.status == 0 && (code >= http.StatusOK || code == http.StatusSwitchingProtocols) {
		r.status = code
	}
}

// Write commits an implicit 200 when no status was written, counts the bytes
// the underlying writer accepted and passes the call on.
func (r *ResponseRecorder) Write(body []byte) (int, error) {
	r.commit()

	n, err := r.ResponseWriter.Write(body)
	r.bytes += int64(n)

	return n, err //nolint:wrapcheck // delegation: the caller sees the writer's own error
}

// FlushError flushes the underlying writer. A flush sends the header, so it
// commits an implicit 200 like the first Write does.
func (r *ResponseRecorder) FlushError() error {
	r.commit()

	return http.NewResponseController(r.ResponseWriter).Flush() //nolint:wrapcheck // delegation
}

// Unwrap returns the underlying writer for [http.ResponseController].
func (r *ResponseRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Status returns the first final status, or 0 when the handler wrote nothing
// (net/http then sends an implicit 200).
func (r *ResponseRecorder) Status() int { return r.status }

// Bytes returns the number of body bytes written.
func (r *ResponseRecorder) Bytes() int64 { return r.bytes }

// Committed reports whether a final status or a body byte has gone out, so a
// second answer can no longer be written.
func (r *ResponseRecorder) Committed() bool { return r.status != 0 }

func (r *ResponseRecorder) commit() {
	if r.status == 0 {
		r.status = http.StatusOK
	}
}
