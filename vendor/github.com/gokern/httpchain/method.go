package httpchain

import "net/http"

// otherMethod is what [KnownMethod] answers for a method outside the standard
// nine, the value OpenTelemetry's HTTP conventions use.
const otherMethod = "_OTHER"

// KnownMethod returns method when it is one of the nine standard HTTP methods
// (GET, HEAD, POST, PUT, PATCH, DELETE, CONNECT, OPTIONS, TRACE), and "_OTHER"
// otherwise. A request line carries any token a client likes, so a metric
// label, a log field or an error report that names the method takes it from
// here: the set of values stays closed and a client cannot grow it.
// [Admission] labels its instruments the same way.
func KnownMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	default:
		return otherMethod
	}
}
