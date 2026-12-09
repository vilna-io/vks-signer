package httpchain

import (
	"net/http"
	"strings"
)

// IdentityHeaders sets response headers that name the serving build, each
// under the prefix namespace: prefix "Svc" and key "Version" give
// "Svc-Version". A trailing "-" on the prefix is ignored. A key that already
// starts with the prefix (case-insensitively) is used as it is, in the case
// the caller wrote it. RFC 6648 retired the "X-" convention; a prefix of your
// own keeps the names clear of standard and vendor headers.
//
// The header map is copied when the middleware is built.
func IdentityHeaders(prefix string, headers map[string]string) Middleware {
	prefix = strings.TrimSuffix(prefix, "-") + "-"

	type header struct{ name, value string }

	fields := make([]header, 0, len(headers))
	for key, value := range headers {
		name := key
		if !strings.HasPrefix(strings.ToLower(key), strings.ToLower(prefix)) {
			name = prefix + key
		}

		fields = append(fields, header{name: name, value: value})
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out := w.Header()
			for _, field := range fields {
				out.Set(field.name, field.value)
			}

			next.ServeHTTP(w, r)
		})
	}
}
