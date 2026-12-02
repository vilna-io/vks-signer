# secretbuf

`secretbuf` owns plaintext bytes with an explicit lifetime.

Usage rules:

- `Wrap` transfers ownership; the caller must retain no second slice.
- The owner calls `Zero` on every return path.
- `Bytes` is borrowed and must not outlive the operation.
- Formatting is redacted and JSON serialization is refused.
- Go zeroization does not prove the runtime made no copies.
