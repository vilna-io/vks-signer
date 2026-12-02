# Paging

Build validated pagination from a typed sort-field vocabulary and explicit limits.

1. Define supported fields and page-size bounds with `Rules`.
2. Bind a collection's default order and validation error with `NewSpec`.
3. Pass client input to `Spec.Build` before constructing a query.
4. Use `PagerSQL` for query parameters and `PagerParams` for response metadata.

`PagerSQL.OrderBy` returns a field name, not an SQL clause. The query layer owns
SQL construction and any tie-breaker ordering.

See the [package API](https://pkg.go.dev/github.com/vilna-io/vks-signer/pkg/gokit/paging)
for types and methods.
