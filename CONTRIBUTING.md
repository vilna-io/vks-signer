# Contributing

Open a pull request with the problem, behavioral change and relevant verification evidence. Keep changes scoped; do not change protocol bytes, required-participant policies, authorization or storage semantics as incidental cleanup.

Use [development commands](docs/development.md) from the repository root. Run `mise run check`, `mise run check:database` and relevant native tests before requesting review. Database checks create a disposable PostgreSQL container; never supply production credentials. Regenerate outputs through `mise run generate`, not manual changes to vendor or generated bindings.

Describe untested platforms and unavailable prerequisites explicitly. A successful build is not evidence that a cryptographic ceremony or process startup worked. Do not include secrets, key material, enrollment tokens or private deployment details in issues, logs or test artifacts. Do not disclose vulnerabilities in public issues; a verified private reporting channel must be established before public publication.
