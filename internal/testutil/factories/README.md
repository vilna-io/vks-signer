# factories

Value factories for tests, grouped by aggregate. Constructors create valid,
unique values without provisioning databases or other runtime resources.

## The boundary

Randomize values, not fixture structure: identifiers, derived hex values, and
amounts follow the domain's constructors and validity rules.

Keep these fixtures local to their tests:

- Fixed identifiers and timestamps used in deterministic assertions.
- Identity-bound rosters, which need real key pairs and a specific signer.
- Different state-machine arrangements, roster structures, or lifecycle windows.
