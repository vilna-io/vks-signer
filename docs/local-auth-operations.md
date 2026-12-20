# Local owner provisioning and recovery

The API requires an explicit `API_AUTH_ALLOWED_ORIGINS` list even when its clients
use only HTTP CLI tools. For example, configure the deployment's actual SPA origin
as `https://signer.example`. Clients without an Origin header remain supported.
The worker has no authentication settings or auth-table grants. Owner activation,
node naming and pairing do not gate worker signing.

On a fresh database migration 000015 records `fresh_pending`. The worker creates
the identity and existing master key; the API only opens them. The API prepares a
random temporary password and its Argon2id verifier outside the transaction, then
writes `.owner-credentials.<user UUID>.tmp` exclusively with mode 0600 in the
existing 0700 signer data directory. It fsyncs the file before committing the
pending `owner` and `provisioned` marker under the singleton lock.

Only the winning, known successful commit permits publication to
`owner-credentials.txt`. Publication uses an atomic same-directory hard link that
refuses any existing name (including a symlink), fsyncs the directory, unlinks the
temporary name and fsyncs the directory again. This replaces an ordinary rename
because ordinary rename can overwrite a racing destination. The filesystem must
support hard links; there is no overwrite fallback. API starts serialize this
local delivery and orphan cleanup with a lock on the directory descriptor, with
no additional lock file. The file contains login, password, expiry and credential
generation `<user UUID>:<credentials version>`; logs contain only its path.

A crash after commit can lose delivery. Restart removes orphan temporary names;
it never derives DB state from a file, rotates a password, or repairs a missing
sentinel/owner. A preexisting final name fails fresh delivery closed. A missing or
stale file for a provisioned owner does not reset credentials. Compare generation
with the database using an administrative connection; do not use file existence
as proof of a valid password. After activation, removal is best effort: a leftover
file cannot reactivate the old password. If delivery was lost or the pending
password expired, use explicit pending-owner recovery below.

## Administrative prerequisites

Stop **both API and signer** before legacy bootstrap, pending-owner reissue or
existing-owner recovery. Save a coherent database backup together with the
existing master key and configuration. Use a separately configured administrative
PostgreSQL connection (`PGSERVICE`, protected `.pgpass`, or your deployment's
existing credential mechanism); do not put database passwords in command history.
Never run these scripts with the runtime API or worker role.

Install the official upstream [Argon2 reference CLI](https://github.com/P-H-C/phc-winner-argon2)
as an administrative prerequisite. It is not a signer runtime dependency or a new
service CLI. The script below uses Bash builtins for secret-bearing `read` and
`printf`, OpenSSL for a random salt, and `psql`. Turn off shell tracing, terminal
recording and command-output capture for this operation.

Before connecting, disable statement, parameter and error-statement logging for
the administrative connection, including managed database/proxy auditing that
might capture COPY data. For PostgreSQL, arrange `log_statement=none`,
`log_min_duration_statement=-1`, `log_duration=off`, `log_min_error_statement=panic`,
`log_parameter_max_length=0` and `log_parameter_max_length_on_error=0` for this
operational connection through the administrator's configuration. Apply the same
policy to extensions such as pgaudit. Do not print verifier files, use psql echo,
include PHC/password in `-v` values, or place them in process arguments.

## Generate a protected verifier

Run the following in an interactive Bash session. Choose the quoted output path
in a private directory and set `expires_at` to a future UTC timestamp under your
operational expiry policy. `phc_file` must be a new file, never a symlink or an
existing file. No example contains an actual credential.

```bash
set +x
umask 077
phc_file="$HOME/private-owner-recovery.phc"
IFS= read -r -p 'Expiry (UTC timestamp): ' expires_at
IFS= read -r -s -p 'New temporary owner password: ' password
printf '\n'
salt=$(openssl rand -hex 16)
set -o noclobber
if ! printf '%s' "$password" |
  argon2 "$salt" -id -v 13 -m 16 -t 3 -p 1 -l 32 -e > "$phc_file"; then
  unset password salt
  printf '%s\n' 'Verifier generation failed; do not continue.' >&2
  return 1 2>/dev/null || exit 1
fi
unset password salt
```

`openssl rand -hex 16` supplies 32 ASCII salt bytes, within the runtime verifier's
16–32 byte salt allowance. The profile is Argon2id v19, 65536 KiB, three passes,
parallelism one and a 32-byte result. `printf` sends the exact password without a
trailing newline. Keep the temporary password in your approved operator secret
store for delivery; recovery SQL receives only its PHC verifier and expiry.

## Legacy rollout and explicit recovery

For legacy rollout, stop both processes and apply all release migrations through
000017 with the DDL role before restarting either process. Migration 000015 adds
local authorization and records `legacy_pending` for an existing identity;
confirm that state with no owner. Migration 000016 adds audit actor metadata,
and migration 000017 adds persisted signing participation completion. Apply the
complete supported migration sequence before restart; do not downgrade after
newer participation/auth state has been written. Use `build/auth/bootstrap-owner.sql`
once. The script rejects fresh databases,
existing owners, missing sentinels and wrong/dirty schema markers. Then start the
worker and API, log in as `owner` with the temporary password, and complete
activation. The initial optional TOTP policy is preserved by bootstrap.

For an existing pending or active owner, use `build/auth/recover-owner.sql`.
This also handles **explicit local preactivation reissue** after delivery loss;
restart never performs reissue. Recovery preserves owner UUID, login and policy,
sets pending/new verifier/expiry, increments credentials version, deletes that
owner's sessions and TOTP (including drafts), and emits only a technical notice.
It preserves master key, identity, pairing, shares, decisions and history.
Every explicit invocation issues a new generation, including a repeated invocation.

Feed the protected verifier through stdin to COPY, not SQL interpolation. Choose
one of the two script paths literally in the command below. Their input is exactly
one tab-separated PHC/expiry row and the COPY terminator. They run a transaction,
lock settings → owner → sessions, validate input, and roll back on any error.
psql history/echo are disabled by the scripts and terse errors suppress COPY
context. `printf` below is the Bash builtin; PHC is never an external argument.

```bash
set +x
umask 077
phc=$(cat "$phc_file")
printf '%s\t%s\n\\.\n' "$phc" "$expires_at" |
  PSQL_HISTORY=/dev/null psql -X --no-password --set=ON_ERROR_STOP=1 \
    -f build/auth/recover-owner.sql
recovery_status=$?
unset phc
if [ "$recovery_status" -ne 0 ]; then
  printf '%s\n' 'Recovery failed; inspect durable state before retrying.' >&2
  return 1 2>/dev/null || exit 1
fi
rm -- "$phc_file"
unset phc_file expires_at recovery_status
```

For bootstrap replace only the script path with
`build/auth/bootstrap-owner.sql`. On success, deliver the separately retained
password privately to the owner; no PHC or password is emitted by SQL. If an old
`owner-credentials.txt` remains, remove it while both processes are stopped; it is
stale after recovery. A local reissue file, if operationally required, must be
created exclusively in the same private directory with mode 0600, reflect the
new UUID/version/expiry, and be delivered through the same protected channel.
Do not reuse the automatic startup file as the source of a recovery credential.

Restart both processes, verify the new temporary login returns
`activation_required`, and complete activation. Old bearer tokens, temporary
passwords and TOTP factors must fail. A failed local credential-file removal does
not change this database-enforced revocation.

## Rollback

An old API exposes unauthenticated management. Before rollback, close management
ingress, stop both processes and restore the coherent database/master-key/config
backup. Verify state and the intended access controls before separately reopening
access. Never restore a database and a different node's master key, or delete a
master key, pairing or shares as part of owner recovery.

## TOTP storage encoding

The API derives a single 32-byte HKDF-SHA256 key from the existing master key,
nil salt and UTF-8 info `vks-signer/auth-totp/v1`, then destroys the root and
identity encryption private buffers before returning custody. Only the identity
signing and typed TOTP capabilities remain. Closing custody destroys the derived
key; the worker never receives it.

The immutable ciphertext envelope is byte `1`, 24 random nonce bytes, then
XChaCha20-Poly1305 ciphertext and tag. AAD concatenates five UTF-8 fields, each
prefixed with its uint32 big-endian byte length: purpose
`vks-signer/auth-totp/v1`, signer UUID.String(), user UUID.String(), generation
UUID.String(), construction version string `1`. Unknown versions, truncated
frames and authentication failures are refused. Draft promotion preserves the
generation and ciphertext. Moving ciphertext between users, generations or
nodes fails authentication.

## Node status access

`GET /v1/status` exposes the same full status projection to fully authenticated
owners and operators. A bearer is required (anonymous requests return 401);
activation, TOTP verification and TOTP setup sessions return 403. Pairing state
reports configured pairing, not live connectivity to the paired coordinator.
`GET /v1/hub-support` has the same access. It shows what the signer worker
last announced to the paired coordinator, the coordinator's answer and the
latest verified support policy, as the worker recorded them. Settings,
Pairing, invitations, audit, users and authentication policy remain
owner-only, including their management mutations.
