# Environment Variables

## APIEnv

APIEnv is the complete environment read by the API process.

 - Auth configures local authentication and permitted SPA origins.
   - `API_AUTH_TEMP_PASSWORD_TTL` (default: `24h`) - TempPasswordTTL bounds a newly issued temporary password.
   - `API_AUTH_SESSION_TTL` (default: `12h`) - SessionTTL is the absolute full-session lifetime.
   - `API_AUTH_SESSION_IDLE_TTL` (default: `30m`) - SessionIdleTTL cannot exceed the full-session lifetime.
   - `API_AUTH_LIMITED_SESSION_TTL` (default: `10m`) - LimitedSessionTTL cannot exceed the full-session or temporary-password lifetime.
   - `API_AUTH_TOTP_DRAFT_TTL` (default: `5m`) - TOTPDraftTTL cannot exceed the limited-session lifetime.
   - `API_AUTH_ALLOWED_ORIGINS` (comma-separated) - AllowedOrigins is an explicit comma-separated list of HTTP(S) SPA origins, without paths or wildcards.
 - 
   - `SIGNER_HUB_PLAINTEXT` (default: `false`) - Plaintext explicitly permits an unencrypted local development endpoint.
Production connections verify TLS certificate and endpoint name by default.
   - `SIGNER_HUB_CA_FILE` - CAFile optionally adds PEM trust roots for the coordinator certificate. Empty uses
system roots. It cannot be combined with plaintext and never disables name verification.
 - 
   - `API_DATABASE_URL` (**required**, non-empty) - URL is the API-role PostgreSQL connection URL.
 - 
   - `SIGNER_API_ADDRESS` (**required**, non-empty, default: `127.0.0.1:8080`) - Address is the host and TCP port on which the API process will listen.
   - `SIGNER_API_READ_TIMEOUT` (default: `5s`) - ReadTimeout bounds reading one whole inbound request, body included. It
also stands in for the header deadline: net/http falls back to this value
when ReadHeaderTimeout is unset, so a client dribbling headers is bounded
here and no second field declares it.
   - `SIGNER_API_IDLE_TIMEOUT` (default: `120s`) - IdleTimeout is how long a kept-alive connection may sit between requests.
It is declared rather than left unset, because net/http then reuses
ReadTimeout for it — a keep-alive window chosen for a different question.
   - `SIGNER_API_SHUTDOWN_DELAY` (default: `5s`) - ShutdownDelay keeps accepting requests after readiness withdrawal while
routing layers remove this instance. Unlike the drain timeout, it is
always spent in full.
   - `SIGNER_API_SHUTDOWN_TIMEOUT` (default: `15s`) - ShutdownTimeout bounds the subsequent graceful drain. It must outlast
the request budget plus write headroom; together with ShutdownDelay,
it must fit inside the orchestrator's termination grace period.
 - 
   - `API_HTTP_REQUEST_TIMEOUT` (default: `10s`) - RequestTimeout bounds handlers through their request context. The server
derives its write timeout from this budget plus response headroom.
Bootstrap warns if the configured graceful drain is shorter.
   - `API_HTTP_CONCURRENCY` (default: `256`) - MaxInFlight caps concurrent requests; excess requests receive 503
immediately instead of waiting for an admission slot. A request holds a
connection of the API_DATABASE_URL pool only while it queries, so the pool
is sized in that URL on its own and may be smaller than this number.
The former name, API_HTTP_MAX_IN_FLIGHT, is still read, with a warning.
 - 
   - `POSTGRES_CONNECT_TIMEOUT` (default: `5s`) - ConnectTimeout bounds connecting to PostgreSQL or PgBouncer.
   - `POSTGRES_ACQUIRE_TIMEOUT` (default: `5s`) - AcquireTimeout bounds waiting for a free local pool connection.
   - `POSTGRES_QUERY_TIMEOUT` (default: `35s`) - QueryTimeout bounds SQL I/O through result consumption; earlier caller
deadlines and cancellation still apply.
   - `POSTGRES_STARTUP_TIMEOUT` (default: `10s`) - StartupTimeout bounds opening the pool and its initial ping.
 - 
   - `SIGNER_DATA_DIR` (**required**, non-empty) - Dir is the directory containing the root master key and other local data.
   - `SIGNER_IDENTITY_SHUTDOWN_TIMEOUT` (default: `5s`) - ShutdownTimeout bounds in-process secret zeroization during shutdown.
 - 
   - `HEALTH_PORT` (default: `8002`) - Port is the probe server's listen port (startupz/livez/readyz). Zero
binds an ephemeral port, which is what tests use.
 - 
   - `METRICS_PORT` (default: `8012`) - Port is the metrics server's listen port. The path is fixed in code at
/metrics: a per-deployment path is a scrape config that drifts from the
binary that changed it. Zero binds an ephemeral port, which is what
tests use.
 - 
   - `SENTRY_DSN` - DSN is the operator-managed error destination. Empty disables reporting.
   - `SENTRY_ENVIRONMENT` (default: `development`) - Environment selects the deployment bucket and refuses misspelled names.
   - `SENTRY_SAMPLE_RATE` (default: `1`) - SampleRate is the fraction of reports that leave the process, from 0 to 1.
It is range-checked because the client's own option clamps an out-of-range
value in silence and reads 0.0 as 1.0, so 0 for "off" would mean the
opposite. Here 0 means off: no client is built, the branch an unset DSN takes.
 - 
   - `OTEL_TRACES_ENDPOINT` - Endpoint is the full URL spans are posted to, path included
(http://collector:4318/v1/traces), and reaches the exporter untouched.
Unset means no exporter: the tracer still runs, so trace ids reach the logs
and the process joins the traces of the services that call it. Set, it has to
be an absolute http or https URL, checked at load because the exporter would
not complain about a malformed one.
 - 
   - `LOG_LEVEL` (default: `info`) - Level is the minimum severity logged, trace (-1) through error (3).
zerolog accepts fatal, panic and disabled as well, and all three silence
the process including its own startup lines, so the range check turns a
deployment typo into a loud boot failure instead of a mute binary.
 - 
   - `SIGNER_PAIRING_ATTEMPT_TTL` (default: `15m`) - AttemptTTL caps how long a pending pairing — and the enrollment
token inside it — may live in this process's memory. It is a ceiling on
top of the coordinator's own token expiry, never an extension of it: the attempt
ends at whichever comes first.

## SignerEnv

SignerEnv is the complete environment read by the signer process.

 - 
   - `SIGNER_HUB_PLAINTEXT` (default: `false`) - Plaintext explicitly permits an unencrypted local development endpoint.
Production connections verify TLS certificate and endpoint name by default.
   - `SIGNER_HUB_CA_FILE` - CAFile optionally adds PEM trust roots for the coordinator certificate. Empty uses
system roots. It cannot be combined with plaintext and never disables name verification.
 - 
   - `SIGNER_DATABASE_URL` (**required**, non-empty) - URL is the signer-role PostgreSQL connection URL.
 - 
   - `POSTGRES_CONNECT_TIMEOUT` (default: `5s`) - ConnectTimeout bounds connecting to PostgreSQL or PgBouncer.
   - `POSTGRES_ACQUIRE_TIMEOUT` (default: `5s`) - AcquireTimeout bounds waiting for a free local pool connection.
   - `POSTGRES_QUERY_TIMEOUT` (default: `35s`) - QueryTimeout bounds SQL I/O through result consumption; earlier caller
deadlines and cancellation still apply.
   - `POSTGRES_STARTUP_TIMEOUT` (default: `10s`) - StartupTimeout bounds opening the pool and its initial ping.
 - 
   - `SIGNER_DATA_DIR` (**required**, non-empty) - Dir is the directory containing the root master key and other local data.
   - `SIGNER_IDENTITY_SHUTDOWN_TIMEOUT` (default: `5s`) - ShutdownTimeout bounds in-process secret zeroization during shutdown.
 - 
   - `SIGNER_HUB_DIAL_TIMEOUT` (default: `10s`) - DialTimeout bounds establishing the channel and the stream. It never
bounds the session that follows.
   - `SIGNER_HUB_HANDSHAKE_TIMEOUT` (default: `10s`) - HandshakeTimeout bounds waiting for the coordinator's signed hello.
   - `SIGNER_HUB_HEARTBEAT_INTERVAL` (default: `10s`) - HeartbeatInterval is how often this signer beats, and how often it
checks how long the coordinator has been silent.
   - `SIGNER_HUB_HEARTBEAT_TIMEOUT` (default: `30s`) - HeartbeatTimeout is how much silence a session tolerates before
treating the connection as dead. It must be strictly greater than the
interval above, or a single late beat ends a healthy session -- and
that relation is checked rather than trusted, because the two values
come from different lines of an environment file.
   - `SIGNER_HUB_BACKOFF_INITIAL` (default: `1s`) - BackoffInitial and BackoffMax bound the reconnect delay, which is
exponential between them and jittered inside each step. It starts over
only after a session that lasted one heartbeat interval. The maximum
must not be below the initial value: the growth stops at the maximum,
so an inverted pair would make the FIRST delay the longest one and the
bound would name a window nothing is inside.
   - `SIGNER_HUB_BACKOFF_MAX` (default: `30s`) - The relation to BackoffInitial that makes this the maximum is enforced
by the validate tag; the comment above explains why it must hold.
   - `SIGNER_HUB_REFUSED_RETRY` (default: `1h`) - RefusedRetry is how long the worker waits before connecting again after
the Hub refused this release with a signed refusal that verified. The
process keeps running and retries at this interval, so a Hub whose
support policy changed admits it without a restart.
   - `SIGNER_HUB_POLICY_MIN_INTERVAL` (default: `10m`) - PolicyMinInterval is the least time between two fetches of the Hub's
signed support policy. The worker fetches it after each
handshake, accepted or refused, and skips a fetch that would start
sooner than this after the last one.
   - `SIGNER_MPC_QUEUE_CAPACITY` (default: `64`) - MPCQueueCapacity bounds the ordered relay ingress.
   - `SIGNER_BACKUP_QUEUE_CAPACITY` (default: `16`) - BackupQueueCapacity bounds the backup frames a session holds for its
backup strand, the one being handled included. A frame the queue cannot
take is dropped: the Hub repeats a backup frame that is still due, and
a dropped abort of a transfer try is not repeated and costs nothing,
since the try still ends when it is replaced or its window ends. The
memory the queue may hold is this many frames of at most 4 MiB each, so
it is capped at 256.
   - `SIGNER_BACKUP_KEY_PASS_INTERVAL` (default: `60s`) - BackupKeyPassInterval is how often the backup strand issues the
recovery keys that are due and announces the ones the session has not
announced yet, after the pass it runs when a session starts.
   - `SIGNER_SESSION_DRAIN_TIMEOUT` (default: `10s`) - DrainTimeout bounds each step of the bounded shutdown sequence.
 - 
   - `SIGNER_EXPIRY_SWEEP_INTERVAL` (default: `10s`) - Interval is the pause between two sweeps. It is also how late a lapsed
window can read as still open on the management API, so keep it short;
the decision endpoints refuse a lapsed window on their own regardless.
   - `SIGNER_EXPIRY_SWEEP_BATCH_SIZE` (default: `200`) - BatchSize caps how many rows of each kind one statement retires. A sweep
repeats until a batch comes back short, so this bounds the lock time and
the transaction size of one statement, not the work of one sweep.
   - `SIGNER_EXPIRY_SWEEP_TIMEOUT` (default: `30s`) - Timeout bounds one statement of the sweep, so a wedged database ends the
pass and the next interval tries again.
 - 
   - `HEALTH_PORT` (default: `8003`) - Port is the probe server's listen port (startupz/livez/readyz). Zero
binds an ephemeral port, which is what tests use.
 - 
   - `METRICS_PORT` (default: `8013`) - Port is the metrics server's listen port. The path is fixed in code at
/metrics. Zero binds an ephemeral port, which is what tests use.
 - 
   - `SENTRY_DSN` - DSN is the operator-managed error destination. Empty disables reporting.
   - `SENTRY_ENVIRONMENT` (default: `development`) - Environment selects the deployment bucket and refuses misspelled names.
   - `SENTRY_SAMPLE_RATE` (default: `1`) - SampleRate is the fraction of reports that leave the process, from 0 to 1.
It is range-checked because the client's own option clamps an out-of-range
value in silence and reads 0.0 as 1.0, so 0 for "off" would mean the
opposite. Here 0 means off: no client is built, the branch an unset DSN takes.
 - 
   - `OTEL_TRACES_ENDPOINT` - Endpoint is the full URL spans are posted to, path included
(http://collector:4318/v1/traces), and reaches the exporter untouched.
Unset means no exporter: the tracer still runs, so trace ids reach the logs
and the process joins the traces of the services that call it. Set, it has to
be an absolute http or https URL, checked at load because the exporter would
not complain about a malformed one.
 - 
   - `LOG_LEVEL` (default: `info`) - Level is the minimum severity logged, trace (-1) through error (3).
zerolog accepts fatal, panic and disabled as well, and all three silence
the process including its own startup lines, so the range check turns a
deployment typo into a loud boot failure instead of a mute binary.

