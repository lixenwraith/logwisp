# Operations Guide

Running, monitoring, and maintaining LogWisp.

## Starting

```bash
# a filter: stdin to stdout, exits 0 at the end of input
lw < app.log > copy.log
tail -F app.log | lw --filter include:patterns=ERROR

# a service: the file's pipelines, until SIGINT or SIGTERM
lw -c /etc/logwisp/logwisp.toml
```

lw exits on its own only at the end of input ([CLI](cli.md#built-in-defaults)).
A reload stops the old sinks as shutdown does, so a stalled client,
downstream or console output delays it by up to 2 s.

There is no built-in daemon mode. Run LogWisp in the foreground under a
supervisor — systemd, rc.d, or a container runtime — which is where restart,
log capture, and resource limits belong. See [Installation](installation.md).

A supervisor's stdin is `/dev/null` (systemd's default, `docker run` without
`-i`), where a console source ends at once. So a service defines its
pipelines: a file without `[[pipelines]]` runs the built-in stdin-to-stdout
pipeline and exits 0 at once, which `Restart=on-failure` does not restart and
rc.d restarts every 5 s, and a container configured through variables needs a
`LOGWISP_SOURCE`, or a `LOGWISP_PRESET` with a source of its own
(`aggregator`, or one given a `path`).

**systemd**

```bash
sudo systemctl start logwisp
sudo systemctl status logwisp
sudo journalctl -u logwisp -f
```

**FreeBSD rc.d**

```bash
sudo service logwisp start
sudo service logwisp status
```

## Configuration Changes

### Hot reload

```toml
auto_reload = true
```

or send `SIGHUP` or `SIGUSR1`; the packaged unit and rc.d script send `SIGHUP`
on reload:

```bash
kill -HUP $(pidof lw)
sudo systemctl reload logwisp     # rc.d: sudo service logwisp reload
```

Signals reread the selected TOML file even when `auto_reload` is disabled,
and always rebuild the service. A watched change to flows alone
(`rate_limit`, `filters`, `format`, `heartbeat`) swaps them in place instead,
logging `Configuration reload swapped flows in place`: sources, sinks, their
clients and tokens, and file positions stay, and the next entry takes the new
flows. A flow that does not build logs `Invalid flow in reload configuration,
keeping current service`. A rebuild validates a detached snapshot and builds
a new service **before** tearing the old one down, so a bad configuration
leaves the running service intact. An invalid one is refused as it is read,
watched or signalled, and logs `Failed to read reload configuration` with the
validator's problems as its error, `<key path>: ...` each; so does a file
holding a key lw does not know, and one left without pipelines, emptied or cut
short while it was written, where lw's built-in pipe would take their place.
One whose files fail when its plugins are built (a missing certificate, an
unreadable credentials file) logs `Failed to bootstrap new service, keeping
old service running`.

What reload does *not* do:

- Re-apply `logging.*`, `quiet` or `auto_reload`; they take effect at startup
  only.
- Preserve connections, unless it only swaps flows: every SSE, TCP, and chain
  client is disconnected. Chain sinks reconnect on their own backoff; browsers
  reconnect SSE automatically; raw TCP consumers must retry themselves.
  - The listening sockets stay bound: a client connecting during the rebuild
    waits in the backlog for the new service. An address the new configuration
    drops closes once that service runs.
- Keep bearer tokens, unless it only swaps flows. Each rebuild starts an
  empty token table, so every token is revoked: run `lw auth token` again, and
  browser viewers log in again.
- Notice rotated certificates on its own: certificate files are read at plugin
  construction and `auto_reload` watches only the configuration file, so
  rotation requires `SIGHUP`.

Standard input survives a reload: one reader serves the process, so the new
console source continues where the old one stopped, and no line is read twice.

Plan reloads on a busy relay as you would a restart: a listener on a new
address that fails to bind does so after the old service stopped, and lw
starts the previous configuration again, rebuilt, its clients disconnected
and its files read again per `from`, or on from their `position_file`
([Hot Reload](configuration.md#hot-reload)).

### Checking a configuration

Before a reload, run `lw --check -c FILE` on the edited file: a failed reload
keeps the running service, and `--check` says why without touching it
([CLI](cli.md#usage-patterns)). Where the certificates and secrets it names are
not, as in the repository a configuration is kept in, `--allow-missing` lists
them and passes.

## Monitoring

### Status reporter

Enabled by default with a configuration file (off without one), every 30
seconds. It logs at **DEBUG**, so it produces nothing unless
`logging.level = "debug"` — a common surprise.

```toml
status_reporter = true

[logging]
level = "debug"
```

It emits a service summary and then walks each pipeline, flattening scalar
statistics into log fields and recursing into flow, rate limiter, filter,
source, and sink stats. Each plugin's `details` are spread into its line, so
the auth and TLS rejection counters show up there.

Disable with `status_reporter = false`.

### HTTP status endpoint

When a pipeline has an `http` sink:

```bash
curl -s http://127.0.0.1:8080/status | jq .
```

```json
{
  "endpoints": {
    "status": "/status",
    "stream": "/stream"
  },
  "instance_id": "sse",
  "server": {
    "acl": "none",
    "active_clients": 3,
    "auth": "none",
    "buffer_size": 1000,
    "client_buffer_size": 256,
    "host": "0.0.0.0",
    "max_connections": 32,
    "port": 8080,
    "replay_lines": 0,
    "tls": false,
    "type": "http",
    "uptime_seconds": 8130,
    "write_timeout_ms": 5000
  },
  "service": "LogWisp",
  "statistics": {
    "acl_denied": 0,
    "acl_limited": 0,
    "auth_rejected": 0,
    "dropped_writes": 12,
    "rejected_clients": 0,
    "total_processed": 15234
  },
  "version": "vX.Y.Z"
}
```

This endpoint is scoped to one sink, not to the whole process, and without an
`auth` block it is **unauthenticated**. Bind it to a trusted interface, or
query it with a client certificate or a token from `lw auth token`.

### Metrics worth watching

Each counter, where it is reported, and what a rise means:

- `dropped_entries` (source): downstream cannot keep up with the random
  source, or a chain batch held more entries than `buffer_size`; the
  others hold back while they run: they read slower, and the chain sources
  refuse what they have no room for, so their sinks count the drops at the edge
- `total_dropped` (flow): the rate limit or filters are discarding entries,
  often by intent; `total_filtered` (flow and pipeline) is the filters' share.
  Both go on across a flow swapped in place, while each filter's own counters
  start over
- `total_dropped_by_sink` (pipeline): a sink's input queue is full, which lw's
  log says too, one WARN a minute with the count; the
  console, null, http and tcp sinks wait instead, a `file` or chain sink with
  `on_full = "wait"` too, so theirs count only when shutdown cuts the wait, or
  the sink ends it at its `wait_timeout_ms`.
  Each sink in the pipeline's `sinks` reports its share as `dropped_entries`,
  the status reporter logs it on the sink's line, and `lw --tui` shows it on
  the sink's node
- `dropped_writes` (`tcp` and `http` sinks): a client's queue overflowed,
  because it is too slow or one burst exceeded `client_buffer_size`
- `rejected_conns` (`tcp` sink, `tcp_chain` source), `rejected_clients`
  (`http` sink): `max_connections` is being hit; `rejected_conns` also counts
  auth refusals
- `tls_handshake_errors` (`tcp` sink, `tcp_chain` source): a certificate or
  version mismatch, or scanning
- `parse_errors` (chain sources): malformed entry lines from upstream, each
  skipped
- `reconnects` (`tcp_chain` sink): an unstable link or a flapping downstream
- `dropped_batches` (`http_chain` sink): downstream is rejecting batches
  permanently, or was down when lw stopped, and no source sends them again
- `request_errors` (`http_chain` sink): failed posts, each retried under
  backoff unless refused for good
- `rejected_requests` (`http_chain` source): batches refused for auth,
  protocol version or node binding, a body over `max_body_bytes`, holding
  a line over 1 MiB, or cut short; or with a `503`, which their sender repeats,
  for want of room or because a sink did not write them
- `synthesized` (chain sinks): events reach the sink without structure
- `acl_denied`, `acl_limited` (a listener whose `acl` block sets a rule or
  limit; the `http` status always): connections or requests the address
  rules or PROXY-header checks refused, and those over a per-client limit;
  `acl_proxy_headers` counts the PROXY headers read

## Log Management

LogWisp's own log goes to stderr by default. Without a configuration file lw
logs less ([CLI](cli.md#built-in-defaults)), so a container configured only
through variables passes `LOGWISP_LOGGING_LEVEL=info` (`debug`, with
`LOGWISP_STATUS_REPORTER=true`, for the 30 s statistics); the image sets
neither, as a variable would override a mounted file's value. `lw-deploy.sh`
always passes `-c`, so its nodes log at `info`. To files:

```toml
[logging]
output = "file"
level  = "info"

[logging.file]
directory         = "/var/log/logwisp"
name              = "logwisp"
max_size_mb       = 100
max_total_size_mb = 1000
retention_hours   = 168.0
```

Rotation is automatic on size, with a total-size cap and a retention window.
There is no signal to reopen log files, so do not move files out from under
LogWisp and expect it to reattach — let it rotate, or restart it.

Production level: `info`, or `warn` on a busy relay. Avoid `debug` under load:
the filter stage logs several lines per entry evaluated.

## Performance Tuning

### Buffers

- `total_dropped_by_sink` climbing while the sink is healthy: a burst
  outran its queue; raise `buffer_size`. The file source reads what a file
  gained since its last look, every 100 ms, as one burst, so a `file`,
  `tcp_chain` or `http_chain` sink fed N lines a second from one needs a
  `buffer_size` of N/10 at least. Where files are the only source, have the
  sink wait (`on_full = "wait"`): no burst outruns that. Files read from
  their start are such a burst at every start and reload: a `position_file`
  reads them once
- `dropped_writes` on a network sink:
  - a client slower than the sustained rate: drops are intended
  - a burst above `client_buffer_size`, lost even to a fast reader: keep
    `client_buffer_size` at or above the burst a `drop` rate limit lets
    through, its `burst_entries` (`entries_per_second` when 0)
- the HTTP status endpoint reports both queue bounds beside the counters

```toml
[pipelines.plugin_sinks.config]
buffer_size        = 5000
client_buffer_size = 1024
```

### Rate limiting

```toml
[pipelines.flow.rate_limit]
entries_per_second   = 1000.0
burst_entries        = 2000.0
policy               = "drop"
max_entry_size_bytes = 65536
```

Enforcing `max_entry_size_bytes` needs a rate above 0 and `policy = "drop"`
(a file's default is `pass`); see [Rate limiting](configuration.md#rate-limiting).

### Formatting

`raw` is the cheapest and skips sanitization; `json` costs the most. The
formatter keeps no state between entries: each source's entries go through
the flow on that source's own goroutine, so sources format in parallel.

### Chain batching

`http_chain` trades latency for efficiency. Lower `flush_interval_ms` for
freshness, raise `max_batch_count` and `max_batch_bytes` for throughput. Use
`tcp_chain` when per-entry latency matters.

## Troubleshooting

**Nothing appears at the sink**

Walk the pipeline in order and read the counters: source `total_entries` (is
anything being produced?), flow `total_dropped` (filters or rate limit?),
pipeline `total_dropped_by_sink` and each sink's `dropped_entries` (which
sink backed up?), sink `total_processed`.

**A pipeline stalls behind a sink**

A console sink never drops while its pipeline runs: when its output is slow
(a paused terminal, a full pipe, a stalled log collector) its pipeline waits,
and the pipeline's other sinks with it. Stdin, files and `tcp_chain` links
are read slower, `http_chain` batches are refused for their sinks to retry,
and the random source drops and counts `dropped_entries`. Where a service's
stdout may stall, give it a `file` sink instead. A stop or reload waits on the
output 2 s, then drops the sink's queue with a WARN. A closed stdout pipe ends
lw with `SIGPIPE`.

So does a `file` or chain sink with `on_full = "wait"` while it cannot deliver:
that is what the setting is for, and nothing else waits. The log says which:
`Chain batch delivery failed` on a chain sink, `File sink's writer failed` on a
`file` sink. It lasts `wait_timeout_ms`, a minute unless set: then the sink
lets the pipeline go on (WARN `its pipeline goes on without it`), and holds
what it has and drops what comes, counted, as it does from the start without
`wait`; its siblings go on. Once it delivers the pipeline waits for it again.

**File source reads nothing**

- A watcher seeks to end-of-file when its file is first found, at start or by
  a later scan, so a new file's lines written before that scan are not read.
  Positions are in memory, so a restart, or a reload that rebuilds, re-seeks
  to end, and anything written meanwhile is lost. `from = "start"` reads each
  file whole instead, and replays it on every restart and rebuild. A
  `position_file` does neither ([Sources](sources.md#keeping-the-place)).
- `pattern` is a filename glob with `*` and `?` only, and matching is not
  recursive.
- `check_interval_ms` governs how quickly a *new file* is noticed; tailing an
  open file polls at a fixed 100 ms.
- lw's log says why: INFO `Waiting for directory` while the directory is
  missing, WARN `Cannot read directory` or `Cannot read file` when permissions
  or a service sandbox refuse it, and WARN `Not following lw's own output` for
  the file lw's stdout or stderr goes to.

**High memory use**

Buffers are bounded, so unbounded growth almost always means many buffers:
a queue holds at most 1048576 entries; count each source's and sink's
`buffer_size` (a fixed 1000 on the `file`,
`random` and `null` sources and the `null` sink), clients ×
`client_buffer_size`, and each `http` sink's `replay_lines`. A `tcp_chain` sink
blocked on an unreachable downstream also holds its full input queue.

**Chain link not delivering**

Check `request_errors` and `dropped_batches` on the chain sink, `connected` and
`reconnects` too on a `tcp_chain` one, `rejected_requests` (`http_chain`) or
`rejected_batches` (`tcp_chain`) and `parse_errors` on the source, and remember
`http_chain` waits up to `flush_interval_ms`. For TLS problems see
[Networking](networking.md#troubleshooting).

**Environment variable override has no effect**

Only `LOGWISP_`-prefixed names are read (`LOGWISP_QUIET`,
`LOGWISP_LOGGING_LEVEL`). Array-indexed paths, such as a key inside
`[[pipelines]]`, cannot be set from the environment or the command line;
define whole pipelines there with the
[pipeline flags](cli.md#pipelines) or
[pipeline variables](cli.md#pipeline-variables).

## Security Operations

**Certificate rotation**

```bash
openssl x509 -in /etc/logwisp/tls/relay.crt -noout -enddate
```

Certificates and SCRAM credentials files load at plugin construction, so
rotation is: write the new files, then `kill -HUP`. Startup and every reload
warn at WARN once a certificate is within 30 days of expiry; automate the check
anyway. For passwords see
[rotation and revocation](security.md#rollout-rotation-and-revocation).

**Access review**

With `tls` alone, any certificate signed by the configured `client_ca_file` is
accepted, so "access review" means reviewing what your CA has issued. Add an
`auth` block with an explicit `allow` list, or `scram` with its credentials
file, and the review becomes those files: the identities or users listed there
are the ones that can connect, and removing one plus a `SIGHUP` is the
revocation path. Authorized identities are recorded in session metadata as
`auth_identity`; rejections are counted in `auth_rejected` and logged
([WARN once a minute](security.md#refusals)).
See [Security](security.md#the-auth-block).

**Secret leakage**

Filters are the only redaction mechanism, and they drop whole entries rather
than masking parts of them. See [Filters](filters.md#common-recipes).

## Maintenance

**Upgrades**

1. Run the new binary's `lw --check -c FILE` against the current
   configuration: unknown or renamed keys fail there.
2. Stop the old process, install the new binary, start it. A `self_signed`
   listener makes a new key at every start: give its dialers the new
   `pin_sha256` from its WARN line.
3. Confirm each pipeline started and that counters are advancing.

**Backup**

Configuration files and TLS material are what is worth backing up. The one
runtime state on disk is a `file` source's `position_file`: it belongs to the
files it was made beside, and without it the next start is a first one. All else
is in memory: connections are made anew, and an entry in flight is lost unless
its source sends it again.

**Redundancy**

An edge whose `file` source keeps its places rides out an outage of its relay: the
files hold what the relay has not got ([Chaining](chaining.md#delivery-semantics)).
To keep entries flowing during one, give each edge two chain sinks pointing at two
relays, each in a pipeline of its own, as one that is down would stall the other,
and accept that this duplicates entries downstream.
