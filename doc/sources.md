# Input Sources

Sources produce `core.LogEntry` values for a pipeline. Every source is declared
as a `[[pipelines.plugin_sources]]` entry with an `id`, a `type`, and a
type-specific `config` table. Registered types: `file`, `console`, `random`,
`null`, `tcp_chain`, `http_chain`.

A source publishes its entries a batch at a time, what one read gave and 256
at most. The `random` source does not wait: a full subscriber queue drops the
batch and counts it in `dropped_entries`. That queue is full at `buffer_size`
entries, or 1000 on a source without that option, and holds one batch past
that at most. The others
hold back instead: `console` and `file` read later, and the chain sources
refuse a batch they have no room for, which its sink holds and sends again. A
full pipeline loses no entry at them; the edge counts what it cannot hold, and an
entry a stop cuts off while it waits counts in `dropped_entries`, unless its
source sends it again. What a source promises of an entry's way past it:
[Chaining](chaining.md#delivery-semantics).

---

## file

Tails every file in a directory whose name matches a glob.

```toml
[[pipelines.plugin_sources]]
id   = "app_logs"
type = "file"
[pipelines.plugin_sources.config]
directory         = "/var/log/myapp"
pattern           = "*.log"
check_interval_ms = 100
raw               = false
from              = "end"
position_file     = "/var/lib/logwisp/myapp.places"
```

Options, each as type and default:

- `directory` (string, required): directory to scan; not recursive. A leading
  `~/`, here as in every file or directory option, is the home directory; a
  relative path starts at lw's working directory.
- `pattern` (string, `*`): glob over filenames; `*` and `?` only. A source
  follows 4,096 files at most, the first by name: past that, one WARN, and the
  others matching wait for a watcher to end. Narrow the pattern, or split the
  directory between sources. A file's watcher stops once a scan no longer lists
  it, removed, renamed away or replaced by a directory, and what it holds is
  read.
- `check_interval_ms` (int, `100`): directory rescan interval; minimum `10`.
  An open file is polled every 100 ms whatever this is. A scan reads the whole
  directory, so one that is slow, in a directory of very many files, is
  followed by nine times its length without one.
- `raw` (bool, `false`): never parse a line: the whole line is the message.
- `from` (string, `end`): where a new watcher starts, `end` or `start` of the
  file. From the start, the files are read whole at every start and reload,
  and a chain sink sends them again: lw warns of it, and a `position_file`
  reads them once.
- `position_file` (string, none): a file that keeps how far each file's lines
  were delivered, or dropped at a full sink, for the next start to go on from:
  [below](#keeping-the-place). One source each, in a directory not every user
  can write.

**Behaviour**

- Each matched file gets its own watcher, and its entries the file's base
  name as `Source`.
- A missing directory is waited for: INFO `Waiting for directory`, then
  `Directory readable` once a scan reads it. A directory or file that cannot be
  read is retried at each scan or poll, with WARN `Cannot read directory` or
  `Cannot read file` when the failure starts or changes, not at each retry.
- The file lw's stdout or stderr is redirected to is never followed, with a
  warning: `lw > out.log` in the directory would read its own output back.
- A symbolic link is followed only to a file inside the directory: one leading
  out of it, or an absolute one, is `Cannot read file` with
  `path escapes from parent`. A directory is followed where it is: replaced
  (a release's link swapped), it is opened anew at the next scan.
- A line longer than 1 MiB continues in the next entry, as on the console
  source. A last line still being written waits for its newline and arrives
  whole, however its writer buffers; left unterminated, it is sent as it is
  once the file has not grown for 2 s, and what is appended to it later is
  another entry.
- A new watcher seeks to end-of-file. Without a `position_file` positions live
  in memory only, so a restart, or a reload that rebuilds (a signal, or an edit
  beyond flows), resumes from the current end of each file, and content written
  meanwhile is not read. A file created while lw runs gets its watcher
  at the next scan, so what it gained before then, `check_interval_ms` at
  most, is not read either. `from = "start"` instead reads each file whole
  when its watcher is created, which a process writing beside LogWisp needs, at
  the cost of replaying files already on disk at every restart and rebuild.
  That read ends as lw starts: an `http` sink's stream opened later gets it
  only from the sink's `replay_lines`, and lw warns at start without one.
  Each file has its own watcher, so the lines of several files interleave in
  the order they are read, not by their time.
- A file is followed by its content, not its inode or size. lw keeps the last
  8 lines read (1 KiB at most), matches them only whole (never a line still
  being written), and assumes lines are mostly distinct, as timestamped logs
  are; runs of identical lines can make it resume after a later copy.
  - Appended to, it reads on.
  - Rewritten, in place or by an editor's rename: reading resumes after the
    newest of those lines still in the file's last 64 KiB, wherever lines were
    deleted or inserted before it; inserted lines are not read. Nothing read
    is replayed.
  - None of those lines left (logrotate's `create` or `copytruncate`, a file
    emptied and written again, an edit deleting them all), and no other
    watcher having read the file (below), is a rotation: read from its start,
    after an INFO entry
    `Log rotation detected (#N): the file starts anew` with the file's name as
    `Source`, which reaches every sink (filter `Log rotation detected` out
    where unwanted). What was not read yet of a file `copytruncate` emptied is
    read from its copy first. The NULs it leaves when a writer that does
    not append goes on at its old offset are skipped, unless the file stayed
    empty for a whole poll.
  - While the line read last is missing and the file still changes between
    polls, as when a slow save is rewriting it in place, lw holds that file,
    for 2 s at most, and decides once it settles.
  - Limits: a save appending more than 64 KiB after those lines loses them,
    so it is read from its start. A rewrite still being written after 2 s is
    judged as it stands: read from its start if it has not reached those
    lines yet, else what it writes after that is replayed.
- A watcher keeps its file open, so each followed file holds a descriptor.
  When a rotation renames or removes the file, whatever the archive is
  called, lw reads it to its end before it follows the new file under the
  name, and on while its writer still appends before reopening the name, for
  2 s at most, or a minute with a `position_file`: nothing written before the
  rotation is lost. A file that came and went between two polls is found by its
  archive's name, that of the one before it but for the digits, and read in its
  turn, by their times.
- A rotation that renames in place (a size-capped writer, a numbered logrotate
  chain shifting `app.log.1` to `app.log.2`) puts the same inode back under a
  name `pattern` also matches. The watcher there, new or already following
  that name, resumes where the file was read to: it reads only the tail an
  unfinished read left behind, never the whole archive a second time, and
  the watcher it came from reads it no further. A copy that `copytruncate` puts
  there is told by its lines, and none of them read again.
- A line is parsed as JSON only when it is a non-empty object whose top-level
  keys are all drawn from `time`, `level`, `msg` and `fields` (the four an
  entry can carry), each named once, with any `level` or `msg` a string.
  `time` is read as RFC3339Nano; the read time stands in when it is missing,
  zero or does not parse. Any other line is kept whole as text, so nothing in
  it is dropped. The keys are read before the line is decoded, so a zap,
  slog or logrus line costs a scan of its keys only. `level` is
  kept as written (a filter sees `Error` or `fatal` as is), and a line without
  `level` has none; only text lines get the inference below.
- A text line's level is its first whole word, in any case, naming one:
  `TRACE`; `DEBUG`, `DBG`; `INFO`, `INF`; `WARN`, `WARNING`; `ERROR`, `ERR`,
  `FATAL`. `warning: disk full` is WARN, `INFO retry after error` INFO. The
  console sink paints that word and the http sink's viewer filters on it.
- `raw = true` skips the JSON branch. The line, with its terminator (`\n` or
  `\r\n`) removed, becomes the message. `fields` stays empty, the time is the
  read time, and the level is inferred from the text. Empty lines, and lines
  of NULs only (a sparse file's hole), are skipped.
  With `format.type = "raw"` each line is written back with one `\n`, which
  carries records the envelope cannot hold but is not byte-exact; see
  [Formatters](formatters.md#raw).

### Keeping the place

With a `position_file` a source goes on where it was, after a stop, a reload or a
`kill -9`: it reads what each file it knew held past the place, whatever the name
a rotation gave that by now, then what came after it under the name, then the
file there now. A place moves once the entries before it are done with:
delivered, by the sinks that can say
([Chaining](chaining.md#delivery-semantics)), left out by the flow, or dropped
at a full sink. So what was in flight at a stop comes again.

- `from` is then for the files of the first start with this `directory` and
  `pattern` alone. One found later is new, and read from its start.
- A sink that cannot take an entry, its receiver down or its disk full, holds
  what it has and drops, counted, what its queue has no room for: the place
  moves past that. With `on_full = "wait"` on the sink reading stops instead,
  for its `wait_timeout_ms` at most, and the files are the queue. Keep them as
  long as an outage may last: one
  deleted, compressed or moved out of the directory before it was delivered is
  lost, with WARN `The file read before the start is gone` at the next start,
  which goes on with those that came after it.
- A file is known by its inode and the lines before the place, so neither another
  one under its name nor one that got its inode is taken for it.
- The places are written when they move, every 100 ms at most: 4 KiB a file, in
  place, and `0600` as each holds the last lines before it. A write that fails is a
  WARN `Cannot keep the places read to` and tried again.
- The file is locked, so a second lw, or another source, that names it does not
  start. It is never followed itself.

**Statistics**: `active_watchers`, and `watchers`, one map per followed file:
`directory` (the file's path), `size`, `position`, `entries_read`,
`rotations`, `last_read`. The status report shows that list only as
`watchers_count`.

---

## console

Reads newline-delimited entries from standard input. It is the source of the
built-in `pipe` pipeline, and of every pipeline from flags or variables left
without one: no `--source`, and no preset that brings one.

```toml
[[pipelines.plugin_sources]]
id   = "console"
type = "console"
[pipelines.plugin_sources.config]
buffer_size = 1000
```

Option, as type and default:

- `buffer_size` (int, `1000`): subscriber queue depth.

Lines:
- Each line is one entry, its terminator (`\n` or `\r\n`) removed; the
  formatter writes one back. An unterminated last line is kept.
- Empty lines are skipped; a line of spaces is an entry.
- A line over 1 MiB continues in the next entry; no byte is lost.
- The level is inferred from the line text, and `Source` is set to `console`.

Delivery and lifetime:
- The source drops nothing while its pipeline runs: it waits, so a slow
  pipeline slows the reading of stdin, which runs at most 16 lines ahead.
- One reader serves the process. A reload's new source continues where the old
  one stopped, and no line is read twice, but lines the old pipeline still
  holds at the reload can be lost. Hence at most **one** console source in the
  whole configuration, checked at validation.
- At the end of input the source ends, and with it a pipeline whose sources
  have all ended; lw exits once every pipeline has
  ([CLI](cli.md#built-in-defaults)). Under a supervisor whose stdin is
  `/dev/null` that is at once.

**Statistics**: `ended`, true once standard input has ended.

---

## random

Generated entries, to check a deployment before real logs are wired: paths,
permissions, sinks, chains, and sanitizer policies with `special = true`.

```toml
[[pipelines.plugin_sources]]
id   = "generator"
type = "random"
[pipelines.plugin_sources.config]
interval_ms = 500
jitter_ms   = 0
format      = "txt"
length      = 20
special     = false
```

Options, each as type and default:

- `interval_ms` (int, `500`): emission period.
- `jitter_ms` (int, `0`): each interval varies by up to ±`jitter_ms`/2;
  non-negative, capped at `interval_ms`.
- `format` (string, `txt`): `raw` (message only), `txt` (bracketed line) or
  `json` (JSON object as the message).
- `length` (int, `20`): bytes of random text; `txt` and `json` wrap it in a
  longer message.
- `special` (bool, `false`): with `length` ≥ 3, mix in up to one control byte
  (`\n` and `\r` among them) and a few non-ASCII bytes, often invalid UTF-8.
  `raw` and `txt` carry them as they are; `json` escapes the control byte and
  replaces each invalid byte with U+FFFD.

Levels (`txt` and `json` only) are random among DEBUG, INFO, WARN, ERROR.
`Source` is `random_ID`, ID being the source's `id`.

**Statistics**: `format`, `interval_ms`, `jitter_ms`, `length`, `special`.

---

## null

Nothing; holds a source's place until one is chosen, so a pipeline can be set
up, sinks first, before its source is.

```toml
[[pipelines.plugin_sources]]
id   = "void"
type = "null"
```

No options.

---

## tcp_chain

Listens for the batches upstream LogWisp `tcp_chain` sinks send over their
lasting connections, and answers each. See [Chaining](chaining.md) for the
protocol.

```toml
[[pipelines.plugin_sources]]
id   = "ingest_tcp"
type = "tcp_chain"
[pipelines.plugin_sources.config]
host             = "0.0.0.0"
port             = 15801
buffer_size      = 1000
max_connections  = 0
read_timeout_ms  = 300000
hello_timeout_ms = 10000
trust_node       = true

[pipelines.plugin_sources.config.tls]
enabled        = true
cert_file      = "/etc/logwisp/tls/server.crt"
key_file       = "/etc/logwisp/tls/server.key"
client_auth    = true
client_ca_file = "/etc/logwisp/tls/client-ca.crt"
min_version    = "1.3"

[pipelines.plugin_sources.config.auth]
type         = "mtls"
allow        = ["edge-01", "edge-02"]
node_binding = "force"
```

Options, each as type and default:

- `host` (string, `127.0.0.1`): bind address, IPv4 or IPv6 (`::`); `0.0.0.0`
  or `::` for every interface, where it warns at start without `auth` or
  `acl.allow`. The listener keeps to its family
  ([Networking](networking.md#address-family)).
- `port` (int, required): listen port, 1–65535.
- `buffer_size` (int, `1000`): subscriber queue depth.
- `max_body_bytes` (int, `8388608`): per-batch cap (8 MiB), bounded with the
  other links' as on [http_chain](#http_chain).
- `max_connections` (int, `0`): concurrent connection cap; `0` = unlimited.
- `read_timeout_ms` (int, `300000`): time a connection may pass between
  batches, 5 minutes; `0` = none. An edge idle that long is disconnected and
  reconnects with its next batch.
- `hello_timeout_ms` (int, `10000`): deadline for the hello preamble, and
  under `scram` for the whole login.
- `confirm` (bool, `false`): answer a batch once a sink has it, and with try
  again when that lost it: its sender then sends it again. Off, a batch is
  answered once it is queued.
- `confirm_sink` (string, none): with `confirm` in a pipeline of several sinks,
  the id of the `file` or chain sink whose answer a batch waits for. The others
  get a batch once that one has it, and hold or drop it on their own, as a
  pipeline's sinks do by default; none gets a batch that is sent again. Unset,
  the pipeline's one sink, which the load checks.
- `confirm_timeout_ms` (int, `5000`): with `confirm`, how long a batch may wait
  for that sink; past it the batch is refused for its sender to send again.
- `trust_node` (bool, `true`): `false` overrides the sender's node label with
  its remote address. `auth.node_binding` `assert` or `force` takes over the
  connection label, and `force` the per-entry labels too
  ([Chaining](chaining.md#node-identity)).
- `tls` (table): listener TLS; see [Security](security.md).
- `auth` (table): peer authentication (`mtls` or `scram`) and node binding;
  see [Security](security.md#the-auth-block).
- `acl` (table): `allow` and `deny`, addresses or CIDRs admitted and refused
  before TLS, `proxy_protocol` with `proxy_from` for the client a PROXY header
  names, and `max_connections_per_client`; see
  [Security](security.md#the-acl-block).

For passwords instead of certificates, the `auth` block takes `type = "scram"`
and a `credentials_file`, or one `username` with its `password_file`, and
`client_auth` becomes optional; see
[Password Authentication](security.md#password-authentication-scram).

**Behaviour**

- TLS handshakes run explicitly with a 10 s bound before the preamble is read,
  after the `max_connections` admission check.
- Under `mtls` the certificate is checked before the hello is read, so an
  unauthorized peer never gets a preamble parsed on its behalf. Under `scram`
  the hello opens the login: challenge, proof and final follow on the same
  connection, the whole exchange within `hello_timeout_ms`, and the final is
  sent only once node binding agrees. A source without `scram` answers a hello
  offering credentials with `authentication not enabled`.
- An auth or node-binding refusal is logged ([WARN once a
  minute](security.md#refusals)) and counted in `rejected_conns`. A missing,
  malformed or wrong-version hello is logged the same way (`Rejected chain
  connection`) and not counted in `rejected_conns`;
  under `scram` a malformed or wrong-version one counts in `auth_rejected`. A
  connection over `max_connections` is closed and counted without a log.
- The node label is then resolved by `trust_node` and `auth.node_binding` (see
  [Chaining](chaining.md#node-identity)).
- Each accepted connection gets a session recording its remote address and:
  - `node`, the resolved label
  - under TLS: `tls`, `tls_peer_cn`
  - under auth: `auth_method`, `auth_identity`
  - behind a PROXY header: the proxy as `peer_addr`
- A batch is taken whole or refused, and answered as on
  [http_chain](#http_chain): yes once it is queued, or with `confirm` once its
  sink has it; try again where the pipeline has no room for it whole, the
  bodies held are over their bound, the sink lost it or the source stops. A
  malformed entry *line* is skipped and counted in `parse_errors`; a line over
  1 MiB refuses its batch for good. Each refusal is counted in
  `rejected_batches` and logged, the first a minute, as `Batch refused: ` with
  the reason.
- A frame over `max_body_bytes` is refused for good and its link closed, its
  bytes unread; so is one whose body does not arrive within 30 s.

**Statistics**: `host`, `port`, `tls`, `active_connections`, `rejected_conns`,
`rejected_batches`, `parse_errors`, `tls_handshake_errors`, `trust_node`, and
the [auth and acl keys](#source-statistics).

---

## http_chain

Accepts NDJSON batches POSTed by upstream LogWisp `http_chain` sinks.

```toml
[[pipelines.plugin_sources]]
id   = "ingest_http"
type = "http_chain"
[pipelines.plugin_sources.config]
host            = "0.0.0.0"
port            = 15802
ingest_path     = "/ingest"
buffer_size     = 1000
max_body_bytes  = 8388608
read_timeout_ms = 30000
trust_node      = true

[pipelines.plugin_sources.config.tls]
enabled        = true
cert_file      = "/etc/logwisp/tls/server.crt"
key_file       = "/etc/logwisp/tls/server.key"
client_auth    = true
client_ca_file = "/etc/logwisp/tls/client-ca.crt"

[pipelines.plugin_sources.config.auth]
type         = "mtls"
allow        = ["edge-01", "edge-02"]
node_binding = "force"
```

Options, each as type and default:

- `host`, `port`, `trust_node`, `tls`: as on [tcp_chain](#tcp_chain).
- `auth` (table): as on `tcp_chain`, plus `token_lifetime_ms`, the `scram`
  bearer token lifetime: 10 s to 24 h, `0` = 15 minutes.
- `ingest_path` (string, `/ingest`): endpoint path; it starts with `/`, is
  clean (no `//`, `.` or `..` segment) and holds none of `{`, `}`, `%`, `?`,
  `#`, and `/auth` is reserved for the login.
- `buffer_size` (int, `1000`): subscriber queue depth.
- `max_body_bytes` (int, `8388608`): per-request body cap (8 MiB), and about
  what a request holds in memory until its entries are queued.
  The bodies held at once are bounded together at 64 times this, in
  bytes received: a batch past the bound gets `503`, which the sink retries.
- `read_timeout_ms` (int, `30000`): full request read deadline.
- `confirm`, `confirm_sink`, `confirm_timeout_ms`: as on
  [tcp_chain](#tcp_chain).
- `acl` (table): as on `tcp_chain`, plus `requests_per_second_per_client`.

**Behaviour**

- Only `POST` to `ingest_path` and to `/auth` is routed; other methods get `405`
  with an `Allow` header, and other paths get `404`. `/auth` is the SCRAM login
  and answers `404` unless `auth.type = "scram"`.
- Authorization runs before the body is read, so an unauthorized sender does not
  get to stream `max_body_bytes` into the process. A missing, invalid or expired
  bearer token (`scram`) answers `401`, so the sender logs in again; a refused
  certificate, a certificate that does not match the token's user, and a
  node-binding failure answer `403`. Both are distinct from the `400` used for
  protocol errors, so a sender can tell "not allowed" from "malformed batch".
- A missing or mismatched `X-Logwisp-Protocol` header, and an
  `X-Logwisp-Node` label over 256 bytes or holding a control character, are
  rejected with `400`.
- With `acl.requests_per_second_per_client`, a request over the rate gets `429`
  with `Retry-After`; the sink retries it.
- Batch acceptance is atomic: entries are published only after the body reads
  cleanly end to end. A transfer error, a line over 1 MiB included, rejects the
  whole batch with `400`, or `413` when the body cap is hit; an `http_chain`
  sink drops such a batch (`dropped_batches`) rather than retry it. A malformed
  *line* inside an otherwise clean transfer is skipped and counted in
  `parse_errors`.
- Success is `204 No Content` with `X-Logwisp-Accepted` set to the number of
  entries decoded. It comes once the pipeline's queue has the batch; with
  `confirm`, once the sink it waits for has.
- A batch gets `503`, which the sink retries, where the pipeline has no room for
  it whole, at once, and then publishes nothing; with `confirm`, where the sink
  cannot write it, or not in time, and what is left of it goes no further; and
  where the source stops, past its 2 s bound. Each is counted in
  `rejected_requests` and logged, the first a minute, as `Batch refused: ` with
  the reason. A batch with more entries than `buffer_size` goes in as it fits,
  the rest counted in `dropped_entries`, or, with `confirm`, as room comes. No
  batch waits behind another's.
- Sessions are cached per remote host + authenticated identity, and recreated
  after idle expiry: two identities sharing an address never share one.
  - The node label is the sender's to choose, so it is not in the key: a
    session shows the label of its first batch, each entry keeps its own.
  - The cache holds 65,536 sessions; a sender past them is ingested without
    one until some expire.

**Statistics**: `host`, `port`, `ingest_path`, `tls`, `total_requests`,
`rejected_requests`, `parse_errors`, `cached_sessions`, `trust_node`, and the
[auth and acl keys](#source-statistics).

---

## Source Statistics

Every source reports: `id`, `type`, `total_entries`, `dropped_entries`,
`start_time`, `last_entry_time`, and a type-specific `details` map. The DEBUG
status report spreads `details` into each plugin's line.

Network sources and sinks add the auth and acl keys to `details`:

- `auth`: the method, `none` without an `auth` block; with one also
  - `auth_allowed`, `auth_rejected`; chain sources `node_binding`
  - `mtls`: `auth_identity`, `auth_unrestricted`
  - `scram` listeners: `auth_users`, `auth_throttled`, `auth_busy`,
    `auth_binding_mismatch`, `auth_identity` when bound; on HTTP
    `auth_token_lifetime_ms`; in proxy mode `auth_trusted_proxies`
  - `scram` dialers: `auth_username`, `auth_failures`, `last_auth_error`
- with a non-empty `acl` block: `acl`, `acl_denied`, `acl_limited`,
  `acl_proxy_headers`

