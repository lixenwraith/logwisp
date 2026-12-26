# Output Sinks

Sinks consume `core.TransportEvent` values — a formatted `Payload` plus the
original structured `Entry` — and deliver them somewhere. Each sink is declared
as a `[[pipelines.plugin_sinks]]` entry with an `id`, a `type`, and a
type-specific `config` table.

Registered types: `console`, `file`, `http`, `tcp`, `null`, `tcp_chain`,
`http_chain`.

Dispatch waits for a `console` sink, so a slow reader paces the whole pipeline,
sibling sinks included. It waits for the `null`, `http` and `tcp` sinks too,
which wait on nothing: `null` discards at once, and `http` and `tcp` drop an
entry only for a client whose queue is full. Any other sink whose input queue
is full drops the events offered, for itself only, counted as its
`dropped_entries` in the pipeline's statistics, summed as the pipeline's
`total_dropped_by_sink`, and told in lw's log: WARN `Entries dropped at a sink's
full queue`, one a minute at most with how many since the last. Events are
offered a batch at a time, 256 at most: a queue under its `buffer_size` takes a
batch whole, and a full one none of it.

`on_full = "wait"` on a `file` or chain sink makes dispatch wait for it too, for
no longer than `wait_timeout_ms` while it delivers nothing. Nothing else does:
an entry whose source asks what became of it, a `file` source's with a
`position_file` or a chain source's with `confirm`, is dropped at a full queue
as any other, counted, and done with. The `file` and chain sinks answer for one
they take once it is written or delivered:
[Chaining](chaining.md#delivery-semantics).

The `console`, `file`, `http` and `tcp` sinks write what is
queued at once: whole entries, up to 4 KiB a write (a longer entry goes alone),
so a burst costs one write and not one per entry, and a Linux pipe takes each
whole.

---

## console

Writes formatted payloads to stdout or stderr. It is the sink of the built-in
`pipe` pipeline, and of every pipeline from flags or variables that gets no
sink from `--sink`, `LOGWISP_SINK` or its preset.

```toml
[[pipelines.plugin_sinks]]
id   = "console"
type = "console"
[pipelines.plugin_sinks.config]
target      = "stdout"
buffer_size = 1000
escape      = "auto"
color       = "auto"
```

Options, each as type and default:

- `target` (string, `stdout`): `stdout` or `stderr`; `split` exists only for
  lw's own log (`logging.output`).
- `buffer_size` (int, `1000`): sink input queue depth.
- `escape` (string, `auto`): write control characters as `<hex>` of their
  bytes, `ESC` as `<1b>`: `auto` when the output is a terminal, `always`, or
  `never`.
- `color` (string, the top-level `color`, itself `auto`): paint each line's
  stamp, level, source and fields: `auto` on a terminal with `NO_COLOR` empty
  or unset and `TERM` not `dumb`, `always`, or `never`.

Payloads are written as the formatter made them, one record per line.

- Escaping: a log line must not drive the terminal that shows it (cursor and
  screen control, title changes, OSC 52 clipboard writes, bidi spoofing).
  Escaped: every C0 control but tab; DEL and the C1 controls; the bidi
  controls; the line and paragraph separators; invalid UTF-8. Other invisible
  characters, such as the joiners emoji and Indic scripts need, are kept.
  `never` keeps an application's own ANSI colours; under `auto`, pipes and
  files get the bytes unchanged.
- Color: the parts of a line that name its roles are painted where the
  format, raw, txt or json, wrote them; messages and other values keep the
  terminal's color.
  - Time, grey: the stamp a line starts with (RFC 3339, `2006-01-02
    15:04:05,000`, Go's `2006/01/02 15:04:05`, syslog's `Jan _2 15:04:05`, a
    time of day) and a time key's value.
  - Level, by the names the [sources](sources.md#file) read: the word after
    the stamp when it names one, a level key's value, else the first word
    naming the entry's level. `DEBUG` cyan (blue is hard to read on black),
    `INFO` green, `WARN` yellow, `ERROR` bold red, `TRACE` grey.
  - Source, magenta: the label txt writes after the level (`node/source`),
    syslog's `host program[pid]`, a tag key's value.
  - Fields of key=value pairs and JSON objects: keys cyan, `=` and JSON's
    punctuation grey. Time, level and tag keys are those the live view reads
    (`ts`, `severity`, `logger`, ...).
  - The colors are ANSI 16, so the terminal's theme picks the shades and a
    Linux or BSD text console renders them; grey is color 8, which a theme
    such as Solarized dark draws in its background color.
  - The codes are the sink's own, written after escaping, into whatever the
    format makes, JSON included: for output another program parses keep
    `auto` or `never`, not `always`.
- Backpressure: the sink never drops while its pipeline runs; a stop or
  reload can drop entries still in flight (`total_dropped_by_sink`). When its
  output is slow (a slow reader, a paused terminal, a stalled log collector)
  the pipeline waits for it, with its other sinks. A service whose stdout may
  stall writes to a `file` sink instead. A closed stdout pipe ends lw with
  `SIGPIPE`, as it ends `cat`. Entries a failed write loses (a hung-up
  terminal, a full disk) count in `write_errors`; each new error is logged
  once.
- On stop it writes what is queued, giving its output 2 s: past that the
  write in progress ends when the output takes it, and the rest of the queue
  is dropped with a WARN naming how many entries it held.

**Statistics**: `target`, `buffer_size`, `escape`, `color`, `write_errors`.

---

## file

Rotating file writer.

```toml
[[pipelines.plugin_sinks]]
id   = "archive"
type = "file"
[pipelines.plugin_sinks.config]
directory         = "/var/log/logwisp"
name              = "output"
max_size_mb       = 100
max_total_size_mb = 1000
min_disk_free_mb  = 100
retention_hours   = 168.0
buffer_size       = 1000
flush_interval_ms = 100
```

Options, each as type and default:

- `directory` (string, **required**): output directory. The sink writes
  `NAME.log` and rotates it to `NAME_YYMMDD_HHMMSS.log`, adding
  `_1`, `_2`, ... when that name is taken. The limits below count and delete
  only these files, so file sinks, lw's own log and other programs can share
  the directory. What it creates of the path is `0750`, its files `0640`, the
  umask aside. It refuses to start
  in a directory every user can write, where another could plant `NAME.log`
  as a link, and when `NAME.log` is a link, a FIFO or anything but a regular
  file.
- `name` (string, **required**): file name base. A file sink with the
  directory and name of lw's own log, or of another file sink, is refused at
  load: both would rotate the same files.
- `max_size_mb` (int, `100`): rotate when the active file reaches this size.
- `max_total_size_mb` (int, `1000`): above this total, the sink's oldest files
  are deleted; at least `max_size_mb`, as a file past the total alone would
  be deleted whole.
- `min_disk_free_mb` (int, `100`): the sink's oldest files are deleted to
  keep this much space free, and nothing is written while that fails. `0`
  means none, filling the disk, and a negative value means `100`.
- `retention_hours` (float, `168.0`): the sink's files older than this are
  deleted; `0` keeps them.
- `buffer_size` (int, `1000`): sink input queue depth, and the depth of the
  internal writer's queue, which drops when full. A record there holds the
  entries queued together, up to 4 KiB of them. A record dropped there,
  refused by the disk, or deleted with a file it took past `max_total_size_mb`
  alone, counts in `dropped_records`, and `total_processed` still counts its
  entries. At most `1048576`.
- `on_full` (string, `drop`): what a full queue does: `drop` the entries,
  counted, or `wait`, and with it the whole pipeline. A sink that waits has
  every entry in the file before it takes the next, and hands the writer none
  to drop.
- `wait_timeout_ms` (int, `60000`): with `on_full = "wait"`, how long the
  pipeline waits while the disk refuses every write. Past it the sink lets the
  pipeline go on, with a WARN, and its full queue drops as any other, until it
  writes again. `0` waits without end: an outage then stops the pipeline for
  as long as it lasts, and all it held back comes at once after it.
- `flush_interval_ms` (int, `100`): forced flush interval: the file is synced
  to disk at most this often, and only when written since; an idle sink makes
  no fsync calls.

The sink drives an internal writer configured for raw output with timestamps and
levels disabled, so what lands on disk is exactly the formatted payload. On stop
it writes what is queued before closing the file.

Entries whose source asks after them, and every entry of a sink that waits,
are written up to 32 KiB at a time, and delivered once the file has them: whole,
or not at all, so that they can be written again. While the disk refuses them
the sink holds them and tries every 250 ms, the disk looked at anew each time,
and its queue fills behind them: `on_full`. A chain source that confirms is
told instead, at once and until the next try, and its sender sends them
again. Neither counts as dropped. A write that failed partway is cut off the
file again: whoever follows the file may see it shorten by those lines.

What the writer fails at, a rotation or a disk short of `min_disk_free_mb`, is a
WARN `File sink's writer failed` in lw's log, the first in a minute. A rotation
that fails is tried again: until one succeeds the sink writes on in the file it
could not rename, or, while none can be made, drops (`dropped_records`) what no
source asks after.

**Statistics**: `directory`, `name`, `dropped_records`.

---

## null

Discards; holds a sink's place until one is chosen, so a pipeline can be set
up before its sink is. It counts entries and bytes (`total_processed`,
`total_bytes`), what is queued at stop included, so it also isolates a
source or flow when measuring it.

```toml
[[pipelines.plugin_sinks]]
id   = "discard"
type = "null"
```

No options. The input queue is fixed at 1000; a full one makes the pipeline
wait, which costs nothing as it empties at once, rather than count a drop.

---

## http

Server-Sent Events stream, a JSON status endpoint, and a browser viewer.

```toml
[[pipelines.plugin_sinks]]
id   = "sse"
type = "http"
[pipelines.plugin_sinks.config]
host               = "0.0.0.0"
port               = 8080
stream_path        = "/stream"
status_path        = "/status"
buffer_size        = 1000
client_buffer_size = 256
write_timeout_ms   = 5000
max_connections    = 0

[pipelines.plugin_sinks.config.tls]
enabled        = true
cert_file      = "/etc/logwisp/tls/server.crt"
key_file       = "/etc/logwisp/tls/server.key"
client_auth    = true
client_ca_file = "/etc/logwisp/tls/client-ca.crt"

[pipelines.plugin_sinks.config.auth]
type  = "mtls"
allow = ["viewer-01"]
```

Options, each as type and default:

- `host` (string, `127.0.0.1`): bind address, IPv4 or IPv6 (`::`); `0.0.0.0`
  or `::` for every interface, where it warns at start without `auth` or
  `acl.allow`. The listener keeps to its family
  ([Networking](networking.md#address-family)).
- `port` (int, **required**): listen port.
- `stream_path` (string, `/stream`): SSE endpoint, matched exactly (`/logs/`
  does not answer `/logs/x`); it starts with `/`, is clean (no `//`, `.` or
  `..` segment) and holds none of `{`, `}`, `%`, `?`, `#`.
- `status_path` (string, `/status`): status endpoint, under the same rules;
  differs from `stream_path`.
- `buffer_size` (int, `1000`): sink input queue depth.
- `client_buffer_size` (int, `256`): per-client send queue depth.
- `write_timeout_ms` (int, `5000`): per-write deadline; `0` = none. A viewer
  that cannot take one event in time is dropped; EventSource reconnects.
- `max_connections` (int, `0`): concurrent stream cap; `0` = unlimited. A
  stream past it gets `503` and counts in `rejected_clients`.
- `replay_lines` (int, `0`; `1000` from the `serve` preset): the last entries
  a new stream gets after its `connected` and `backlog` events, before the
  live ones, so a browser opened late sees a backlog; `0` = none, at most
  `1048576`. The sink holds them, so their size counts toward lw's memory.
- `login_page` (bool, `false`): only for `scram` behind
  `auth.trusted_proxies`, where browsers log in (an error elsewhere): the
  login page at `/auth/login`.
- `viewer_page` (bool, `false`): the same, the live viewer at `/auth/view`
  after a login; needs `login_page`. Without auth, or under `mtls`, the
  viewer is always at `/`, with neither key.
- `tls` (table): listener TLS; see [Security](security.md).
- `auth` (table): client authentication (`mtls` or `scram`); see
  [Security](security.md#the-auth-block).
- `acl` (table): `allow` and `deny`, addresses or CIDRs admitted and refused
  before TLS, `proxy_protocol` with `proxy_from` for the client a PROXY header
  names, and the per-client `max_connections_per_client` and
  `requests_per_second_per_client`; see [Security](security.md#the-acl-block).

**Behaviour**

- Only `GET` (and `HEAD` on `status_path`) is routed to the two paths;
  anything else gets `405`, including `HEAD` on `stream_path`. A stream is a
  body, and a client registered to have its body discarded never reads and
  never leaves.
- With an `auth` block, one middleware gates **both** endpoints, with no body
  detail in a refusal. Under `mtls` a refused certificate gets `403`. Under
  `scram` a client logs in at `POST /auth`, which sits outside the gate (see
  [`lw auth token`](cli.md#lw-auth)), and sends
  `Authorization: Bearer <token>`; a missing, invalid or expired token gets
  `401` with `WWW-Authenticate`, a certificate that does not match the token's
  user `403`. A stream is checked when it connects and outlives its token; a
  rebuild ends it. `/auth` and every path under it are reserved.
- With `auth.trusted_proxies` (proxy mode) the sink sits behind a site's
  TLS-terminating reverse proxy: only the proxies may connect, browsers log in
  through `/auth/login` or the site's own copy of `/auth/scram.js`, and stream
  and status also accept the `logwisp_session` cookie. See
  [Browsers behind a TLS-terminating proxy](security.md#browsers-behind-a-tls-terminating-proxy).
- `GET /` answers `303` to `auth/view`, a relative `Location` that a proxy
  prefix keeps, wherever a browser can read the stream:
  - without auth, over plain http too: the viewer needs no secure context, so
    `http://ADDRESS:PORT/` works;
  - under `mtls`, with the browser's client certificate (`openssl pkcs12
    -export -in NAME.crt -inkey NAME.key -out NAME.p12` imports it);
  - in proxy mode with `viewer_page`, or to `auth/login` with `login_page`
    alone;
  - never under `scram` on the sink's own TLS, which a browser cannot log in
    to: `/` is refused like any other path;
  - an endpoint at `/` keeps the root, and the viewer stays at `/auth/view`.
  The viewer starts with the `replay_lines` backlog, says how many earlier
  entries it did not get, holds one stream against `max_connections`, and
  says so when all are taken (`server full`). Its search keeps the lines
  containing a text, in any case unless its `Aa` toggle matches case, and its
  level list the entries at or above a level, read as the sources read it.
  It keeps the newest 5000 lines, and draws what arrived once a frame, so a
  burst costs one layout.
- Refusals are logged ([WARN once a minute](security.md#refusals)) and counted
  in `auth_rejected`. The authorized
  identity is recorded in the client's session as `auth_method` /
  `auth_identity`.
- Stream responses carry `Content-Type: text/event-stream`,
  `Cache-Control: no-cache` and `X-Accel-Buffering: no`. On connect the client
  receives an `event: connected` frame carrying its client id, session id,
  sink instance id, endpoint paths, and `client_buffer_size` (as
  `buffer_size`). An `event: backlog` frame follows once the client is
  registered: `replayed`, the `replay_lines` entries sent next, and `missed`,
  the entries before them that the sink kept none of.
- Payloads are framed per the SSE spec, one `data:` line per line break in the
  payload (CRLF, LF or a lone CR), so multi-line entries stream correctly and
  no entry can inject an `event:`, `id:` or `retry:` field.
- The server sets no `WriteTimeout` (that would kill long-lived streams);
  per-write deadlines come from `write_timeout_ms` via `http.ResponseController`
  and cover the connected frame, every write of entries, and the idle comment.
- Every stream gets an SSE comment every 15 s. It refreshes the client's
  session and is how a peer that stopped reading is noticed.
- A client whose send queue is full has the events offered it dropped
  (`dropped_writes`); it is not disconnected. A `dropped_writes` that rises while
  no client is behind is a burst larger than `client_buffer_size`, not
  backpressure: size the queue at or above whatever burst the pipeline's
  `rate_limit` releases at once.
- A client is registered only once its connected frame has flushed, so the
  broker never queues into a buffer whose reader has not started.
- Only the idle comment refreshes a stream's session. Clients whose session
  has been idle-expired by the session manager are evicted by the broker at
  the first entry their full queue cannot take, a write they block included.
  That reaches only a peer that has stopped accepting bytes on a sink set to
  `write_timeout_ms = 0`.
- On shutdown (a reload too), each stream writes its queue and what remains
  of the sink's input, then
  `event: disconnect / data: {"reason":"server_shutdown"}`, on its own and
  within `write_timeout_ms`, at most 2 s; a client still behind is cut then,
  and one that stopped reading costs the others nothing.
- HTTP/2 is negotiated via ALPN when TLS is enabled; plaintext is HTTP/1.1.

**Status endpoint** returns service and version identity, host, port, TLS flag,
the compiled auth policy and acl, active client count, sink and per-client
buffer sizes, connection limit, write timeout, `replay_lines`, uptime,
endpoint paths, and the `total_processed` / `dropped_writes` /
`rejected_clients` / `auth_rejected` / `acl_denied` / `acl_limited` counters.

**Statistics**: `host`, `port`, `tls`, `buffer_size`, `client_buffer_size`,
`max_connections`, `write_timeout_ms`, `replay_lines`, `endpoints`,
`dropped_writes`, `rejected_clients`, and the
[auth and acl keys](sources.md#source-statistics).

> Without an `auth` block both endpoints are unauthenticated. No response
> carries a CORS header, so a page from another origin cannot read the stream:
> serve a dashboard from the sink's origin. On every interface without `auth`
> or `acl.allow`, the sink warns at start. Set an `auth` block, keep the default
> loopback host, or put an authenticating reverse proxy in front.

---

## tcp

Broadcasts formatted payloads to every connected TCP client.

```toml
[[pipelines.plugin_sinks]]
id   = "tap"
type = "tcp"
[pipelines.plugin_sinks.config]
host                 = "0.0.0.0"
port                 = 9090
buffer_size          = 1000
client_buffer_size   = 256
write_timeout_ms     = 5000
keep_alive           = true
keep_alive_period_ms = 30000
max_connections      = 0

[pipelines.plugin_sinks.config.tls]
enabled        = true
cert_file      = "/etc/logwisp/tls/server.crt"
key_file       = "/etc/logwisp/tls/server.key"
client_auth    = true
client_ca_file = "/etc/logwisp/tls/client-ca.crt"

[pipelines.plugin_sinks.config.auth]
type  = "mtls"
allow = ["viewer-01"]
```

Options, each as type and default:

- `host`, `port`, `buffer_size`, `client_buffer_size`: as on [http](#http).
- `write_timeout_ms` (int, `5000`): per-write deadline.
- `keep_alive` (bool, `true`): TCP keep-alive probes after
  `keep_alive_period_ms` idle; `false` sends none.
- `keep_alive_period_ms` (int, `30000`): keep-alive idle period.
- `max_connections` (int, `0`): concurrent connection cap; `0` = unlimited.
  A connection past it is closed at once and counts in `rejected_conns`.
- `tls`, `auth`: as on `http`.
- `acl` (table): as on `http`, without `requests_per_second_per_client`.

**Behaviour**

- The sink is write-only. Each connection also runs a reader that discards
  inbound bytes; it exists to detect disconnects and to refresh session
  activity when a client sends anything. Under `scram` the client must log in
  first: a hello carrying the login, then challenge, proof and final, all
  within 10 s, after which the stream follows on the same connection. `nc` and
  `openssl s_client` cannot do this; use
  [`lw auth stream`](cli.md#lw-auth).
- A write that misses its deadline means the kernel buffer stayed full for the
  whole timeout, so the client is disconnected immediately rather than retried.
- A client whose send queue is full has that event dropped (`dropped_writes`)
  and stays connected.
- On shutdown, as with the `http` sink, each client receives what is queued,
  within `write_timeout_ms`, at most 2 s, before it is disconnected.
- With TLS enabled the handshake runs under a 10 s bound *after* the
  `max_connections` check, so concurrent handshakes are bounded too.
- With an `auth` block, authorization runs after that handshake and *before*
  registration, so an unauthorized client never enters the client map and never
  receives a broadcast. Its connection is closed, the rejection logged
  ([WARN once a minute](security.md#refusals)) and `rejected_conns` incremented.

**Statistics**: `host`, `port`, `tls`, `buffer_size`, `write_errors`,
`dropped_writes`, `rejected_conns`, `tls_handshake_errors`, and the
[auth and acl keys](sources.md#source-statistics).

---

## tcp_chain

Forwards structured entries to a downstream LogWisp `tcp_chain` source over one
persistent connection: a batch at a time, held until the source answers. See
[Chaining](chaining.md).

```toml
[[pipelines.plugin_sinks]]
id   = "to_relay"
type = "tcp_chain"
[pipelines.plugin_sinks.config]
host                 = "relay.example.org"
port                 = 15801
node                 = "edge-01"
buffer_size          = 1000
max_batch_count      = 256
max_batch_bytes      = 1048576
dial_timeout_ms      = 5000
request_timeout_ms   = 10000
backoff_min_ms       = 500
backoff_max_ms       = 30000
keep_alive           = true
keep_alive_period_ms = 30000

[pipelines.plugin_sinks.config.tls]
enabled   = true
ca_file   = "/etc/logwisp/tls/ca.crt"
cert_file = "/etc/logwisp/tls/client.crt"
key_file  = "/etc/logwisp/tls/client.key"
```

Options, each as type and default:

- `host` (string, **required**): downstream host or address; an IPv6 one goes
  bare (`::1`).
- `port` (int, **required**): downstream port.
- `node` (string, `os.Hostname()`): origin label stamped on first-hop entries.
- `buffer_size` (int, `1000`): sink input queue depth.
- `on_full` (string, `drop`): what a full queue does: `drop` the entries,
  counted, or `wait`, and with it the whole pipeline, its other sinks included.
  A source that can reads later then: a `file` source its files, which are the
  queue. A `random` source drops at itself.
- `wait_timeout_ms` (int, `60000`): with `on_full = "wait"`, how long the
  pipeline waits while the sink delivers nothing. Past it the sink lets the
  pipeline go on, with a WARN, and its full queue drops as any other, until it
  delivers again. `0` waits without end: an outage then stops the pipeline for
  as long as it lasts, and all it held back comes at once after it.
- `max_batch_count` (int, `256`): entries in a batch at most; keep it under the
  source's `buffer_size`, which takes a batch whole.
- `max_batch_bytes` (int, `1048576`): bytes in a batch at most (1 MiB).
- `dial_timeout_ms` (int, `5000`): TCP connect timeout.
- `request_timeout_ms` (int, `10000`): covers a batch's write and the source's
  answer, which a source that confirms holds up to its `confirm_timeout_ms`.
- `backoff_min_ms` (int, `500`): retry backoff floor.
- `backoff_max_ms` (int, `30000`): retry backoff ceiling; below
  `backoff_min_ms` it is `30000`.
- `keep_alive` (bool, `true`): TCP keep-alive probes after
  `keep_alive_period_ms` idle; `false` sends none.
- `keep_alive_period_ms` (int, `30000`): keep-alive idle period.
- `tls` (table): dialer TLS; `cert_file`/`key_file` present a client identity.
- `auth` (table): server identity pinning (`mtls`) or a login (`scram`); see
  [Security](security.md#the-auth-block).

**Behaviour**

- The connection is established with the first batch, so pipeline start does
  not depend on the downstream being up.
- Under `scram` the hello carries the login, and the link counts as established
  only once the server's final message proves it holds the user's verifier. The
  exchange is bounded at 10 s and cut short by shutdown.
- A refusal (`authentication failed`, `authentication not enabled`, `no
  challenge within 10s`) or a server failing its CA or pin is logged at WARN
  as `Chain connect refused` on every attempt; any failure is a WARN `Chain
  batch delivery failed` with its cause, and retried under the backoff.
- Delivery: [Chaining](chaining.md#delivery-semantics), as on
  [http_chain](#http_chain) but for the framing. What is queued goes at once,
  as one batch or several, and the next waits for the answer, the one after
  being built meanwhile. A batch not answered within `request_timeout_ms`, as
  by a source that hangs, ends the link and goes again on a new one.
- A link its source closed while it idled, as the source's `read_timeout_ms`
  does, is dialed again with the next batch, at once and without a failure. A
  line in place of an answer is a refusal (a sink without `scram` facing a
  `scram` source), logged at WARN as `Chain link refused`.
- On shutdown (a reload too) the sink delivers what is queued, connecting
  first if it must, within `request_timeout_ms`, at most 2 s; then the link
  closes and what is left is lost, or left to a source that sends it again.
- With TLS, dial and handshake are bounded together by
  `dial_timeout_ms` + 10 s.
- Events arriving without a structured entry are wrapped from the formatted
  payload and counted in `synthesized`.
- An entry whose line would pass the sources' 1 MiB cap, as escapes can make a
  shorter one do, is dropped and counted in `oversized`: sent, it would cost
  its whole batch.

**Statistics**: `target`, `node`, `tls`, `connected`, `reconnects`,
`batches_sent`, `request_errors`, `dropped_batches`, `synthesized`,
`oversized`, and the [auth keys](sources.md#source-statistics).

---

## http_chain

Batches structured entries as NDJSON and POSTs them to a downstream LogWisp
`http_chain` source.

```toml
[[pipelines.plugin_sinks]]
id   = "to_collector"
type = "http_chain"
[pipelines.plugin_sinks.config]
host               = "collector.example.org"
port               = 15802
ingest_path        = "/ingest"
node               = "edge-01"
buffer_size        = 1000
max_batch_count    = 100
max_batch_bytes    = 1048576
flush_interval_ms  = 1000
request_timeout_ms = 10000
backoff_min_ms     = 500
backoff_max_ms     = 30000

[pipelines.plugin_sinks.config.tls]
enabled   = true
ca_file   = "/etc/logwisp/tls/ca.crt"
cert_file = "/etc/logwisp/tls/client.crt"
key_file  = "/etc/logwisp/tls/client.key"
```

Options, each as type and default:

- `host`, `port`, `node`, `buffer_size`, `on_full`, `wait_timeout_ms`,
  `max_batch_bytes`, `tls`, `auth`: as on [tcp_chain](#tcp_chain).
- `ingest_path` (string, `/ingest`): endpoint path; it starts with `/`, is
  clean (no `//`, `.` or `..` segment) and holds none of `{`, `}`, `%`, `?`,
  `#`, and `/auth` is reserved for the login.
- `max_batch_count` (int, `100`): flush after this many entries.
- `flush_interval_ms` (int, `1000`): flush after this long.
- `request_timeout_ms` (int, `10000`): covers dial, write, and response, which
  a source that confirms holds up to its `confirm_timeout_ms`.
- `backoff_min_ms` (int, `500`): retry backoff floor.
- `backoff_max_ms` (int, `30000`): retry backoff ceiling; below
  `backoff_min_ms` it is `30000`.

**Behaviour**

- Delivery: [Chaining](chaining.md#delivery-semantics); a retry logs WARN, a
  dropped batch ERROR. A batch is held and tried again until it is answered,
  the queue filling behind it (`on_full`); one refused for good is dropped,
  whoever asks after it. Entries that a confirming chain source took in
  go alone, without waiting for a fuller batch, for as long as their sender
  waits, and at a first failure back to it; those that come within the backoff
  of such a failure go back unsent. An entry whose line would pass the sources'
  1 MiB cap is dropped and counted in `oversized`: sent, it would cost its whole
  batch.
- Under `scram` the sink logs in at `POST /auth` whenever it holds no token and
  sends `Authorization: Bearer <token>`. A failed login is retried like a
  transport error, holding the batch. The token is renewed ahead of its expiry;
  a `401` on ingest (the source reloaded) drops it, and the sink logs in again
  and sends the batch at once: the backoff is for a source that does not answer.
  So it does when a connection presents a certificate other than the one the
  login was bound to, which drops token and pin. A `403` is permanent.
  A sink without `scram` facing a `scram` source gets `401` and drops every
  batch.
- Redirects are never followed; a `3xx` is permanent too. Following one would
  resend the batch wherever the response points, plaintext `http` included.
- HTTP/2 is off by design; batched NDJSON POSTs gain nothing from it.
- On shutdown (a reload too) the sink delivers what is queued and batched
  within `request_timeout_ms`, at most 2 s; each batch still undelivered then
  is dropped and logged at WARN, or left to a source that sends it again.

**Statistics**: `target`, `node`, `tls`, `batches_sent`, `request_errors`,
`dropped_batches`, `synthesized`, `oversized`, and the
[auth keys](sources.md#source-statistics).

---

## Sink Statistics

Every sink reports: `id`, `type`, `total_processed`, `dropped_entries` (what
dispatch dropped for it, its input full), `active_connections`, `start_time`,
`last_processed`, and a type-specific `details` map. The DEBUG
status report spreads `details` into each plugin's line, network sinks' with
the [auth and acl keys](sources.md#source-statistics).
