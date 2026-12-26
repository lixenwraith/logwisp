# Architecture Overview

LogWisp moves log entries through independent pipelines. Everything else —
plugins, sessions, TLS, statistics — hangs off that spine.

## Component Hierarchy

```
main
├── Service
│   ├── Pipeline "app"
│   │   ├── Registry           creates each plugin from its factory
│   │   ├── Session Manager    per-pipeline connection/session bookkeeping
│   │   ├── Sources[]          plugin instances, keyed by id
│   │   ├── Flow
│   │   │   ├── Rate Limiter   optional, token bucket
│   │   │   ├── Filter Chain   optional, ordered
│   │   │   ├── Formatter      raw | txt | json, with sanitizer
│   │   │   └── Heartbeat      optional generator
│   │   └── Sinks[]            plugin instances, keyed by id
│   └── Pipeline "audit"
│       └── ...
└── Status Reporter            cmd/lw, optional, 30 s: Service.GetGlobalStats
```

Package map:

- `cmd/lw`: entry point: the command line (`cli.go`: lw's flags and the
  `auth`, `tls`, `preset` and `config` commands), help, completion, logger
  bootstrap, signal and reload loop, status reporter.
- `cmd/lwconf`: `internal/compose` as WebAssembly, and `lwconf.js`, which
  loads it: see [Configuration Engine](#configuration-engine).
- `internal/config`: option schema (tags, catalogue) and `Decode`; loading
  from file, environment and flags; presets; offline validation of every
  setting and plugin option.
- `internal/compose`: the configuration engine `lw --tui` and `cmd/lwconf`
  share. It edits pipelines and writes and reads back the command-line,
  environment and file forms; it reads no file and links no TLS, HTTP or
  terminal code.
- `internal/service`: owns the pipeline set; start, stop, shutdown, global
  stats.
- `internal/pipeline`: pipeline runtime and per-pipeline plugin registry.
- `internal/flow`: rate limiter, filter chain invocation, formatting,
  heartbeat.
- `internal/filter`: regex filter and filter chain.
- `internal/format`: adapter over the `lixenwraith/log` formatter and
  sanitizer.
- `internal/source`, `internal/sink`: the `Source` and `Sink` interfaces and
  their stats, the write batching sinks share (`sink.Batch`), the stop
  helpers network sinks share (`sink.FlushBound`, `FlushContext`, `Drain`),
  and the delivery both chain transports run on: `sink.Sender` batches, holds
  and retries, `source.Receiver` queues a batch whole and answers for it.
  Their subpackages are the plugins.
- `internal/plugin`: global factory registry populated by plugin `init()`.
- `internal/chain`: chain wire protocol: hello preamble, entry codec, frames
  and answers, backoff. `internal/config` imports it, so it links no logger.
- `internal/tlsx`: the single seam between `TLSOptions` and `crypto/tls`; also
  the certificates `lw tls` writes and a listener makes at startup, pins and
  startup warnings.
- `internal/authz`: the single seam between `AuthOptions` and the network
  plugins: `Admit`, `AuthorizeRequest`, `Greet`, `Prepare`; `Authorize`
  refuses under `scram`.
- `internal/netacl`: a listener's `acl` block: address rules, PROXY headers
  and per-client limits, which are `auth/limit`'s, as SCRAM throttling's is.
- `internal/session`: session manager and per-instance proxy.
- `internal/core`: shared types (`LogEntry`, `TransportEvent`, the viewer's
  `Tap`), the level table `core.Levels`, capabilities, constants, and
  `Network` and `Listen`, which keep a socket to its host's address family.
- `internal/tokenbucket`: rate limiter primitive.
- `internal/tui`: `lw --tui`, the diagram and the live view of what `t`
  runs; `cmd/lw/screen.go` runs the pipelines for it.
- `internal/logline`: reads a line of any common shape into time, level,
  tag, message and fields for the live view, and marks where a written line
  puts them for the console sink's colors; holds the one rule for runes a
  terminal acts on, which the console sink shares.
- `internal/version`: version, commit and build time, stamped at build.
- `internal/testutil`: fixtures for tests only.
- `config`: embeds `logwisp.toml`, the annotated default configuration that
  `lw config init` writes and the packages install.

## Plugin Registration

Every plugin registers itself in an `init()` function, and
`cmd/lw/bootstrap.go` blank-imports each package to trigger it. Adding a
plugin means writing the package, calling `plugin.RegisterSource` /
`plugin.RegisterSink`, adding one blank import, and adding the type's row to
the catalogue in `internal/config/schema.go`, which registration requires.

The row holds the type's options struct, whose tags declare its defaults and
rules, and whether the type is single. The `console` source is single,
because a process has only one stdin; loading a configuration with a second
instance of a single type fails, naming both pipelines.

## Data Flow

### Entry lifecycle

1. **Source** produces `core.LogEntry` values and publishes them, a batch at
   a time, to the queue of every subscriber; the pipeline subscribes before
   the source starts. A batch is what one read gave, 256 entries at most. A
   queue under its limit takes a batch whole, so it holds one batch past its
   limit at most, and a full one refuses a batch whole. The random source
   does not wait: a full subscriber queue adds the batch to its
   `dropped_entries` counter. The others hold back: the console and file
   sources read later, and the chain sources refuse a batch for its sender
   to send again, so the edge holds what the relay cannot take.
2. **Flow** applies, in order: rate limit → filter chain → formatter. A rate
   limit or filter drop, or a format failure, ends the entry's life and
   increments `flow.total_dropped`, a filter's also `flow.total_filtered`.
   The verdict, passed or the stage that dropped it (a filter by its index),
   goes to the pipeline's tap when a viewer set one, as `lw --tui`'s live
   view does.
3. The formatter output becomes a `core.TransportEvent`, which carries both the
   formatted `Payload` and the original structured `Entry`. A pipeline whose
   sinks are all chain sinks, which send the entry, skips the formatter
   unless a viewer's tap shows the payload: its events carry the entry
   alone, and `flow.total_formatted` does not count them.
4. **Dispatch** offers a batch's events to every sink's input queue without
   waiting, except to a sink declaring `CapBackpressure`.

A heartbeat joins at step 4: the flow writes it in its format with a
structured `Entry`, and the pipeline offers it to the tap and dispatches it,
so no rate limit or filter drops it and `flow.total_processed` does not count
it.

`LogEntry` fields:

- `Time`: entry timestamp.
- `Node`: origin node label for chained topologies; stamped at the first hop,
  preserved by relays.
- `Source`: origin identifier within the node (filename, plugin id, …).
- `Level`: `TRACE`, `DEBUG`, `INFO`, `WARN` or `ERROR`, when detected; the
  words naming each are one table, `core.Levels`.
- `Message`: log content.
- `Fields`: optional structured metadata as raw JSON.
- `RawSize`: original byte size, used by the entry-size cap.
- `Receipt`: set by a source that asks what became of the entry
  ([below](#what-became-of-an-entry)); nil on the others.

Carrying `Entry` alongside `Payload` is what makes chain sinks
format-independent: a `tcp_chain` or `http_chain` sink re-serializes the
structured entry rather than shipping whatever text the local formatter chose.

### What became of an entry

A source that asks gives the entries of a batch one `core.Receipt`. Whoever ends
an entry's way settles it, once for each sink: the pipeline as delivered for one
left out on purpose, dropped at a full sink, or handed to a sink that cannot say,
and as lost for one a stop cut off; a sink declaring `CapConfirm` (`file` and
the chain sinks) once it has written or delivered it, or lost it. The last to
settle runs the source's answer. A batch costs an atomic operation a sink, and
one without a receipt nothing.

- The receipts of what must arrive in its order share a `core.Run`. Once a part of
  it is lost its source sends all from there again, so the pipeline and the sinks
  leave out the rest: delivered, it would come before what was lost.
- `Until` is when a peer stops waiting for the answer. A sink sends such a batch
  alone and at once, gives its receiver no longer than that, and says lost at a
  first failure; dispatch waits as long at a full sink that can say, and no longer.
  An entry of a source that can wait is held by the sink that has it, and tried
  again until a stop.
- Asking makes nothing wait: a full sink drops an asked-after entry as any other,
  unless it declares `CapBackpressure`.
- The `file` source with a `position_file` moves a file's place on disk past a
  batch once it and all before it are settled, and leaves it before one that is
  lost: the next start sends from there. A chain source answers its batch.
- A chain source that confirms (`source.Asker`) waits for one sink, the one it
  names or the pipeline's only one. In a pipeline of several, dispatch hands a
  batch to that sink under a receipt of its own (`Receipt.Gate`), waits for it as
  long as the peer does, and gives the others what it has, their receipts off:
  a batch that is sent again never reached them.
- The pipeline has a `file` source keep its last places once the sinks have
  stopped (`source.Keeper`).

### Back-pressure and drops

The policy is to **never block**, except where waiting loses nothing or is asked
for (`on_full = "wait"` on a `file` or chain sink). Each stage drops and counts
instead:

- Source → subscriber: a full queue drops the batch; source
  `dropped_entries`. Every source but random waits instead, or, as
  `http_chain`, refuses a batch for its sink to retry.
- Flow: the rate limiter, a filter rejection or a format failure drops it;
  `flow.total_dropped`.
- Pipeline → sink: a full sink input drops the batch for that sink only; the
  sink's `dropped_entries` in the pipeline's `sinks`, summed as the pipeline's
  `total_dropped_by_sink`, in lw's log as a WARN a minute, and shown on the
  sink's node by `lw --tui` while
  it runs. A sink declaring `core.CapBackpressure` makes dispatch wait
  instead; `Stop` ends the wait. The console sink does, so a filter loses no
  line to a slow reader and its pipeline runs at the reader's pace, and so do
  the null, http and tcp sinks, whose own loops wait on nothing. Where a peer
  waits for the answer (`confirm`), a full sink that can say is waited for
  until the peer gives up.
- TCP/HTTP sink → client queue: a full queue drops the batch for that client
  only; sink `dropped_writes`.
- Flow → tap: a full tap drops the record, copying nothing, which the live
  view counts as "screen missed". It copies the first 16 KiB of a longer
  message, fields or payload and 256 bytes of a level, source or node, so a
  viewer's rows pin no source's line, and takes dropped entries only while
  the view shows them. The screen's tap is full at 1024 records or 4 MiB of
  their text, four ticks of what the view reads, so long lines queue no more
  than it shows.

A full queue's reader gets one turn to empty it before a batch is dropped,
and a sink or a client's writer takes all that is queued at once. A burst
larger than the queue can still outrun it: see
[Buffers](operations.md#buffers).

The chain sinks are the deliberate exceptions: `sink.Sender` holds a batch
until its source answers, retrying with backoff, and drops it only on a refusal
for good or on shutdown, after `sink.FlushBound` (`dropped_batches`). So does a
`file` sink with what a source asks after, while its disk refuses it. Either way
an outage propagates backwards as a full input buffer: it surfaces as
`total_dropped_by_sink` on the pipeline, or, where the sink waits, stops the
reading of a source that can wait, rather than as silent data loss inside the
sink. A sink that waits and delivers nothing for `wait_timeout_ms` lets the
pipeline go on (`Queue.Hold`): its queue drops until it delivers again.

## Concurrency Model

- One goroutine per source drains that source's subscription and feeds the flow.
- Entries cross between goroutines a batch at a time (`core.Queue`): a lock a
  batch, where a channel takes one an entry.
- A pipeline's sources format at once: the formatter keeps no state between
  entries, and each record is built in pooled scratch.
- Each network sink runs one broadcast/broker goroutine plus, per connection, a
  writer goroutine (and for TCP, a reader goroutine that exists only to detect
  disconnects and refresh session activity).
- Chain sinks run two goroutines: one builds the next batch from the queue
  while the other has the one before on its way, waiting for the answer.
- Statistics are atomics; configuration and registries use RW mutexes;
  shutdown is context cancellation plus wait groups.

### Shutdown ordering

`Pipeline.Stop` is ordered so in-flight data drains:

1. Release dispatch waits on backpressure sinks; stop all sources
   concurrently, each closing its subscriber queues. From the release on,
   a backpressure sink with room still takes each entry in flight, and one
   that is full drops it (`total_dropped_by_sink`) instead of waiting.
2. Wait for the run loop, which ends when every subscription queue is closed
   and empty.
3. Stop all sinks concurrently: the file sink writes its queue; the console
   sink writes its own within 2 s, as nothing interrupts a write to a
   stalled stdout; network sinks deliver theirs within `sink.FlushBound`,
   their write or request timeout when set below 2 s, else 2 s. What they
   leave is settled as lost. Then a `file` source writes its places, and the
   pipeline context is canceled.

A finite source ends on its own: the console source at the end of stdin. The
run loop then returns and the pipeline's `Finished` channel closes; once every
pipeline has finished, the service's `Done` closes and `main` shuts down as on
`SIGTERM`, exiting 0.

## Network Architecture

Each listener and dialer keeps strictly to the family of its host literal:
`tcp4` for IPv4, IPv6-only `tcp6` for IPv6 (`::` too); a hostname resolves.
See [Networking](networking.md#address-family).

The network plugins, by role:

- Listeners
  - `tcp` sink: raw broadcast of formatted payloads.
  - `http` sink: HTTP/1.1 SSE; HTTP/2 negotiated via ALPN when TLS is on.
  - `tcp_chain` source: chain protocol, batches framed on a lasting stream.
  - `http_chain` source: chain protocol, NDJSON batches over POST.
- Dialers
  - `tcp_chain` sink: chain protocol, a frame a batch, auto-reconnect.
  - `http_chain` sink: chain protocol, a POST a batch.

TLS is built in exactly one place, `internal/tlsx`, which exposes
`Server(opts, host)` for listeners and `Client(opts, host)` for dialers. See
[Security](security.md).

## Sessions

Each pipeline owns a `session.Manager`. Plugins receive a `session.Proxy`
scoped to their id, so a plugin sees and removes only the sessions under its
id; ids are unique per list, so a source and a sink that share one (the
built-in pipe's two `console`s) share that scope. A session records the
remote address, creation and last-activity timestamps, and metadata —
including `tls` and `tls_peer_cn` for TLS peers, `auth_method` /
`auth_identity` for authorized ones, and `peer_addr`, the proxy, for a client
a PROXY header names.

Idle sessions are reaped every 5 minutes against a 30-minute idle limit.
A session's activity is an atomic, refreshed after a read-locked lookup.
The HTTP sink's broker treats a vanished session, checked when a client's
queue is full, as an eviction signal and closes the corresponding SSE client.

Authorization decisions do not read session metadata — `internal/authz` makes
them from the handshake, the SCRAM exchange or a bearer token, at the point of
connection or request, and their outcome is *recorded* in the session, so a
session exists only for a peer that was already admitted. See
[Security](security.md#the-auth-block) and
[Chaining](chaining.md#wire-protocol).

## Configuration Reload

A signal rebuilds the entire service; a file watch swaps flows in place when
they are all that changed, and rebuilds otherwise:

1. Signals (`SIGHUP`, `SIGUSR1`) reread the file; a watch takes the published
   snapshot. Either way the file is validated before the loader takes it, and
   a refused file leaves the configuration loaded before it.
2. A watch whose candidate differs from what runs in flows alone (the same
   pipelines by name, each with the same sources and sinks and their options,
   and the same status reporter) goes to `Service.Patch`. It builds every
   edited flow, then stores each in its pipeline's `atomic.Pointer`, so the
   next entry takes the new flow while sources, sinks, their clients and
   tokens, and file positions run on. A flow that does not build changes
   nothing, and the error is logged.
3. Otherwise build a **new** service from it. If construction fails, the old
   service keeps running untouched.
4. Shut the old service down, start the new one, and restart the status
   reporter if it is enabled. If the new one fails to start, as on a port
   another process holds, the old configuration is built and started again on
   the sockets `core.Listen` kept; nothing runs only when that fails too.

A swapped flow continues the totals of the one it replaces (`Flow.Continue`),
so the pipeline's `total_processed` and `total_filtered` go on; the new rate
limiter starts with a full bucket, the new filters' own counters at zero, and
the heartbeat restarts its interval.

A rebuild is total but for the listening sockets: `core.Listen` keeps each
bound once its listener closes, and the new service's listener on that address
takes it over, so a client connecting meanwhile waits in the backlog;
`core.ReleaseIdle` then closes the sockets of addresses the new service
dropped. All clients are disconnected, and a file source reads from where its
`from` says again, or goes on from its `position_file`, which the new source opens
as it starts, after the old one has closed it.
Application logging is configured once at startup and is **not** re-applied
on reload. The `lw --tui` screen takes the same paths, giving each new
service the screen's tap before it starts: `t` after an edit swaps flows as a
watch does, and `T` rebuilds as a signal does.

Watch errors do not rebuild services. Queued changes are combined, and an
unchanged pipeline/status snapshot is skipped. Signals always rebuild for
certificate rotation. Failed candidates release their session workers. Once the
old service has stopped, a bind/start failure requires another corrected reload
or process restart.

## Configuration Engine

`internal/compose` is what `lw --tui` edits with and what the website runs as
WebAssembly, so no part of LogWisp is rewritten in JavaScript. `make wasm`
writes the files a site drops in
([Installation](installation.md#building-from-source)): `lwconf.wasm` is
7.1 MB, 1.9 MB at gzip -9, and the toolchain's `wasm_exec.js` uses no eval,
so the page needs only `'wasm-unsafe-eval'` in its `script-src`.

`lwconf.js` is one dependency-free ES module that knows the calls and shapes,
never a key:

- `load({execURL, execSRI, wasmURL, wasmSRI, progress})` fetches both by
  their integrity and resolves to the engine; `progress` hears the module's
  bytes as they arrive, which fetch's own integrity check would hold back.
- `fields(schema, role, type)` is a node's form rows, a table's a group.
- `value`, `at` and `group` read a node's value and sort problems by node.

The engine's calls take strings (`lwconf.js` writes objects as JSON) and
answer `{"value": ...}` or `{"error", "path", "pipeline", "node", "key",
"ask"}`, as far as the engine places the refusal:

- `schema()`: what `lw --schema` prints.
- `preset(name, values, dirs)`: a preset's pipelines; `values` maps a key to
  a string, a list key to strings.
- `parse(text, form, dirs)`: `{pipelines, left_out}`, the pipelines of a
  form's pasted text and the names of what it held besides them: a file's
  settings, an environment's `LOGWISP_` variables no pipeline flag has. Text
  in another form's shape is refused naming that form.
- `validate(pipelines)`: `{pipelines, problems}`, the pipelines settled
  (kinds, ids) and every problem of each part, each key's and the first rule
  between a table's keys (a value of the wrong kind too), as `{path,
  pipeline, node, key, text}`.
- `emit(pipelines, form)`: the text of `command`, `environment` or `file`.
- `edit(pipelines, op)`: `{pipelines, node}`, the node left chosen. `op` is
  `{op, pipeline, ...}`:
  - `add_pipeline` and `rename_pipeline` (`name`), `remove_pipeline`
  - `add` (`role`, `type`), `retype` (`node`, `type`), `remove` (`node`)
  - `move_filter` (`from`, `to`)
  - `set` (`node`, `key`, `values`), `unset` (`node`, `key`)
- `dirs` answers whether a path a preset names is a directory,
  `{"/var/log/app.log": false}`; unanswered, a path ending in `/` is one, one
  with a glob a pattern, and any other is refused at `path` with `ask` naming
  it: answer it in `dirs` and call again.
- Pipelines are a JSON list in the file's shape (`name`, `flow`,
  `plugin_sources`, `plugin_sinks`); a misspelled key is refused. A node is
  `{role, id, index}`: `source` or `sink` by its id, `filters` by its index,
  or the flow stage `rate_limit`, `format` or `heartbeat`, which `set` turns
  on and `remove` off; `add` takes `source`, `sink`, or `filters` with the
  type `include`, `exclude` or `""` for the default.
- Stages and options hold the keys set, so the forms carry no default an
  edit did not set: a stage key's zero is unset, and an option's zero is
  unset where it takes the key's default.

## Resource Management

- Every buffer is bounded; the drop-not-block policy keeps memory flat under
  load. A queue grows as it fills, to its limit and one batch.
- `max_connections` caps connections on the `tcp` sink and the `tcp_chain`
  source, and streams on the `http` sink. Each takes its slot before the
  check, so a burst cannot over-admit.
- A listener's `acl` block caps each client: `max_connections_per_client`,
  and on the `http` sink and `http_chain` source
  `requests_per_second_per_client` ([Security](security.md#per-client-limits)).
- Chain listeners bound a single line at `core.MaxLogEntryBytes` (1 MiB); an
  oversized line fails its batch with `400`.
- The chain sources cap each batch's body at `max_body_bytes`, and the bodies
  they read at once at 64 times that.
- File sinks rotate on size, cap total rotated size, honour a retention
  window, and with `min_disk_free_mb` delete the oldest files to keep that
  much disk free.

## Performance Notes

- In-memory entry processing is sub-millisecond. An entry can take the rate
  limiter's bucket lock (`policy = "drop"`) and, shared, the pipeline's
  session-manager lock, which the network plugins and the console and random
  sources read as entries pass to find the session whose activity they
  refresh.
- Entries cross from a source to the pipeline, and on to each sink, in
  batches of up to 256 (`core.Queue`), where v0.47.3 passed each through
  channels. CPU seconds, user and system, for 1M lines of 120 bytes, the
  median of three to five runs on four cores (Go 1.27.5, linux/amd64):

  ```
                                        v0.47.3   v0.48.0
  lw < file, raw to stdout                 2.25      1.07
  lw --format json                         3.19      1.60
  lw --color always                        3.93      2.80
  file source, raw, null sink              2.75      0.96
  file source, txt, null sink              3.06      1.48
  file source, envelope lines, json       11.2       7.1
  tcp sink, eight clients                  4.87      2.19
  ```

  The tcp sink's resident memory in that run fell from 53 to 22 MiB. A line
  costs two allocations as before, its text and its payload. An envelope
  line whose strings hold no escape is no longer decoded: half of what its
  row gained, and 22 allocations a line where there were 26.
- A burst larger than a queue that drops still loses a part to it, as
  before. Bursts of twice the default queue, share delivered: a `tcp_chain`
  sink 90% on both versions and an
  `http_chain` sink 82% (60% on v0.47.3), fed 2000 lines every 100 ms; a
  `tcp` sink's clients 82 to 94% (87 to 93%), fed 500 lines every 10 ms.
- File tailing detects new content within roughly 100 ms (fixed poll), while
  `check_interval_ms` governs how quickly a *newly created* file is noticed.
  One loop per source polls its files: a stat each, and a watcher is woken
  only for a file that changed. A scan lists the directory without a stat an
  entry. Share of one core while every followed file is quiet, same machine:

  ```
                v0.47.3   v0.48.0
  100 files        1.9%      1.1%
  1000 files      18%        4.8%
  ```
- `http_chain` trades latency for efficiency: entries wait up to
  `flush_interval_ms` (default 1 s) before a batch is sent.
- What it costs to say what became of an entry: 500k lines of 120 bytes in batches
  of 100, median of nine runs, same machine. *Kept* is with a `position_file` and
  `on_full = "wait"`.

  ```
                                         v0.48.0   v0.49.0      kept
  file to http_chain, lines/s               320k      340k      381k
    allocations a line                      1.64      1.64      1.67
  1000 quiet files, share of one core       4.3%      4.0%      5.5%
  ```
- An `http_chain` source that confirms answers after the write, so one sender
  that waits for each answer sends less, and four no less; v0.49.0 confirmed
  wherever a sink could say. Lines a second into a `file` sink, the same load,
  median of seven alternating runs (five with four senders), on four cores:

  ```
                    v0.48.0   v0.49.0   v0.50.0   confirm
  one sender           332k      268k      333k      258k
  four senders         534k      557k      519k      552k
  ```
- A `tcp_chain` link answers each batch since v0.50.0, where it sent lines
  nobody answered for: a sender waits for the receiver's yes, and builds its
  next batch meanwhile. Lines a second through a link, 1M lines of 120 bytes
  from a file to a file, the sender waiting at its full queue, median of three:

  ```
                 v0.49.0   v0.50.0
  tcp_chain         516k      422k
  http_chain        205k      236k
  ```
- Scale out with more pipelines per process, more sinks per pipeline, or more
  nodes chained together.
