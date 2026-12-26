This is a contract, not a suggestion.

This file holds what agents need to know of logwisp alone. The rules every
lixenwraith repository shares are in [AGENTS-COMMON.md](AGENTS-COMMON.md), and
they bind every repository in the task: read them before this file. Line 1 of each
copy is its version; `head -n1 ../*/AGENTS-COMMON.md` lists the copies in the
task's checkouts, and where another lixenwraith repository's copy is higher than
this one's, read that copy first. Where this file and AGENTS-COMMON.md disagree,
this file holds for logwisp.

# logwisp

A pipeline-based log transport and processing system: LogWisp collects log entries
from files, stdin, or other LogWisp nodes; rate-limits, filters, and formats them;
and distributes them to files, consoles, live network streams, or downstream
LogWisp nodes. [doc/README.md](doc/README.md) indexes the documents, and
[doc/todo.md](doc/todo.md) says what is owed.

## Contributing

`CONTRIBUTING.md` says what is welcome from outside. The work open to anyone is
the `doc/todo.md` items whose status is `open to contribution`, the file's
header defining each status; another item, or a change no item names, is asked
about in an issue first.

## Design

- Plugin options are a schema in `internal/config`: struct tags (`default:`,
  `help:`, `lw:` rules) and one catalogue row per plugin type, without which
  `RegisterSource`/`RegisterSink` fail. Constructors decode through
  `config.Decode`, which applies the defaults, rules and pure checks and
  refuses unknown keys at any depth; they keep only I/O. Rules that read
  nothing belong in a `Check` method, so `ValidateConfig` sees them offline.
- `internal/compose` is the engine `lw --tui` and the website's WebAssembly
  share: it edits pipelines, writes the command line, environment and file
  forms and reads each back to the same pipelines; it reads no file and links
  no TLS, HTTP or terminal code (its test runs `go list -deps`). `cmd/lwconf`
  hands it to a page: `make wasm` writes the drop-in `bin/lwconf/`, which
  `lwconf.js` loads and calls (`node --test` there).
- `cmd/lw/cli.go` owns the command line: lw's own flags, and the commands
  table whose groups (`auth`, `tls`, `preset`, `config`) share one flag
  mechanism; `config.Load` takes the parsed `config.Args`. Presets are rows of
  one table in `internal/config/preset.go`.
- Network security has three seams: `tlsx` (TLS configs, certificates made at
  startup or by `lw tls`, pins, startup warnings), `authz`, and `netacl`
  (address rules and per-client limits: a listener wraps the socket
  `core.Listen` returns in `Policy.Listener`, before TLS). The one per-client
  limiter is `auth/limit`, SCRAM's throttling too, and `auth/login` runs a
  listener's exchange under it. Listeners admit only through
  `Admit`/`AuthorizeRequest`, dialers through `Greet`/`Prepare`; `Authorize`
  refuses under scram, so a plugin gated on it alone fails closed. Nil policies
  are valid: keep call sites branch-free.
- A source that asks what becomes of its entries gives them a `core.Receipt`, and
  whoever ends an entry's way settles it, once for each sink: a path that filters,
  drops or hands on an entry without settling it leaves the source waiting. A sink
  that declares `core.CapConfirm` settles its own, and says delivered only what is.
  Asking makes nothing wait: only `core.CapBackpressure` does, which a setting
  turns on, and a wait for a peer ends at its receipt's `Until`.
- A plugin starts goroutines in `Start`, never in its constructor (the SCRAM
  server too: `Policy.Start`/`Close`): a rejected reload discards constructed
  plugins without calling `Stop`. Reload is the only rotation path for
  certificates and credentials.
- The chain `Hello` is the protocol's extension point: optional fields only (old
  peers ignore unknown JSON); anything a peer must understand bumps the
  mapping's version, `chain.StreamVersion` on a stream, `chain.ProtocolVersion`
  for the entry encoding and over HTTP. Both transports are framings of one
  delivery, `sink.Sender` and `source.Receiver`: a rule of delivery goes there,
  never into one plugin. `internal/chain` stays free of lw's logger, as
  `internal/config` imports it.
- TLS tests over `net.Pipe` close the raw pipe ends: `tls.Conn.Close` waits up
  to 5 s writing close_notify nobody reads. authz tests lower the dialer's
  Argon2 floor in `TestMain`; elsewhere every login costs the 64 MiB default.
- `internal/sink/http/web/` is embedded by the `http` sink. `scram.js` stays one
  dependency-free ES module (sites copy it into their bundles) and the pages
  stay free of inline script and style (their CSP); `node --test` there checks
  it against Go's Argon2 and `auth`'s known answer.
- Listeners and dialers take their network from `core.Network`, strictly per
  family: an IPv4 literal `tcp4`, an IPv6 literal (`::` too) IPv6-only `tcp6`,
  a hostname `tcp`. Join addresses with `net.JoinHostPort`, build URLs with
  `net/url`. E2E scripts in `test/` need `bin/lw` and `--auto`, and each owns
  a port range and a gitignored run directory. They source `test/lib.sh`
  (checks, skips, summary; daemons log only to files) and exit 77 when the host
  lacks what they test.

## Gates

`go build ./...`, `gofmt -l` on changed files, and `go test` on the packages the
change touches.
- A change to platform-sensitive code also cross-builds the production target:
  `GOOS=freebsd GOARCH=amd64 go build ./cmd/lw`.
- Many older files lack a trailing newline and fail `gofmt -l`; format the files
  you change, not the tree.
- CI runs the `-race` tests.
