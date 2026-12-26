# Configuration Reference

LogWisp is configured with TOML. A complete annotated file listing every option
and its default ships as [`config/logwisp.toml`](../config/logwisp.toml);
`lw config init` writes it ([CLI](cli.md#lw-config)).

## Configuration Precedence

- Pipelines come from the first of these that defines any, replacing the rest
  wholesale:
  1. pipeline flags: `--source`, `--sink`, ... ([CLI](cli.md#pipelines))
  2. pipeline variables: `LOGWISP_SOURCE`, ...
     ([CLI](cli.md#pipeline-variables))
  3. the file's `[[pipelines]]`
  4. the built-in `pipe` pipeline ([CLI](cli.md#built-in-defaults))
- Every other key merges, highest priority first:
  1. command-line flags
  2. environment variables
  3. configuration file
  4. built-in defaults

## File Location

The path is resolved before any other configuration is read:

1. `-c <path>`, `--config <path>`, or their `=<path>` forms (last one wins)
2. `$LOGWISP_CONFIG_FILE`, joined onto `$LOGWISP_CONFIG_DIR` when both are set,
   even when it is absolute
3. `$LOGWISP_CONFIG_DIR/logwisp.toml`
4. `~/.config/logwisp/logwisp.toml`, if it exists
5. `./logwisp.toml`

A file named by `-c` or a variable must exist (exit code 2); a missing
discovered one is not an error, and lw runs on built-in defaults. A
discovered one must belong to the user lw runs as or to root, and only its
owner may write it: another user may have put it in a shared directory, or
root may run lw in another account's, so it is refused there and `-c` names
it. A relative path that climbs with `..` is refused; give it absolute. A
file may hold at most 10 MiB.

## Global Settings

Top-level keys, each as type and default:

- `quiet` (bool, `false`): disable all application logging and console
  diagnostics; pipeline output still flows. It overrides every logging
  setting.
- `status_reporter` (bool, `true` with a configuration file, `false` without):
  a status report every 30 s, gathered and shown only at
  `logging.level = "debug"`.
- `auto_reload` (bool, `false`): watch the config file and reload pipelines on
  change.
- `color` (string, `"auto"`): stamps, levels, sources and fields in color on
  console sinks, which may set their own: `"auto"` (a terminal, `NO_COLOR`
  empty or unset, `TERM` not `dumb`), `"always"` or `"never"`; see the
  [console sink](sinks.md#console).

`--version`, `--check`, `--allow-missing`, `--dump`, `--schema` and `--tui` are
switches, not settings: a file key or `LOGWISP_` variable of their name (`check`,
`LOGWISP_CHECK`) is refused as unknown.

## Application Logging

This configures LogWisp's own operational log, not the log data it transports.
It goes to stderr by default, so stdout carries only a console sink's data.

```toml
[logging]
output = "stderr"      # file | stdout | stderr | split | all | none
level  = "info"        # debug | info | warn | error; warn without a file
format = "txt"         # raw | txt | json
# sanitization = "json" # json | raw | txt | shell

[logging.file]
directory         = "./log"
name              = "logwisp"
max_size_mb       = 100
max_total_size_mb = 1000
retention_hours   = 168.0
```

`output` modes:

- `file`: files only.
- `stdout`: standard output only.
- `stderr`: standard error only.
- `split`: DEBUG/INFO to stdout, WARN/ERROR to stderr.
- `all`: files plus split console.
- `none`: no application logging; why lw fails to start still goes to
  standard error.

`logging.file` takes the file sink's rules: `max_total_size_mb` is at least
`max_size_mb`, no size or `retention_hours` is negative, and `lw --check`
reports a name, a blank directory or a retention its writer refuses. A size of `0` sets no limit,
`max_size_mb`'s only beside a total of `0`: a file past the total alone would
be deleted whole.
What lw's log fails at while lw runs, a rotation, a full disk or a console it
cannot write, goes to standard error, the first in a minute.

`sanitization = "json"`, the default, escapes in every format the control
characters a peer puts in an address, a name or an error. `txt` and `json`
escape what they quote under any policy, so `raw` writes them as they came
only in the `raw` format.

`[logging.file]` applies only to the `file` and `all` modes. Its limits, and a
floor of 10 MB free on the disk that no key changes, delete only lw's own
files in `directory`, `NAME.log` and its rotations, so it can be shared. As
for a [file sink](sinks.md#file), what lw creates of the path is `0750`, its
files `0640`, and lw does not start when every user can write `directory` or `NAME.log` is not
a regular file. The file is synced to disk once a second at most, and only
after a write.
`retention_hours = 0` keeps files. The `stdout`, `split` and `all` modes mix
the log into a console sink's stdout.

## Pipeline Configuration

```toml
[[pipelines]]
name = "app"                       # required, unique across pipelines

# --- flow: everything between sources and sinks ---
[pipelines.flow.rate_limit]
entries_per_second   = 1000.0
burst_entries        = 2000.0
policy               = "drop"
max_entry_size_bytes = 65536

[[pipelines.flow.filters]]
type     = "include"
logic    = "or"
patterns = ["ERROR", "WARN"]

[pipelines.flow.format]
type             = "json"
sanitizer_policy = "json"

[pipelines.flow.heartbeat]
enabled     = true
interval_ms = 30000

# --- sources: one or more ---
[[pipelines.plugin_sources]]
id   = "app_logs"                  # unique among the pipeline's sources
type = "file"
[pipelines.plugin_sources.config]
directory = "/var/log/myapp"

# --- sinks: one or more ---
[[pipelines.plugin_sinks]]
id   = "sse"
type = "http"
[pipelines.plugin_sinks.config]
port = 8080
```

Every source and sink is a plugin instance with three keys:

- `id`: instance identifier, unique among the pipeline's sources, and among
  its sinks; appears in logs and stats. Left out, it is the type, then
  `TYPE_2` and on, as on the command line.
- `type`: registered plugin type.
- `config`: plugin-specific table; see [Sources](sources.md) and
  [Sinks](sinks.md).

### Flow stages

Every stage is optional:

- `flow.rate_limit`: see [Rate limiting](#rate-limiting).
- `flow.filters`: see [Filters](filters.md).
- `flow.format`: defaults to `raw`; see [Formatters](formatters.md).
- `flow.heartbeat`: see [Heartbeat](#heartbeat).

#### Rate limiting

Options, each as type and default:

- `entries_per_second` (float, `0`): `0` disables the limiter; a negative value
  is refused.
- `burst_entries` (float, `entries_per_second`): token bucket capacity, at
  least one entry: below `1/s`, entries pass one at a time.
- `policy` (string, `pass`): `pass` or `drop`, in lower case like every enum.
  `drop` discards entries over the rate or the size cap; `pass` lets
  everything through.
- `max_entry_size_bytes` (int, `0`): per-entry byte cap; `0` = unlimited.

The limiter, its size cap included, acts only with `entries_per_second > 0`
and `policy = "drop"`.

#### Heartbeat

Options, each as type and default:

- `enabled` (bool, `false`): enable heartbeat generation.
- `interval_ms` (int, `1000`): interval; minimum `100`.
- `include_timestamp` (bool, `false`): `false` writes the level only, no
  timestamp; the `raw` format shows neither.
- `include_stats` (bool, `false`): add `type = "heartbeat"`, `beat_count` and,
  from the second beat, the measured `interval_ms` as fields. Heartbeats go
  through the flow's `format`.

Heartbeats are ordinary entries with source `heartbeat` and level `INFO`. They
are generated after the flow's filter and rate-limit stages, so filters do not
suppress them, and they reach every sink in the pipeline.

## Environment Variables and Flags

Every setting is also a variable and a flag by its path: `logging.level` is
`LOGWISP_LOGGING_LEVEL` and `--logging.level`. Pipelines are not: their flags
and variables replace the file's whole, and an array-indexed path such as
`--pipelines.0.name=x` is an unknown option (exit code 2). See
[CLI](cli.md#options) and [Environment Variables](cli.md#environment-variables).

## Validation

The configuration is checked offline when it loads, at every reload and by
`lw --check`. Each check reports every key's problem and the first broken
rule between a table's keys, in every table (the top level, `logging`, each
flow stage, each source and sink), by its key's path, a list entry's by its
index (`acl.allow[1]`):

```
Error: Failed to load config: invalid configuration:
pipelines[0].flow.rate_limit.policy: must be one of pass, drop, got "Drop"
pipelines[0].plugin_sinks[http].config: unknown key "tls.enabeld"
```

- Pipeline flags and variables come first, alone: their syntax and keys
  (`--rate-limit: unknown key "polcy"`).
- Settings: the `color` enum and the `logging` ones (`output`, `level`,
  `format`, `sanitization`).
- Pipelines: at least one; names set and unique; a source and a sink each;
  ids unique among a pipeline's sources and among its sinks; one `console`
  source in the whole configuration; no two writers of one file, be they `file`
  sinks, lw's own log or `file` sources with one `position_file`; where a
  chain source confirms, the `file` or chain sink it waits for: the
  pipeline's one, or the one `confirm_sink` names.
- Plugin options are decoded in full: unknown keys at any depth, kinds,
  required keys, enums, ranges, paths, and the `tls`, `auth` and `acl` rules
  of the plugin's side; a `tls` table's rules only when it is `enabled`, and
  without it no key but `min_version`.
- Enums are case-sensitive: `policy = "Drop"` and `target = "STDERR"` are
  refused.
- In plugin options and flow stages, `0`, or `""` for a string, takes the
  key's default, or the meaning its help gives zero (off, none, unlimited). A
  number below its key's minimum is refused, a negative one included where
  zero means the default (`buffer_size = -1`), and so is an `_ms` key over
  9223372036854, the most milliseconds a duration holds.
- Flow stages are checked whether enabled or not: kinds, enums and ranges;
  a filter needs at least one pattern, and each must compile
  ([Filters](filters.md)).
- `auth` enums (`identity`, `node_binding`) are checked whatever `type` is; a
  block naming peers or credentials with `type` `none` or unset is refused
  ([Security](security.md#validation-1)).
- The file itself, before the rest, at start and at every reload: every key
  the schema does not declare outside a plugin's `config` is refused, a line
  each (`config file "…": unknown key "pipelines[0].plugin_sinks[0].confg"`),
  since a misspelled table path would drop the whole table it heads.
- Files a plugin names (certificates, keys, CA files, credentials, password
  files) are read when it is built: at start, at reload and by `lw --check`.
  Those failures name the pipeline and plugin; the files missing altogether
  `lw --check` lists apart, and passes without under `--allow-missing`.

Two listeners on one port pass validation; the second fails at bind and lw
exits 1 ([Networking](networking.md#network-plugins)).

## Hot Reload

`auto_reload = true` watches the configuration file: lw reads it every second
and applies a change once two reads in a row agree, so within about 2 s. A
change to flows alone (`rate_limit`, `filters`, `format`, `heartbeat`) swaps
them in place; any other change rebuilds the service. `SIGHUP` or `SIGUSR1`
rereads it even when watching is off and always rebuilds, so certificates and
credentials rotate without a TOML edit. CLI and environment overrides,
pipelines included, are captured at startup and keep their precedence. A
discovered default file that does not exist is not an error, so an instance
configured by flags or variables alone still rebuilds; once read, though, its
removal fails the reload and the running service stays as it is; restart to
run without the file.

Reload builds a new service from a detached snapshot of the configuration,
validated again, and shuts the old one down only if that succeeds: parse,
validation and construction errors leave the running service intact, as does
a file left without `[[pipelines]]` (emptied, or cut short while written),
which at startup would run the built-in pipe. A listener on a new address that
fails to bind does so after the old service has stopped: lw then builds and
starts the configuration that ran, logging `previous configuration restored`,
and runs nothing only when that fails too, until the watch or a signal
rebuilds a corrected file.

Watch errors (deletion, timeout) are logged without rebuilding; a change of
the file's group or other permission bits is logged once, and an edit that
came with it applies like any other. A file found without `-c` that group or
others may write is refused, as at start, until its mode is put back. Queued
changes are combined, and while a service runs, unchanged pipelines and status
settings do not trigger another rebuild. Removed file keys fall back to the
remaining sources on the next successful load.

- Reloaded: pipelines, sources, sinks, flow stages, `status_reporter`, `color`
- Not reloaded: `logging.*` (applied once at startup), `quiet`, `auto_reload`
  (the watcher is not restarted)

The rebuild is total but for the listening sockets, which stay bound: every
connected client is disconnected, one connecting meanwhile waits for the new
service, and chain sinks reconnect on their own backoff schedule. A swap
in place keeps them all, and file sources read on from where they were: the
next entry takes the new flows, the flow's counters go on, and the new rate
limiter starts with a full bucket
([Architecture](architecture.md#configuration-reload)). A flow that does not
build is logged and changes nothing.

## Type Reference

Each TOML type, its Go type, and its command-line / environment form:

- String (`string`): plain text.
- Integer (`int64`): decimal string.
- Float (`float64`): decimal string.
- Boolean (`bool`): `true` / `false`, or a bare flag for `true`.
- Array (`[]T`): only in [pipeline specs](cli.md#pipelines), as a repeated key.
- Table (struct): nested path with `.` (flags) or `_` (environment).
- Path (`string`: a plugin's `directory` and `*_file` keys,
  `logging.file.directory`): `~` alone or a leading `~/` is the home directory
  where lw opens it (`--dump` prints it as typed); `~user` stays as typed; a
  relative path starts at lw's working directory. The configuration file's own
  path (`-c`, `LOGWISP_CONFIG_*`) is read as typed.

In the file a key takes its own TOML type: `quiet = "true"`, `interval_ms =
"1000"` and `interval_ms = 1000.0` are refused (`quiet: takes true or false`),
and so is a string where an array belongs. A number key takes an integer too. A
plugin's `config` table is read by lw's own schema, which converts text and a
whole float as a pipeline spec's options are converted.

Integer keys refuse fractions and out-of-range values; number keys refuse inf
and NaN. A suffix names a key's unit: `_ms` milliseconds, `_mb` megabytes of
1,000,000 bytes, `_bytes` bytes, `_hours` hours. Configuration files are TOML
only.
