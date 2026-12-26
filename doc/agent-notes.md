# Agent notes

What earlier agents learned that neither `AGENTS.md` nor the docs state.

- `go.sum` for a dependency version not yet tagged: its lines hash the
  module's files, so they are made from the dependency's branch before the
  tag exists. `golang.org/x/mod/zip.CreateFromVCS` at the branch head, then
  `dirhash.HashZip` gives the `h1:` line and `dirhash.Hash1` of its `go.mod`
  the other. Run the program on a published version first and compare with
  the `go.sum` here; a merge that changes the tree changes the hash.
- A version named in `go.mod` before its tag exists is asked of
  proxy.golang.org by every CI run, and the proxy remembers "not found" for up
  to 30 minutes after the tag is pushed. Go then fetches the module with git,
  which the FreeBSD VMs (the Package workflow's `freebsd` job, and
  `freebsd.yml`, which Test and Release run) and the image's builder lack:
  those jobs fail at the download while the others pass, and pass on a rerun
  once `https://proxy.golang.org/<module>/@v/<version>.info` answers.
- The rc.d script runs nowhere but the Package workflow's `freebsd` job, in a
  FreeBSD VM: a change to `deploy/package/logwisp.rc` is verified by what
  that job asserts. Its shell runs with `nounset`, under which `/etc/rc.subr`
  does not load: source it after `set +u`.
- A PR touching a path of the Package workflow runs all its jobs on every
  push.
- `net/http` reads on, up to 256 KiB, into a request body its handler left
  unread, before it sends the answer: a test expecting an early refusal sends
  its body whole.
- A pipeline's exit status is its last command's: `go build ./... | tail`
  succeeds on a failed build. Gate on the build itself.
- A comments-only change is checked by printing each changed Go file with its
  comments dropped (`go/parser` mode 0, then `go/printer`) beside HEAD's: the
  same output means only comments changed. A tag's `help:` is code to that
  check, and shows in `lw --schema`, the TUI and the website.
- What a plugin's construction brings goes with a rebuild, not every reload:
  revoked tokens, ended streams and connections, files read again per `from`,
  startup warnings. A watched edit of flows alone swaps them and keeps it all.
- A tag the proxy still answers "not found" for is fetched from git with
  `GOPROXY=direct GONOSUMDB=<module> go mod download -json <module>@<tag>`,
  whose `Sum` and `GoModSum` are the `go.sum` lines the proxy and
  sum.golang.org serve once they have it; `GOSUMDB=off` would also stop the
  toolchain download from verifying.
- An `e2e` job that fails in its playwright step, before any script runs, is
  the runner, not the change: its apt lines show whether it reached the Ubuntu
  archive, and an image build that failed once installs on the next run.
- The Release workflow moves a `nightly` tag every night, so a version read
  from `git describe` passes `--match 'v[0-9]*'`, as the Makefile and
  `lw-deploy.sh` do; without it a build of main reads `nightly-N-gHASH`. A
  pull request that changes `release.yml` runs its jobs and publishes nothing.
- A test that needs another user runs from a root shell without sudo:
  `go test -c -o <file> <package>`, then
  `setpriv --reuid 65534 --regid 65534 --clear-groups <file>` from a
  directory that user can enter. A test run with `HOME` moved keeps `GOPATH`
  and `GOCACHE` as they were, or the toolchain downloads again.
- lw's tests pass against a config library whose answers changed: what an
  operator reads is held by running the binary on a fixed list of broken
  files and comparing the lines and exit codes with the release before.
- A full-speed run of a pipeline whose sink drops (`file`, `tcp_chain`,
  `http_chain`) measures nothing between two builds: each drops its own share
  of the input. Pace the input, or raise `buffer_size` past the burst, and
  count what arrives; a file source hands on a tenth of a second's lines at
  once.
- Goroutines that each wake on a timer of their own cost about 20 µs a wake
  in a process otherwise idle, most of it the scheduler looking for work: a
  thousand watchers on 100 ms tickers took a fifth of a core. One loop that
  looks at all of them costs its syscalls.
- `ReadDir` on a directory opened in an `os.Root` stats every entry to learn
  its type; on one opened by its path the listing carries the types. The file
  source lists by path and opens the files in its root.
- terminal v0.38: once its terminal is gone, `PollEvent` answers
  `EventClosed` at once, every call. A loop that goes on after it, as lw's
  does until its pipelines stop, waits on something else or spins.
  `SetSignalMode(false)` leaves SIGTERM and SIGHUP to the program.
- `core.Queue.Offer` yields once to the reader of a full queue. Whether the
  reader then runs is the scheduler's, which takes a goroutine from its
  global queue out of turn every 61st time: a test of it counts, and does not
  expect every batch through.
- The file source's place is held by a random program: writes, rotations by rename
  or copy, stops, kills. What it found took one run in a thousand to show, under
  load: a change to `internal/source/file` runs `go test ./internal/source/file
  -run EveryLine -parallel 40 -timeout 20m -args -seeds 4000`, two or three minutes
  on four cores.
- Between a look at a name and the next anything may have been renamed, copied or
  emptied, several times. A listing of archives is taken until two agree and its
  files are checked once open; whether a file is a copy is asked before whether its
  original was emptied, so that a cut between the two shows; and two archives can
  have one file time, as the clock of a loaded VM stands still for some ms.
- What a chain does in an outage shows with three lw on loopback: an edge, a relay
  and a next hop that is down, answers late (a stand-in that sleeps before its
  204) or refuses for good (`max_body_bytes` under the batch). How often the
  relay's file holds a line tells a flood, and whether the lines written after
  arrive a wedge: both passed every unit test.
- A sender that measures an `http_chain` source waits for each answer and sends a
  `503` again, as the sink does: one that posts on measures the refusals. Builds
  alternate, as a run's rate moves by a tenth on a shared machine.
- A link that only writes cannot tell a receiver that hangs from one that reads:
  the kernel takes what is written until its buffers fill. Stop the receiver
  (`kill -STOP`), write for some seconds, then kill it: what arrives after shows
  whether the sender held what nobody answered for.
- A sender that waits for an answer runs in turns with its receiver, and loses
  the half it gained by encoding while the other decodes. Building the next
  batch while the last is on its way gave a seventh back; a batch of 256 where
  it was 100 gave a third more.
