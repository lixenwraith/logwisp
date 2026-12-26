# To Do

Planned work. Each item states what remains and the smallest thing that would
close it. Finished items move to the design doc they belong to, and a gap
deferred there stays in that doc's "Not Implemented" list.

Priorities: P0 blocks a release, P1 is wanted next, P2 is convenient follow-up,
and P3 is an idea.

A status says who may move an item now, or what it waits on:

- `to review`: an item's first state. Its priority is a first guess and its
  next step is not chosen; the maintainer's review sets both.
- `ongoing`: begun, on a branch or in rounds of checks.
- `planned`: wanted next and ready to start; the maintainer's.
- `open to contribution`: anyone may take it. The fix is named and nothing in
  it is left to choose, it touches this repository alone, and a reviewer can
  judge it from the diff, its test and CI.
- `needs decision`: waits on the maintainer's choice, which the item names.
- `on hold`: waits on what the item names: a prerequisite or an outside event.
- `backlog`: wanted, with nobody on it and nothing scheduled.

Only `open to contribution` invites an outside pull request
([Contributing](../CONTRIBUTING.md)); ask in an issue before taking any other.
A change that starts, decides or unblocks an item sets its status, and one that
lands it deletes it.

## Packaging

[Installation](installation.md#packaging-status) lists what is in place. The
`lw` name is free in Arch (official repositories and AUR), Ubuntu 24.04 and
26.04, and the FreeBSD 15.1 ports tree; `go install`, FreeBSD's
`USES=go:modules` and Debian's dh-golang expect the module path
`github.com/lixenwraith/logwisp`. Both recipes download the tagged source of
the version they name (`pkgver`, `DISTVERSION`), which the commit tagged sets
to its own. What follows needs push rights, an identity or a release tag.

### Tag the first release

- Priority: P0
- Status: to review
- Affected files: none; the recipes in `deploy/package/` name the version

Tag the merged main commit and publish the draft release its tag makes:

```
git tag -a vX.Y.Z -m vX.Y.Z      # git tag -s signs it with your key
git push origin vX.Y.Z
```

- The release workflow tests, builds and drafts the release: the archives,
  the `.deb` packages, the source archive `logwisp-X.Y.Z.tar.gz` and
  `SHA256SUMS` ([Installation](installation.md#downloads)). Publishing the
  draft is a person's step.
- The repository variable `DEB_MAINTAINER` (`Name <email>`) names the
  published `.deb` packages' maintainer; without it they carry the
  Makefile's placeholder.
- The Makefile's builds then stamp `vX.Y.Z` (from `git describe`), and
  `go install github.com/lixenwraith/logwisp/cmd/lw@vX.Y.Z` works. GitHub
  also serves `archive/vX.Y.Z.tar.gz`, which the PKGBUILD downloads.

### Publish the AUR package

- Priority: P0
- Status: to review
- Affected files: `deploy/package/arch/PKGBUILD`
- Prerequisite: the release tag

- Once: an account on aur.archlinux.org holding the public half of an SSH key
  (`ssh-keygen -f ~/.ssh/aur`), and in `~/.ssh/config`:
  ```
  Host aur.archlinux.org
    IdentityFile ~/.ssh/aur
    User aur
  ```
- Clone the package's repository, empty until the first push creates the
  package; the AUR takes only the `master` branch:
  ```
  git -c init.defaultBranch=master clone ssh://aur@aur.archlinux.org/logwisp.git ~/aur/logwisp
  cp deploy/package/arch/PKGBUILD ~/aur/logwisp/
  ```
- In the copy: the `# Maintainer: Name <email>` line, `pkgver=X.Y.Z` and
  `pkgrel=1`, then `updpkgsums` (pacman-contrib), which replaces
  `sha256sums=('SKIP')` with the tag tarball's sum. The repository's PKGBUILD
  keeps `SKIP`: `make arch` builds it from the working tree.
- `makepkg -si` builds, runs `check()` and installs; `namcap PKGBUILD` and
  `namcap logwisp-X.Y.Z-1-x86_64.pkg.tar.zst` lint the recipe and the package.
  A clean chroot (`extra-x86_64-build`, from devtools) shows a missing
  dependency.
- `makepkg --printsrcinfo > .SRCINFO` after every change to the PKGBUILD;
  `git add PKGBUILD .SRCINFO`, commit, `git push`. Commit only those two: the
  build leaves `src/`, `pkg/` and the tarballs beside them.
- A later release repeats the copy's steps with its version; a fix to the
  recipe alone raises `pkgrel`. Optionally a `logwisp-git` package built from
  the main branch.

### Submit the FreeBSD port

- Priority: P1
- Status: to review
- Affected files: `deploy/package/freebsd/`
- Prerequisite: the release tag

`sysutils/logwisp`, copied into a ports tree with `cp -RL` (`files/logwisp.in`
links to `deploy/package/logwisp.rc`):

- `DISTVERSION=X.Y.Z` and `MAINTAINER=` your address.
- `make makesum` writes `distinfo`, the checksums of the `.mod` and `.zip` that
  the Go proxy serves for `GO_MODULE` at the tag.
- The `logwisp` user needs an ID registered in the ports tree. Take a number
  below 1000 that is free in both `/usr/ports/UIDs` and `/usr/ports/GIDs`, and
  add to the same patch:
  ```
  UIDs: logwisp:*:NNN:NNN::0:0:LogWisp log transport:/nonexistent:/usr/sbin/nologin
  GIDs: logwisp:*:NNN:
  ```
- `portlint -AC`, `poudriere testport` on 14.x and 15.x jails, then a Bugzilla
  report with the port directory and the UIDs/GIDs diff.

### Build the port in the FreeBSD job

- Priority: P2
- Status: to review
- Affected files: `.github/workflows/package.yml`
- Prerequisite: the release tag

With a tag, the packaging workflow's FreeBSD job can build the port itself
from a ports tree (`make stage check-plist` in a `cp -RL` copy of
`deploy/package/freebsd/`), rather than BSD make on the checkout.

### Package for Debian and Ubuntu

- Priority: P2
- Status: to review
- Affected files: a new `debian/` directory

- `make deb` serves direct installs, and the release workflow publishes its
  packages. A PPA builds from a signed source package without network
  access: a `debian/` directory (changelog, control, rules) and the Go
  modules vendored into the source tarball.
- The archive wants every Go dependency packaged (dh-golang); the
  `lixenwraith` libraries in `go.mod` are not.
- `lintian` on the `make deb` package reports `no-changelog` (a source
  package's `debian/changelog` provides it), `statically-linked-binary` (lw
  is static by design) and `maintainer-script-calls-systemctl` (dh's scripts
  use `deb-systemd-helper` instead).

## Platforms

### Build and test for Windows

- Priority: P3
- Status: open to contribution
- Affected files: `internal/source/file/file_watcher.go`,
  `internal/source/file/place.go`,
  `internal/authz/scram.go`, `cmd/lw/auth.go`, `cmd/lw/main.go`,
  `internal/config/file.go`, `internal/tlsx/tlsx.go`, the tests that call
  `syscall.Mkfifo`, `Kill`, `Dup` or `GetsockoptInt`,
  `.github/workflows/test.yml`

`GOOS=windows go build ./cmd/lw` stops at Unix-only calls: `inodeOf`'s and
`linked`'s `syscall.Stat_t`, the `position_file`'s `Flock` and `O_NOFOLLOW`,
`readDescriptor`'s `fcntl` for `/dev/fd/N` passwords, `lw
auth` keeping a file's owner, and `SIGUSR1`. With those behind `unix` build
constraints it builds. The mode checks read POSIX bits Windows does not keep,
so as written they would refuse every log and credentials directory there.
Closes with lw building and its Go tests passing on `windows-latest` in the
Test workflow: those calls and the mode checks skipped on Windows, a
reload by the file watch alone, `/dev/fd` passwords and a `position_file`, which
knows files by their inodes, refused there, and the FIFO and signal tests behind
`unix`. A Windows service, installer and package
stay out of it.

## Configuration

### lw's own rules for a log file's name and retention

- Priority: P3
- Status: to review
- Affected files: `internal/config/config.go`, `internal/config/validate.go`

A file's `name`, a blank `logging.file.directory` and a `retention_hours` no
duration holds pass the load, and the writer refuses them in its own words
and under its own keys (`retention_period_hrs`; `max_total_size_kb` when it
deletes a file being written). Closes with rules of lw's own, a `Check` for
the name and the directory and a range for `retention_hours`, so the load
names lw's key.

### Review the reload path on config v0.4.0

- Priority: P2
- Status: to review
- Affected files: `internal/config/loader.go`, `cmd/lw/reload.go`

The loader now refuses unknown keys and runs the validator on every reload,
the watcher's included, and lw dropped its own second read and second
validation for it. No adversarial pass has gone over that path: a watched
edit racing a signal, the validator reading the manager's state on the
watcher's goroutine, and each event's log line. Closes with one such pass
and a test for whatever it finds.

### Plugin options in the file keep their TOML type

- Priority: P2
- Status: needs decision
- Affected files: `internal/config/schema.go` (`coerce`, `coerceValue`),
  `internal/config/loader.go`

A setting or a pipeline field in the file keeps its TOML type, which
lixenwraith/config holds it to, but a plugin's `config` table passes through
`coerce`, which converts text and a whole float for the command line's specs
and the composer's JSON: `max_size_mb = "5"` loads there and is refused as
`interval_ms = "1000"`. Closes with a file's plugin options taking their TOML
type alone, specs and JSON converting as now; the choice is whether to.

## Chaining

### Acknowledge entries on `tcp_chain`

- Priority: P2
- Status: needs decision
- Affected files: `internal/chain/proto.go`,
  `internal/sink/tcpchain/tcpchain.go`, `internal/source/tcpchain/tcpchain.go`

The protocol has no answer, so what is in flight when a link breaks is lost, and
a `file` source's place moves once the sink's queue has an entry. The choice is
whether it gets one: `http_chain` has it, and a second one is a second resend to
keep bounded. Taken, an optional field in the `Hello`, answered by the source,
would have it write back how many lines its pipeline's sink has, and the sink
keep those not yet counted, up to a bound, to send them first on the next link.
Closes with both plugins on `core.Receipt` under `confirm`, as the `http_chain`
ones are, and `test/delivery-test.sh` run over both transports.

### Fan a confirmed batch out without repeats

- Priority: P3
- Status: needs decision
- Affected files: `internal/chain/proto.go`, `internal/core/receipt.go`,
  `internal/pipeline/pipeline.go`, `internal/sink/httpchain/httpchain.go`,
  `internal/source/httpchain/httpchain.go`, `internal/config/validate.go`

A source that confirms takes one sink, which the load checks: a batch one of
several lost is sent again, and would repeat in those that have it for as long as
that one has not. A batch's id in a header, and the source keeping which sinks had
that batch whole, would let dispatch pass them over at the next try. The choice is
whether a relay that archives and forwards in one pipeline is worth that state,
two pipelines doing it today. Closes with the load's rule gone, and a relay's
archive holding each line once while its next hop is down.

## Performance

[Architecture](architecture.md#performance-notes) holds what was measured.

### Fields are decoded and encoded again by the txt and json formats

- Priority: P2
- Status: to review
- Affected files: `internal/format/adapter.go`, and the formatter of
  `github.com/lixenwraith/log`

An entry's `fields` are JSON text; the formatter takes a map, so the adapter
decodes them and the formatter encodes the map again, its keys sorted. In a
pipeline that formats envelope lines as json that is about half the CPU (of
7.3 s for 1M lines) and 20 of the 22 allocations a line. A formatter call
that takes the fields as written would close it; it would write their keys in
the order they came, which is a change of output to decide first.

### The chain sources decode each entry with encoding/json

- Priority: P2
- Status: to review
- Affected files: `internal/chain/proto.go`

`chain.DecodeEntry` is 42% of an aggregator's CPU in a profile of a
`tcp_chain` source feeding the json format and a null sink. A reading of the
line's own keys, as the file source has for envelope lines (`envelope` in
`internal/source/file/file_watcher.go`), with the decode kept for any other
line and a fuzz test holding the two equal, would close it.
