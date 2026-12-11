# Contributing

Thanks for helping with LogWisp. This file says what is welcome and how to
send it; how LogWisp is built is in `doc/`, starting at `doc/README.md`.

## Ways to help

- **Report a bug** in an issue: what `lw --version` prints, the platform
  (Linux or FreeBSD, its release, amd64 or arm64) and how lw was installed (a
  package, `make install`, the image or a download), the configuration or
  command line with addresses, names and secrets replaced, the steps that show
  it, and what you expected. `lw --check` names a configuration's problems, and
  `--logging.level=debug --logging.output=stderr` shows what lw did.
- **Take an open item**: the items in `doc/todo.md` whose status is
  `open to contribution` each name their fix, stay in this repository, and are
  judged from their diff, test and CI. List them with
  `grep -n -B3 'Status: open to contribution' doc/todo.md`.
- **Fix a document** that says something the code does not do.

Anything else, a feature, another todo item or a change to a flag, a
configuration key or the chain protocol, starts as an issue, so that it is
agreed before the work begins.

## Making a change

1. Use the Go version `go.mod` declares. `make build` builds `bin/lw`, and
   `make` alone lists the targets ([Installation](doc/installation.md)).
2. Follow the Working rules in `AGENTS.md`. `doc/agent-notes.md` holds the
   traps a change meets.
3. Pass the gates before sending: `go build ./...`, `gofmt -l` on the changed
   files and `go test` on the packages the change touches, plus the rest of
   `AGENTS.md`'s Gates where they apply. `make verify` runs them with the cross
   builds, and `make e2e` the end-to-end scripts, on Linux; CI also runs the
   whole suite on FreeBSD.
4. Write each commit message as a subject alone, with no body or trailer, at
   most 72 characters: the version it makes, the next patch or, for a new
   feature or a break, the next minor, then the area in lowercase and what
   changed (`v0.45.3 sink: ...`); `docs:` instead for a change to documents
   alone.
5. Open one pull request for the change, from a branch off the latest `main`,
   its body a short list of what changed, ending `gates passed`.

An agent writing the change reads `AGENTS.md` first.

## License

Send only what you wrote or may license. What you send is licensed under the
repository's BSD-3-Clause license (`LICENSE`).

## Security

Report a vulnerability privately, through the repository's Security tab
("Report a vulnerability"), never in a public issue.
