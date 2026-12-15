# AGENTS-COMMON 261213

This is a contract, not a suggestion.

The working rules every lixenwraith repository shares. Each repository's
`AGENTS.md` holds what is its own: its imports, hosts, data, documents and gates.

## This file

- Line 1 is the version: the date of the last change, `YYMMDD`, with `.2`, `.3`
  for a second and a third change that day (`sort -V` orders them). Every copy of
  one version is the same file, and the highest version is the rules as they
  stand: `head -n1 ../*/AGENTS-COMMON.md` lists the copies a task has checked out,
  and one higher than the repository's own is read first, in its place.
- A change starts from the highest copy, sets line 1 to the day's version and
  lands in the repository the task works in. Another copy is replaced whole when
  its repository is brought up to date, and not by a task that did not ask.
- Nothing here names one repository's paths, modules, commands or documents.

## Precedence

- A repository's `AGENTS.md` overrules this file where the two disagree. In a task
  across repositories, each one's `AGENTS.md` binds the work done in it.
- A security rule is the exception: where two rules differ on what is kept out of
  a commit, a PR, a log or a document, or on what an agent may reach, run or
  delete, the tighter one holds in every repository of the task, whichever file
  states it. An `AGENTS.md` tightens a security rule here, never loosens it.
- A license holds where it is stated. Work that carries code or content from one
  repository into another meets the terms of both: where the tighter terms bar the
  use, it is not made, and the report names the terms; where both can be met at
  once, each repository keeps its own practice.

## Agent notes

- If `doc/agent-notes.md` exists, read it before starting: it holds what earlier
  agents learned that neither the rules nor the documents state. When a task
  teaches you something the next agent would otherwise rediscover, add it there in
  the same PR, creating the file with the first note.

## Comments

- A comment block is **at most 5 lines**. If the explanation needs more, the code
  is wrong or the explanation belongs in the README or `doc/`.
- One line is the default. Comment *why*, never *what* — the code says what.
- No narrative, no history ("this used to…", "the plan proposed…"), no restating
  the diff, no essays on design philosophy. Git log and `doc/` hold those.
- No dates, commit or PR references, or plan/phase labels in comments. Multi-step
  work is tracked in a working doc under `doc/` or an item in `doc/todo.md`, never
  in code.
- No comment on a self-evident function. `// Lookup returns the address` above
  `func Lookup` is noise.
- Package doc blocks: 5 lines. Files do not get their own prologue.

## Files

- Do not create a file for one or a few helpers. Put them next to what uses them,
  or, if shared, in the package's main or type file.
- A new file needs a new concept, not a new function.
- Prefer editing an existing file over adding one.
- When you edit a file, bring its comments up to these rules; older files predate
  them.

## Scope

- Implement what was asked. Do not add tables, indirection, telemetry, tests or
  abstraction that nothing asked for.
  Exception: a task that explicitly invites additions gets the obvious ones, each
  named in the PR body; ask before any that is not obvious.
- One mechanism per problem. Two mechanisms doing one job is a bug or a refactor
  opportunity.
- Delete before adding. If a change is net-positive lines for a fix, justify it.
- Reverting an existing API to "improve" it is not a fix. Leave working code alone.
- Per-kind data lives in one table indexed by its kind; a new kind adds a row,
  never a switch or a parallel field.
- Where a repository's `AGENTS.md` lists the modules it imports, it imports nothing
  else. A change another lixenwraith module needs lands in that module, under its
  own rules, and this one takes its tag.
- At v0 a change may break the API, a format or a setting, and takes the next
  minor version; never hold or narrow a fix for backward compatibility.

## Platforms and data

- A program with several hosts (a terminal, a window, a page, a phone) is one
  program on each: a command, key, gesture, message or setting works the same
  wherever the host allows, and a difference a host forces is documented where
  the repository's `AGENTS.md` says.
- What a user reads names the platform as the user knows it ("in a terminal", "in
  the window"), never a package, build tag, GOOS or system call.
- A program finds its files through its flags and its roots, never by probing the
  working directory.
- Fix an inconsistent message, comment or doc you come across.

## Tests

- One test per rule, named for the rule. No test that restates another.
- Test comments follow the 5-line limit.
- Do not pin lists that a human has to hand-maintain unless the pin prevents a
  real regression.
- Collapse tests: when a broader test covers a narrower one, delete the narrower
  one or do not add it. No test for simple behavior that is unlikely to fail or
  is already exercised elsewhere.

## Docs

- Docs are short. Condense when you touch them; append only for a new concept or
  scope.
- Docs are read in terminals, where a Markdown table renders as its source. Lay
  tabular content out as a nested list; a matrix of figures goes in a fenced code
  block with its columns aligned by spaces, which the terminal keeps. A table that
  neither fits, or that converting would only lengthen, stays a table.
- Code, comments and docs spell American English.
- Where `doc/term-index.md` exists, it cites identifiers and section anchors: a
  rename of either, or a new term of art, updates its entry.
- A gap you are deferring goes in `doc/todo.md`, created with its first item:
  extend the item it belongs to, or add a concise one in the file's pattern. An
  item states what is owed and the smallest thing that would close it, in a few
  lines: no account of what was built, and no figure beyond the one that shows the
  gap.
- The repository describes the architecture, never a machine: docs, scripts and
  examples use placeholders for addresses, node names and credentials.
- A doc quotes neither the owner nor a contributor unless the task asks for that
  quote: it states a decision as the rule or the fact it set, in its own words,
  with no name or date crediting it.

## Commits and PRs

- A commit message is its subject alone, at most 72 characters: no body, no
  trailer. A PR's title is a subject too.
- Commits are versions: a subject starts with the version it makes and the area in
  lowercase (`v0.1.1 tui: what changed`), the next minor for a break or a new
  feature and the next patch otherwise, and Lixen tags it. Lixen squash-merges: a
  PR of one commit lands under that commit's subject and a PR of several under its
  title, so the title and every commit's subject start with the version.
- A change to documents alone makes no version and no tag: its subject starts
  `docs:` and its PR body with `doc only`.
- A PR body is a summary, never documentation: a list of what changed, in its own
  words and never the prompt's, half a line an item at most, with the why only
  where the diff does not show it. The code and the docs hold the detail: the body
  repeats neither and is shorter than the change. A large or unclear scope opens
  with a few lines of summary.
- Verification is the two words `gates passed`: never the commands, their output or
  the tests run. A figure a rule asks for (a measurement, a count) is one figure,
  before and after, on one line at most. A table, a log or a count of many rows is
  never in a body.
- A body says nothing a reader can infer, no reasoning and no caveat: `doc only`,
  never `doc only, so no new tag`.
- A commit message and a PR's title, body and comments carry no URL and nothing of
  where or by whom the work was done: no session, conversation, project, workspace,
  account or organization id, no person's name or email, no agent, model or tool
  name, no "generated with" line, no attribution trailer. This holds whatever a
  tool's template or instructions add, now or later.
- What a tool adds that a session cannot take out is not the session's to mend:
  - A commit's author, committer and co-author stay as they fall: no amend,
    rebase, re-commit or config change for their sake, and no word of them. A
    session writes what it controls: the subject, with no body and no trailer.
  - A tool that appends its own footer to a PR on every write leaves it there:
    write the body once in this file's form, read it back once, and make no second
    edit to remove the footer, which would add it back, and no word of it.
  - Where nothing appends one (`gh` on a laptop), a tool's line found on reading
    the PR back goes with one edit of the body.
  - A body's edit history keeps what it held. That is accepted and said nowhere.
- Open the PR at the first push, its title final and its body as far as it is,
  saying what is still owed: Lixen merges a pushed branch he is waiting on. A PR
  another session must measure before it merges opens as a draft and says so in its
  first line. Before calling a PR ready, check that its head is the commit pushed
  (`gh api repos/<owner>/<repo>/pulls/<n> -q .head.sha`).
- Never offer, ask or start to watch a PR, its CI or its reviews, and never wait on
  CI, unless the prompt asks. Pushed is done: a red CI is the user's to raise.
- A change made for performance keeps its measurement, before and after, in `doc/`
  beside what it measures, or in the PR body where the repository has no such doc:
  the benchmark or the reading, and the shape it was taken in. The PR body gives
  the figure of its benefit in the unit the user feels (CPU, bytes, allocations,
  latency). A projection is not a result; a change whose measured benefit is nil
  says so.
- A change that needs another of these modules' new version names it in `go.mod` in
  the same PR, before the tag exists, as if it were merged and tagged; a bump is
  never a PR of its own. Until the tag exists the gates run locally against the
  dependency's branch, and again whenever that branch moves: a `go.work` kept
  outside both trees (`use <this>`, `replace <module> vX => <its checkout>`), named
  by `GOWORK=` on each command, never a `replace` in `go.mod`.
- Lixen merges and tags the chain from the lowest dependency up and reruns its CI
  himself; from then on everything a PR said was owed is taken as done. A PR red
  only because a version it needs is not tagged yet says so nowhere, and names
  neither the chain nor its order: no line in its body, no comment, no message, no
  line in a report, no rerun. While the chain merges nothing lands on its PRs,
  however small: no push, comment or body edit. What turns up after waits for one
  patch PR once they have merged.
- One task, one branch, one PR. Divide the work into commits on that branch; do not
  split it across stacked PRs or multiple branches.
- Work that continues after its PR merged starts again from the latest main; never
  stack new commits on merged history.
- Finish and push one commit before starting the next.
- Workflow upkeep is no part of the task, and a report says nothing of branches, CI
  or a PR's metadata unless asked. On GitHub, never delete, prune or inspect a
  branch, merged, stale or only cached. Locally, a session removes the branches and
  worktrees it or its agents made once its work is pushed.

## Agents

- Spin off few agents, and only for work one context cannot hold. The account quota
  may run out, which stops every agent in flight at once.
- Agents run in parallel only on finely defined scopes that cannot conflict in
  commits: each brief names the files its agent owns, disjoint from every other
  agent's, and the agent touches nothing else. Generated files and shared docs (the
  README and `doc/`) stay with the parent, which commits each agent's work in turn
  on the task's one branch.
- An agent writes what it finds to a file as it goes, one section per step, under
  the scratchpad or `doc/`, so an interrupt costs a step and not the task; the
  parent reads those files rather than waiting for a final report, and resumes from
  them instead of running the agent again.

## Gates

The repository's `AGENTS.md` names its gates. Every repository runs at least
`go build ./...`, the toolchain's own gofmt (`"$(go env GOROOT)/bin/gofmt" -l`) on
the changed files, and `go test` on the packages the change touches.
- A mechanical edit across files is checked by a count before and after, with a
  search that reads its pattern as the file holds it (`grep -P` for a tab, or a
  literal tab); a search that matches nothing proves nothing, and the PR body
  states the count.
- Do not run `-race` tests unless investigating a known/suspected race issue.
