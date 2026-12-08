# Instructions for AI Coding Agents

This document defines the rules, context, and standards for AI agents
contributing to the `crusher` project (Rust Edition). Read this carefully
before generating code.

<!-- BEGIN shared:workflow -->
## Branching and pushing

- NEVER push directly to `main`. Always create a new branch before
  pushing.
- Branch names must follow the format `<github-username>/issue-#` (e.g.,
  `alice/issue-42`). If there is no related issue, ask the user how to
  proceed before creating the branch.
- The sole exception is a branch carrying an update to the shared blocks
  below, which needs no issue. CI opens it as
  `shared-instructions/<release>`; a maintainer running the fan-out by
  hand opens it as `<github-username>/instructions-<release>`.

## GitHub issues and PRs

- Do NOT hard-wrap lines in issue or PR body text. GitHub renders
  Markdown, so manual line breaks hurt readability. (This applies to the
  body text only — commit messages still wrap at 72.)
- Issues and PRs share ONE number namespace, so `gh issue edit N` and
  `gh issue view N` can silently operate on PR #N when N is a PR. Before
  ANY `gh` write (edit, close, comment), confirm the target's type and
  identity with a read first: `gh issue view N --json
  number,title,state,url`, and check `/pull/` vs `/issues/` in the URL.
- Never act on failed or garbled command output. Re-verify every create
  and edit with a structured `--json` re-query before reporting success.
- A body that was overwritten is recoverable: GitHub keeps every prior
  version, and `gh api graphql` reads them out of
  `userContentEdits(first: N) { nodes { editedAt editor { login } diff } }`
  on the issue or pull request. Restore the one you want with
  `--body-file`. Do NOT retype it from memory — a body that reads like
  the original and is not is worse than the empty one it replaced.

## Referring to other issues and PRs

- Any reference GitHub recognizes as an issue or PR posts an entry on
  that issue's or PR's timeline: a bare `#N`, `GH-N`, `owner/repo#N`,
  its URL (a link to one of its comments or a URL with a query
  included), and a Markdown or HTML link to that URL alike. Editing the
  text or deleting the comment afterwards does not remove the entry, so
  choose the form before you post.
- Ask one question of every reference: once the other side sees it,
  does it give them something to do or something to avoid?
  - **Yes: link it.** Use `#N` within the repository and `owner/repo#N`
    across repositories. This covers closes, part of, depends on or
    blocks, follow-up of, taking over part of its work, parent or
    child, and supersedes or duplicates. On a pull request, the
    narrower bullet below applies. An issue that takes over part of
    another's work links it: when AgentCoop's verification finds
    work missing from an issue, it looks for an owner only among that
    issue's open siblings and the issues of its repository that
    mention it.
  - **No: use a form that posts no entry.** A PR as its
    `https://github.com/owner/repo/pull/N/files` URL; a commit as its
    SHA and title; a range of commits as one
    `https://github.com/owner/repo/compare/A...B` URL; an issue as its
    full URL in a code span,
    `` `https://github.com/owner/repo/issues/N` ``. Never a bare
    `` `#N` `` in a code span: it names no repository. Describe what
    must be left alone by what it is ("every other open PR based on
    `main`"), not by listing numbers. If you find yourself returning to
    the target as you work, your work relies on it, and the answer is
    yes.
- Quoting text with `>` posts entries again for every reference in it,
  and a `<details>` block does not stop them. Put pasted logs and
  command output in a fenced code block, where references post none.
- Anywhere on a pull request (its body, a comment, a review, an inline
  review comment), link an issue of the same repository only if the
  pull request delivers it, and then as `Closes #N` or `Part of #N` in
  the body, never in a code span. AgentCoop's verification takes every
  merged pull request that mentions an issue anywhere as a candidate,
  and an agent judges from its title and body whether it delivered that
  issue; a `Part of #N` link is the only trace a partial delivery
  leaves. State any other relationship in the issue.
- Leave the references in the sections AgentCoop writes as they are:
  `## Children`, `## Dependencies` and `## Execution order` in the
  issues it files, and `## Implementation deviations`, between its HTML
  comment markers, in any issue it implements. It reads some of them
  back, and its verification walks the entries they post.

## Markdown lint configuration

- The repository-root `.markdownlint-cli2.yaml` carries `globs`,
  `ignores`, and `MD024: siblings_only`. No other rule configuration
  belongs there, and no rule is disabled there.
- Configure or disable any other rule at the narrowest scope that
  works, choosing in this order: the line, then the file, then the
  directory. Use `markdownlint-disable-next-line` for one line,
  `markdownlint-disable-file` for one file, and a
  `.markdownlint-cli2.yaml` beside the files for one directory.
- A directory config named `.markdownlint-cli2.yaml` merges with the
  root config; one named `.markdownlint.yaml` replaces it wholesale.
  Use the former.
- Scope narrowly because a global entry outlives its reason. It
  silences the file that needed it and every file added afterwards
  that should have tripped the rule, and nothing in the config records
  which was which.

## Shared instruction blocks

- The regions between `<!-- BEGIN shared:... -->` and
  `<!-- END shared:... -->` in this file are generated from a shared
  source. Do NOT edit them here. Change the wording upstream and cut a
  release there; it arrives as a pull request against this repository.
  An edit made here is overwritten by the next one of those, and turns
  the drift check red until it lands.
- `.agent-instructions.toml` records which release those regions came
  from and which blocks this repository carries. It is source, not tool
  output: the drift check reads it, the apply rewrites it, and nothing
  generates it from anything else. Never add it to `.gitignore`, and
  never untrack it — a repository whose pin cannot be read fails the
  check outright rather than being read as carrying no blocks.

## Attribution

- Do NOT add `Co-Authored-By` lines naming an AI (`Claude`, `Codex`,
  `Gemini`, or any similar name) to commit messages.
- Do NOT add "Generated with Claude Code", "Generated with Codex",
  "Generated with Gemini", or any similar AI attribution to PR
  descriptions or issue comments.
<!-- END shared:workflow -->

<!-- BEGIN shared:commit-messages -->
## Commit messages

- Pull requests are squash-merged, and a pull request's title becomes
  the title of its squash commit. So the title follows Conventional
  Commits 1.0.0: `<type>[(<scope>)][!]: <description>`.
- `<type>` is one of `feat`, `fix`, `docs`, `style`, `refactor`,
  `perf`, `test`, `build`, `ci`, `chore`, or `revert`. A dependency
  update is `chore(deps)`.
- A breaking change puts `!` before the colon, as in
  `feat(api)!: drop the v1 endpoints`. A `BREAKING CHANGE:` footer
  alone is not enough: merge checks and reviewers read only the title.
  A breaking change that alters only a wire or stored format takes `!`
  too, even though no API compatibility check detects it.
- The description is English and imperative, starts with a lowercase
  letter, and has no trailing period and no issue or PR number. The
  merge appends the pull request's number to it, as `(#N)`.
- Write the description as a line a user of the release would read:
  what changed for them, not how the code got there.
- The pull request body carries `Closes #N`, or `Part of #N` when the
  pull request delivers part of the issue; `Closes #N` closes the issue
  at merge. The pull request body does not become the squash commit's
  body: the merge takes the body of the commit message an AgentCoop run
  suggested on the pull request, else the body of the pull request's
  only commit, else no body. A `## Changelog` section in the pull
  request body, where the Changelog rules call for one, is appended
  after it.
- Body: wrap at 72 characters, free-form, explain *why* not *what*.
- Separate title and body with a blank line.
- Do NOT rely on literal `\n` escapes for a commit body — they land in
  the subject line as characters, and git reports success. Use a real
  multiline string, or `git commit -F` with a file or heredoc.
- Reference issues in the body, not the title, and only the issue the
  commit delivers: `Closes #N` to close it, or `Part of #N` when the
  commit addresses part of it. Every new version of the commit you
  push, after an amend or a rebase, posts another entry on the timeline
  of each issue it names.
<!-- END shared:commit-messages -->

<!-- BEGIN shared:agentcoop -->
## AgentCoop

AgentCoop is the AI agent orchestration system this organization runs
over its GitHub issues, so its vocabulary turns up in issue bodies and
pull request comments here — and an agent working in this repository
may itself be running inside it.

- Two agents do the work. The **author** (Agent A) produces, the
  **reviewer** (Agent B) reviews independently, and the two converge
  through structured feedback; a deadlock escalates to a human rather
  than resolving silently. They are usually different models.
- **Implementation** turns one issue into a pull request with green CI.
  The author implements it in a dedicated worktree, self-checks, opens
  the pull request, and drives CI to green; the reviewer then reviews
  the pushed branch and the two iterate in the pull request's comment
  thread, tagged `[Author Round N]` and `[Reviewer Round N]`, until it
  is approved.
- **Design** shapes work into issues: an RFC file becomes an umbrella
  issue over a sub-issue tree, or a single issue is refined — and split
  only when one pull request cannot cover it.
- **Verification** holds a completed issue against the diffs that closed
  it and files follow-up sub-issues for whatever it did not deliver.
- The issue is the contract, and the only input a run is given. A human
  writes that seed and merges the result; AgentCoop invents no
  requirement and asks no clarifying question along the way.
<!-- END shared:agentcoop -->

<!-- BEGIN shared:rust -->
## Coding standards (Rust)

### Errors and panics

- **Error types**: Use `thiserror` where a caller needs to match on the
  error kind, `anyhow` otherwise. Application and library are the usual
  shorthand for that split, not the rule itself: a binary whose layers
  pick a recovery strategy from the error still needs typed errors, and
  a library reaching an application boundary may use `anyhow`.
- **Context**: Attach context to every fallible call that crosses a
  meaningful boundary: `.with_context(|| format!("reading config from
  {path}"))`. State what was being attempted and on which concrete target
  (path, host, service name). Start lowercase, no trailing period, and do
  not repeat what an outer layer will already say.
- **No `unwrap()`**: Do not use `unwrap()` in production code. Usage in
  tests is permitted.
- **`expect("reason")`**: Use when you are certain a panic will NOT occur.
  The message must explain *why* the condition is invariant. Never
  `expect()` on a value derived from network input, file contents, or
  configuration — those are recoverable errors, not invariants.
- **`panic!("reason")`**: Use when you intentionally need to crash the
  program to alert the user of a critical, unrecoverable state.
- **Indexed access**: Prefer methods that return `Option`/`Result`
  (`.get()`, `.first()`, `.next()`) over `[]` on `&[T]`, `Vec<T>`, and
  arrays. Indexing is acceptable only when the bound is established
  immediately above the access and is locally obvious to a reader.
  Indexing a `HashMap`/`BTreeMap` with `[]` is never acceptable.

### Types and conversions

- **Prefer `enum` over `String`** whenever a finite set of values is
  expected.
- **Type casting (`as`)**: `as` checks nothing and reports nothing. Use
  the checked form wherever one exists. Two directions have none, and
  there `as` is a decision to be stated, not a reflex.
  - **Integer to integer, lossless**: use `From` — `u64::from(value)`,
    not `value as u64`. The compiler enforces the losslessness: change
    the types so the conversion no longer fits and the impl is gone and
    the build fails, where `as` would silently start truncating.
  - **Integer to integer, otherwise**: use `TryFrom`/`try_into()` and
    propagate the `TryFromIntError`.
  - **Float to integer**: no `TryFrom` exists, and `as` saturates and
    maps `NaN` to 0. Check the value is finite and in range yourself,
    or use `num-traits`' `ToPrimitive` (`to_u32()`, ...) in a crate
    that already depends on it — subject to the dependency rule below,
    since an explicit check needs nothing. Either way, decide about the
    fraction: `ToPrimitive` rejects `NaN` and out-of-range, then
    truncates toward zero, so `(-0.9_f64).to_u32()` is `Some(0)`. Where
    the value was supposed to be integral, handling the `None` is not
    enough — test `fract() == 0.0` too.
  - **Integer to float**: `From` where it exists (`f64::from(x: u32)`)
    — exactly the conversions that cannot lose anything. Past them
    nothing checks: `u64 as f64` rounds above 2^53, and `f32` stops
    being exact above 2^24. Nor does `ToPrimitive` here — `to_f64()`
    and `to_f32()` are `Some(x as _)`, leaving a `None` arm that can
    never run. Use `as` after deciding rounding is acceptable across
    the value's real range, and record why where that is not obvious.
  - **Float to float**: `f64::from(x: f32)` widens exactly. Narrowing
    has no checked form — `f64 as f32` rounds to nearest, so a value
    just past `f32::MAX` lands back on it, and only one large enough to
    overflow becomes infinity. Neither is an error. Same rule: a
    decision, never a default.
  - `num-traits` is also the right tool for code generic over numeric
    types. Use `num-derive` only to derive its `FromPrimitive` and
    `ToPrimitive` on simple enums or newtypes; it is not std's
    `TryFrom`, which an enum rejecting an unknown discriminant still
    needs.

### Ownership and performance

- **Minimizing `clone`**: Avoid unnecessary `clone()` or similar methods
  (e.g., `to_string()`, `to_owned()`). Performance-critical code must not
  harbour hidden copies.
  - **Prefer references and slices**: Use `&str` over `String` and `&[T]`
    over `Vec<T>` for function parameters and struct field getters. This
    avoids copies and increases compatibility via deref coercion.
  - **Defer cloning**: When cloning is unavoidable, call it at the latest
    possible stage to minimise the scope of copied data and to make the
    necessity visible.
  - **Use clone-avoiding idioms**: Prefer `Iterator::cloned()`,
    `Option::cloned()`, and `Option::as_deref()` over explicit
    `.map(Clone::clone)` or manual unwrap-and-clone patterns.
- **Sorting**: Prefer `sort_unstable`, `sort_unstable_by`, and
  `sort_unstable_by_key` over their stable counterparts. The unstable
  variants are faster and allocate no extra memory. Use stable `sort` only
  when equal elements must preserve their original relative order, and
  `sort_by_cached_key` when the key is expensive to compute.

### Async

Where the crate has async code:

- Use the `tokio` runtime. Avoid blocking operations in async contexts.
- **No orphan tasks**: Do not discard the `JoinHandle` returned by
  `tokio::spawn`. Hold it, or use a `JoinSet`, and cancel outstanding
  tasks on shutdown. A dropped handle turns a task failure into silence.
  - Dropping a `JoinSet` aborts its async tasks at whichever `.await`
    point each has reached. Locals are dropped, so `Drop` runs and an
    RAII guard still releases; what is lost is the rest of the body,
    which is everything that had to be awaited — a flush, a commit, a
    goodbye frame — along with the task's result. None of it reaches a
    `spawn_blocking` task: abort may prevent one that has not started,
    and cannot stop one that has, so a blocking task needs its own way
    of being told to stop. Where shutdown must be graceful, signal the
    tasks — a cancellation token, a closed channel — and `join_next`
    until the set drains. Do not let the set's `Drop` be the shutdown.
- **No locks across `.await`**: Never hold a `std::sync::Mutex`/`RwLock`
  guard across an `.await` point (`clippy::await_holding_lock`). Use
  `tokio::sync` primitives, or scope the guard so it is dropped first.
- **Cancellation safety**: Every branch of `tokio::select!` must be
  cancel-safe. Where a future is not, spawning it and selecting on the
  handle is not by itself the fix: a losing branch drops the handle,
  the task detaches, and it keeps running unobserved — exactly the
  orphan the rule above forbids. Spawn it once into a `JoinSet` or a
  field the loop owns, select on that, and join or abort it at
  shutdown.

### `unsafe`

- Do not introduce new `unsafe`. If FFI or a platform call makes it
  unavoidable, keep the block as small as possible and precede it with a
  `// SAFETY:` comment stating the invariant that makes it sound.
- Note that in edition 2024 `std::env::set_var`/`remove_var` are `unsafe`;
  the `SAFETY` comment must justify why no other thread can be reading the
  environment at that point.

### Files and I/O

- **Atomic writes**: Write state, config, and other files that another
  process may read atomically — write to a temporary file in the same
  directory, then `fs::rename`. Never truncate-and-write in place.
  - The temporary file is created with the permissions the finished
    file needs, by the rule below. `rename` puts the temporary file's
    inode in place, so the destination ends up with whatever mode the
    temporary had and not the mode of the file it replaced. Which
    mode that is depends on how the temporary was made — `OpenOptions`
    leaves it to the umask, `tempfile` defaults to `0o600` — and
    neither is a decision anyone made about this file. The write meant
    to preserve the file is what changes it.
  - Atomic replacement is not durability. The rename either happens or
    does not, but neither it nor the bytes before it are on disk until
    they are flushed. Where the file has to survive a crash or a power
    loss — anything the program reads back to resume from — `sync_all`
    the temporary file before the rename, then open the containing
    directory and `sync_all` that too. This costs a disk round trip
    each time, so it is a decision per file rather than a default:
    where a write takes it, say in a comment what is being protected.
- **Restrictive permissions at creation**: A file holding a secret gets
  its final permissions as it is created, never afterwards —
  `set_permissions` once the bytes are on disk leaves a window in which
  the file is world-readable. On Unix that is
  `OpenOptions::new().mode(0o600)`, from
  `std::os::unix::fs::OpenOptionsExt`. These crates target Unix; if one
  ever ships elsewhere, the equivalent has to exist before the first
  byte is written.

### Output and logging

- Reserve `stdout` for output the user asked for. All diagnostics,
  progress, and debugging go through `tracing`.

### Secrets

- Do not carry a secret (token, password, private key material) as a
  bare `String`. Wrap it in a newtype whose hand-written `Debug` prints
  `<redacted>`, so a `#[derive(Debug)]` on an enclosing struct cannot
  leak it.
- Never interpolate a secret into a `tracing` event, an error message,
  or a `Display` implementation.
- A secret read from a file or an environment variable is still a
  secret. Wrap it at the boundary where it enters the program, not
  wherever it is eventually used.

### Certificate verification

Where the crate verifies certificates:

- Verification is never disabled or weakened to make something work. If
  a handshake or a chain check fails, fix the trust anchors, the SANs,
  or the clock. There is no temporary exception here — only permanent
  ones that were introduced temporarily.
- All verification lives in one dedicated module per crate, named in the
  repository-specific section below, whether it reaches for a library's
  escape hatch (`rustls`'s `dangerous()`, a hand-written
  `ServerCertVerifier` or `ClientCertVerifier`) or drives a verifier
  directly (`webpki`'s `EndEntityCert`). Do not verify anywhere else,
  and do not add a new path without a design decision recorded in the
  pull request.
- Never widen what is accepted — algorithms, key usages, name
  constraints, validity windows — to make one certificate pass. Widening
  admits every other certificate that fits the new opening, not only the
  one in front of you.

### TLS key exchange

Where the crate opens or accepts TLS connections:

- Connections between our own components use TLS 1.3 and only the hybrid
  key-exchange group X25519MLKEM768. Do not use pure ML-KEM. This set —
  TLS 1.3, X25519MLKEM768 as the only group offered or accepted, and the
  library's TLS 1.3 cipher suites — is the default profile.
- Servers accept only X25519MLKEM768. Clients connecting to our own
  components offer only X25519MLKEM768. A client connecting to an
  external service follows the external-connection rules below.
- A server, a client connecting to our own components, or an external
  client on the default profile must explicitly set its groups: the
  library's default list includes classical groups.
  The `rustls` feature `prefer-post-quantum` only reorders the groups and
  keeps the classical ones; it does not satisfy this rule.
- New code uses `aws-lc-rs` as the `rustls` crypto provider, never
  `ring`'s `rustls` provider. This restriction is on the `rustls` provider
  only.
- Set the key-exchange groups, TLS version and cipher suites in one
  place, named in the repository's own `TLS key exchange settings`
  section. An external client on the default profile takes them from
  that same place; there is no second definition. Outside that place,
  code must not name a key-exchange group; tests are the exception.
- Tests for a server, a client connecting to our own components, or an
  external client on the default profile check the negotiated group and
  check that a peer offering only X25519 is rejected. An external client
  on library defaults is tested to still negotiate with a peer that
  accepts only X25519. A customer-configured connection is tested with
  `allow_classical_key_exchange` off, where it fails against a peer that
  accepts only X25519 and the failure names the setting, and on, where
  it succeeds. The failure causes below are tested where the client
  reports them, including an SMTP server on a port other than 465 that
  does not offer STARTTLS: nothing is sent, and the failure is cause 4.
  These tests use local test servers only, never a live external host.
- Split a configuration used for both our own components and an external
  service into two configurations: internal and external. External
  connections whose profiles differ and that share one client
  configuration choose the profile per request, or split the
  configuration.
- Classify configurations by the roots they trust. A configuration that
  trusts our CA bundle or an anchor we received is internal. One that
  trusts only public roots (the library's bundled public roots, such as
  `webpki` roots, or the OS trust store) is external. One that trusts both
  our CA bundle or a received anchor and public roots is internal: like
  every internal client, it uses TLS 1.3 and offers only X25519MLKEM768.
  A CA that an operator supplies for a customer-configured endpoint is
  not an anchor we received: a configuration that trusts it is external.
- An internal client whose key-exchange groups cannot be set stays as it
  is when its server accepts only X25519MLKEM768: the handshake can then
  only negotiate that group. An external client whose key-exchange
  groups cannot be set stays as it is too. List either client and the
  reason under the remaining exceptions in the repository's own
  `TLS key exchange settings` section.
- If that section does not exist yet, the first pull request that needs
  it to name the one place, list an external client or list an exception
  adds it.

For a client toward a service outside our own components:

- A fixed peer is a connection to a host written in the code. If every
  host the connection reaches, redirects followed, accepts a hybrid-only
  handshake, the connection uses the default profile only, with no
  classical fallback. A host accepts a hybrid-only handshake when a
  TLS 1.3 handshake in which the client offers only X25519MLKEM768
  completes, with the certificate and the host name verified.
- If any one of those hosts refuses, that connection alone uses the
  library defaults: hybrid offered first, classical fallback, the
  library's TLS versions. The repository's own section records the
  refused host and the date it was checked. The verdict is made per
  connection, such as one feed or one source, not per client object or
  per service: two hosts of one provider can differ. A library-default
  connection that negotiates a classical group has not failed and shows
  nothing to the user; the repository's section is where it is known.
- A fixed connection on the default profile whose peer later starts
  refusing fails, and the failure is shown as the failure rule below
  says. The fallback does not come back by itself, and fixed peers get
  no operator switch. Restoring the fallback, or moving a
  library-default connection to the default profile once all its hosts
  accept, is a pull request that also changes the verdict in the
  repository's section.
- A customer-configured endpoint, one whose address an operator
  chooses, uses the default profile by default, even when its peer
  accepts hybrid today: the customer chooses and changes the peer, and a
  TLS-inspection device or relay in between can refuse. An operator may
  allow classical key exchange per connection; that connection alone
  then uses the library defaults, still offering hybrid first. Off is
  the default. The name is the same everywhere: the setting
  `allow_classical_key_exchange`, the environment variable
  `<PREFIX>_ALLOW_CLASSICAL_KEY_EXCHANGE`, the command-line flag
  `--<prefix>-allow-classical-key-exchange`, and the label
  "Allow classical key exchange" on a settings screen. The setting sits
  beside the connection's other settings and is set and changed the same
  way as they are; a connection with it on shows it wherever its
  settings are shown. Code keeps no list of providers known to accept
  hybrid.
- SMTP to a customer's mail server requires STARTTLS on every port
  other than 465, which uses implicit TLS. If the server does not offer
  STARTTLS or refuses the command, the mail is not sent and the failure
  is cause 4 below. There is no option to send without TLS. The
  upgraded session follows the customer-configured rule above; a
  handshake that fails after the upgrade is cause 1 or 2.
- Connection and TLS failures of every external connection,
  library-default ones included, reach the place where the feature shows
  its result or status, not only a log line. An action a user starts,
  such as a connection test, a fetch-now button, an invitation mail, an
  analysis request or a CLI command, carries the failure in its response
  or output. A periodic job, such as a feed refresh, an export or a
  download, keeps the time of its last failure, the peer host and the
  cause on that feature's status until the next success. Only where
  a feature has no result or status a user sees is the log line that
  place; the line then names the cause, and the repository's section
  names that connection. HTTP status errors and errors in response
  content stay as they are shown today. Tell four causes apart:
  - Cause 1: the TCP connection succeeded but the TLS handshake did not
    complete, and not because of the certificate: a `handshake_failure`
    or `protocol_version` alert, no common group, or the connection
    closed or reset during the handshake, which is how some servers
    refuse. The message reads "TLS handshake failed: the peer may not
    accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768";
    for a customer-configured connection it also names that
    connection's `allow_classical_key_exchange` setting.
  - Cause 2: certificate verification failed.
  - Cause 3: the TCP connection failed: it was refused, name resolution
    failed, or it timed out.
  - Cause 4, SMTP only: the server did not offer STARTTLS or refused the
    command. The message says the server does not support STARTTLS, so
    the mail was not sent, and advises enabling STARTTLS on the server
    or using port 465.
- Where a library hides the error code, for example by wrapping a TLS
  error in a generic socket error, read the cause from the remaining
  message and from the original error it wraps. A failure that cannot
  be classified is recorded as cause 1.
- Never retry with weaker settings: another profile, another TLS
  version or plaintext. An existing retry with the same settings stays
  only for causes 2 and 3 and for an unclassifiable failure recorded as
  cause 1; an identified cause 1 and cause 4 fail at once.
- The repository's own `TLS key exchange settings` section lists every
  external client with its peer or peers; its profile, which is the
  default profile, library defaults, or customer-configured together
  with where `allow_classical_key_exchange` is set; the evidence for
  that profile, which for a fixed peer is the hosts checked and the
  date, and for library defaults also the refused host and the date;
  and where its failure shows. A pull request that adds an external
  client adds it there in the same pull request, after checking a
  fixed peer's hosts with a hybrid-only handshake.

### Cryptography

Where the crate handles key material or secrets:

- Compare secrets, tokens, MACs, and certificate fingerprints in
  constant time — `constant_time::verify_slices_are_equal`, from
  whichever crypto stack the crate already depends on; `ring` and
  `aws-lc-rs` both spell it that way. Never `==`: the derived
  `PartialEq` on a secret-bearing type is a timing oracle. A crate
  with no such stack does not grow a hand-written loop instead —
  nothing stops the compiler turning one back into an early return.
- Draw key material, and any value whose security rests on being
  unguessable (session identifiers, API keys, opaque bearer tokens),
  from a cryptographically secure source — the same stack's
  `rand::SystemRandom`. Never a general-purpose PRNG, a timestamp, or
  a process ID. A signed token such as a JWT is not drawn this way at
  all: its strength comes from the signing key, which is key material.
- A nonce must meet whatever its construction documents, which is
  usually uniqueness under a given key rather than randomness. Counter
  and deterministically derived nonces are correct where the algorithm
  calls for them. What is never acceptable is reusing one under the
  same key.
- Do not implement a cryptographic primitive by hand. If the operation is
  not available in an existing dependency, that is a design discussion,
  not a coding task.

### Visibility, imports, and modules

- **Visibility**: Expose the minimum necessary scope.
  - Prefer `pub(super)` or `pub(crate)` over `pub`. Use `pub` only for
    library public APIs exported from `lib.rs`.
  - When adding a new item, start with the most restrictive visibility and
    widen only when a compiler error or an explicit design decision
    requires it.
- **Imports**: Do NOT use wildcard imports (`use module::*`). The only
  exception is `use super::*` inside `#[cfg(test)]` test modules.
- **Module files**: Prefer `module_name.rs` over `module_name/mod.rs`. Use
  the named sibling file style introduced in Rust 2018.

### Constants and comments

- Use `const` for fixed values instead of "magic strings/numbers".
- Define constants at the top of the file. A `const` used by exactly one
  function may live inside that function.
- Keep test-only constants near the tests for readability.
- Delete redundant or "noisy" comments that just describe code syntax.

### Documentation (rustdoc)

- Every public item opens its doc comment with one concise summary
  sentence. For functions that sentence starts with a verb in the
  **third-person singular** ("Creates...", "Returns...",
  "Calculates..."); types, traits, modules, and constants take a noun
  phrase instead ("A connection pool that...").
- Every public function returning `Result` needs an `# Errors` section,
  and every one that can panic needs a `# Panics` section, describing the
  conditions rather than restating the type.
- Mark functions whose return value is the entire point with `#[must_use]`.

### Dependencies

- Adding a dependency requires a stated reason. Prefer the standard
  library, then an existing dependency of the crate, before adding a new
  one.
- Do not add a dependency for functionality that a crate already in
  `Cargo.toml` provides.

### Testing

- Use `tempfile::tempdir()` for tests that need temporary files or
  directories. Never write to fixed paths.
- Do not change process-wide state in tests, such as the environment,
  the working directory, the umask, the locale, or a signal handler.
  `cargo test` runs tests as threads in one process, so the change is
  visible to every test running beside it, and what fails is whichever
  test read the value at that moment, with no trace of the cause. A
  lock shared between tests serialises only the tests that take it, and
  restoring the value afterwards narrows the window without closing it.
  Where the behaviour under test depends on such a value and cannot be
  passed it, the test re-runs the current test binary with `--exact`
  and its own full name, marking the child with an environment variable
  set through `Command::env`; only the child changes the value and runs
  the body. The parent asserts that the child passed and ran exactly
  one test, because libtest reports a filter that matched nothing as a
  success.
- Do not mutate the process environment in tests with `env::set_var` or
  `env::remove_var`. In Rust 2024 these are `unsafe`: outside Windows,
  another thread reading the environment concurrently can cause
  undefined behaviour. A `Mutex` shared between tests does not make the
  call sound — it serialises only the code that takes the lock, not a
  runtime thread or a dependency reading in the background. Where a
  test already mutates the environment, remove the mutation rather than
  adding another lock.
- Test environment-dependent behaviour by passing the value in — as a
  parameter, a configuration map, or a resolver the test substitutes.
  For a child process, set its environment with `Command::env`,
  `Command::env_remove`, or `Command::env_clear`, rather than changing
  this process's.
- Keep `env::var` at a thin composition boundary: read the values once
  and pass them to the logic underneath. Test that boundary through a
  child process when an exact environment must be asserted; logic that
  receives its values needs no environment at all.
- Do not synchronise with `sleep`. Await the condition, or use
  `tokio::time` pause/advance with the `test-util` feature.
- Do not hard-code port numbers; bind port 0 and read back the assigned
  address.
- Tests must not reach the network. Use a local mock server.

### Linting and formatting

- **Linting**: Code MUST pass `cargo clippy` with `-D warnings`, over
  every target and every feature configuration the crate supports. The
  repository-specific section below names the exact invocations; they
  must match what CI runs.
  - `--all-targets` covers lib, bins, tests, benches, and examples. It
    does NOT touch features — with it alone, code behind a non-default
    feature is never linted at all.
  - `--all-features` is correct only when every feature can be on at
    once. Where a crate has mutually exclusive features, that
    combination does not compile; lint each configuration separately
    with `--no-default-features --features <name>`.
- **Formatting**: Code MUST be formatted with `rustfmt`. `group_imports`
  is still nightly-gated, so it cannot live in `rustfmt.toml` — pass it on
  the command line, exactly as CI does:

  ```sh
  cargo fmt -- --config group_imports=StdExternalCrate
  ```

  Plain `cargo fmt`, including editor format-on-save, will NOT group
  imports and will produce a result CI rejects.
- **`#[allow(...)]`**:
  - Avoid `#[allow(...)]` as much as possible.
  - If `allow` is necessary, you MUST add a comment explaining why.
  - Exceptions: `clippy::too_many_lines` can be treated loosely.
<!-- END shared:rust -->

<!-- BEGIN shared:changelog -->
## Changelog

- `CHANGELOG.md` is generated by the release tool. Nobody edits it
  outside the release pull request that tool opens: an edit made
  anywhere else is overwritten by the next release.
- Its entries are the titles of the pull requests merged since the last
  release. A pull request's title is therefore its changelog entry, and
  the Commit messages rules say how to write it.
<!-- END shared:changelog -->

## Language

- Code comments: English.
- Commit messages: English.
- GitHub issue and pull request bodies, and comments on them: English.

## Certificate verification modules

- crusher has no verification module and writes no verifier of its own. It
  is a QUIC client of two servers, and on both connections it hands a root
  store built from the configured CA bundles to rustls's default WebPKI
  server verifier through `with_root_certificates`, and presents its own
  certificate for mutual TLS:
  - Giganto: `client_config` in `src/client.rs` builds the
    `rustls::ClientConfig` over the `RootCertStore` that `Certs::to_ca_certs`
    loads. `config` in the same file puts it on the endpoint that
    `subscribe::Client::new` in `src/subscribe.rs` creates, which
    `ingest_connect` and `publish_connect` connect through with the
    configured server name.
  - Central Manager: `connect_with_id` in `src/request.rs` calls
    review-protocol's `client_config_from_pem` to build the client
    configuration over the configured CA bundles.
- `load_tls_material_with_bytes` in `src/main.rs` calls `client_config` only
  to reject TLS material that cannot form a client configuration, such as a
  key that does not match its certificate. It verifies no certificate.
- quinn's `platform-verifier` feature is enabled in `Cargo.toml` (and by
  review-protocol), but nothing calls it: no
  `ClientConfig::try_with_platform_verifier` or `with_platform_verifier`.
  Calling it would trust the operating system's store instead of the
  configured CA bundles.
- The test servers, in the `#[cfg(test)]` modules of `src/client.rs`,
  `src/request.rs` and `src/subscribe.rs` (`src/subscribe/tests.rs`) and in
  `tests/journal_output.rs`, require crusher's client certificate through
  rustls's `WebPkiClientVerifier` over test CA certificates. Tests keep the
  library verifiers, with no hand-written verifier and no `dangerous()`.
- Any new verification path — a `ServerCertVerifier` or
  `ClientCertVerifier`, `dangerous()`, the platform verifier, a server
  endpoint outside tests, or a certificate checked by hand — needs the
  design decision recorded in its pull request, as the shared rule asks,
  and an update of this section naming the module.

## TLS key exchange settings

1. The default profile is defined by `default_profile_provider` in
   `src/client.rs`: X25519MLKEM768 only, with all stock aws-lc-rs TLS 1.3
   cipher suites. The Giganto config pins TLS 1.3. Central Manager TLS is
   defined by review-protocol's `client_config_from_pem`, not in Crusher.
   See [Certificate verification modules](#certificate-verification-modules)
   for the connection config paths.
2. Clients toward external services that keep library defaults, with the
   reason: None.
3. Remaining exceptions: None.

## Validation

- The `check` job (`ubuntu-latest`) in `.github/workflows/ci.yml` runs the
  exact invocations the shared linting and formatting rules refer to:
  - `cargo fmt -- --check --config group_imports=StdExternalCrate`
  - `cargo clippy --tests -- -D warnings`

  It then fails if those commands changed a tracked file, `Cargo.lock`
  included (`git diff-index --quiet HEAD --`).
- The `Markdown` job runs markdownlint over the files the `globs` and
  `ignores` of the root `.markdownlint-cli2.yaml` select (in CI through
  `DavidAnson/markdownlint-cli2-action@v25`, locally a bare
  `markdownlint-cli2`), and then the shared instruction-block drift check,
  which fails when the generated regions of this file stop matching the
  release `.agent-instructions.toml` pins.
- The crate is one binary with no library target, no Cargo features, no
  `benches/` or `examples/`, and one integration test,
  `tests/journal_output.rs`, which runs the built binary and is compiled
  only on Unix. `--tests` lints the binary in its test build, which
  compiles every item since there is no `cfg(not(test))` code, and that
  integration test. Code under `cfg(not(unix))` in `src/logging.rs` and
  `src/main.rs` is built on neither CI platform.
- The `test` job runs `cargo build --verbose` and `cargo test --verbose`
  on both `ubuntu-latest` and `macos-latest`.
- `check`, `test` and `coverage` are skipped when the `changes` job
  (`Change Filter`) reports a docs-only change: it calls
  `aicers/agent-instructions/change-scope`, and every changed path is on
  that action's built-in list (`*.md`, `LICENSE`,
  `.agent-instructions.toml`, `.markdownlint*`) or on its `docs-paths`
  input (`docs/**`, `**/*.md`, `mkdocs.yml`, `.markdownlint*`,
  `.agent-instructions.toml`), and none is on its `not-docs-paths` input
  (`src/**`, `Cargo.toml`, `Cargo.lock`, `tests/**`,
  `.github/workflows/**`, `scripts/**`, `.clippy.toml`). A path on neither
  list counts as code. If `changes` fails, they run. `Markdown` always
  runs. `CI Gate` passes only when `changes` succeeded and every other job
  passed or was skipped.
- The `Docs` workflow (`.github/workflows/docs.yml`, job `Build Docs`)
  builds the manual under `docs/` on every pull request. It sets
  up Python 3.11, installs `mkdocs-material` and `mkdocs-static-i18n`,
  fetches the shared docs theme with `scripts/fetch-theme.sh`, and runs
  `mkdocs build --strict`. A change under `docs/` or to `mkdocs.yml` must
  pass that build. Locally, with the venv outside the working tree so it is
  neither committed nor linted:

  ```sh
  venv=$(mktemp -d)/venv
  python3 -m venv "$venv"
  "$venv/bin/pip" install mkdocs-material mkdocs-static-i18n
  ./scripts/fetch-theme.sh
  "$venv/bin/mkdocs" build --strict
  ```

- `scripts/fetch-theme.sh` needs `gh` and `tar`. It installs the
  [aicers/docs-theme](https://github.com/aicers/docs-theme) release that
  `docs/theme.toml` names into `docs/.theme/`, which is ignored by git and
  never edited here. To adopt a new theme release, edit `version` in
  `docs/theme.toml`.
- Run local checks on the host's own operating system: macOS on a Mac,
  Linux on a Linux host. Do not use a container, a virtual machine or
  another operating system in its place. A CI job or matrix entry that
  exists only to cover another operating system or platform is left to CI;
  every other row applies on any host that can run its commands.
- A change is documentation-only when the `changes` job in
  `.github/workflows/ci.yml` counts every changed path as documentation:
  each is on the built-in list of `aicers/agent-instructions/change-scope`
  or on its `docs-paths` input, and none is on its `not-docs-paths` input.
  For such a change run only the `Markdown` row, and the `Build Docs` row
  as well when the change touches `docs/` or `mkdocs.yml`, and build or
  test no code.
- For any other change, run every row of the table below that applies to
  the host before pushing. Run each test command as written, in full: do
  not narrow it to the changed files or to selected test names.

| CI job | Local command |
| --- | --- |
| `check` | `cargo fmt -- --check --config group_imports=StdExternalCrate` |
| `check` | `cargo clippy --tests -- -D warnings` |
| `check` | `git diff-index --quiet HEAD --` |
| `test` | `cargo build --verbose` |
| `test` | `cargo test --verbose` |
| `Markdown` | `markdownlint-cli2` |
| `Build Docs` | the `sh` block above |

- `check` and `Build Docs` run only on `ubuntu-latest` in CI, but they do
  not exist to cover Linux: their rows apply on a Mac as well. `test`
  applies on both, as CI runs it on both.
- `git diff-index --quiet HEAD --` runs after the commit, on a clean
  tree: it fails when the commands above it left a tracked file changed,
  such as a `Cargo.lock` that `cargo clippy` updated. Commit that change
  and rerun it.
- The tests open real QUIC connections over the IPv6 loopback address, so
  `test` needs `::1` to be available.
- Left to CI: `coverage`, which runs
  `cargo llvm-cov --workspace --lcov --output-path lcov.info` and uploads
  the report to Codecov with the repository's token, `changes`, which
  classifies the run rather than checking the code, and `CI Gate`, which
  only collects the other jobs' results. The shared instruction-block
  drift check runs in `Markdown`; the generated regions of this file are
  never edited here.
- When a CI job fails, rerun that job's command locally; for a test job,
  rerun the failing tests by name rather than the whole suite.
- Before requesting review, ensure every CI job passes on the pushed
  branch.
