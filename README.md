# carabiner

[![ci](https://github.com/MaXiMo000/carabiner/actions/workflows/ci.yml/badge.svg)](https://github.com/MaXiMo000/carabiner/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/carabiner-sec)](https://pypi.org/project/carabiner-sec/)

> A carabiner is the piece of gear that locks the system together and is rated
> to catch a fall. It is also the only piece you check *before* you need it.

Make any repository secure by default in one command, keep it that way, and
prove the protections actually fire.

**→ [maximo000.github.io/carabiner](https://maximo000.github.io/carabiner/)**

```bash
pip install carabiner-sec        # the command it installs is `carabiner`
```

<p align="center"><img src="https://raw.githubusercontent.com/MaXiMo000/carabiner/main/docs/demo.svg" alt="carabiner scanning a repo, locking the existing findings as a baseline, then failing only on a new unpinned action" width="100%"></p>

```
$ carabiner scan
  CRITICAL CI001  .github/workflows/pr.yml
           job 'hello' runs on pull_request_target and checks out the PR head
           -- untrusted code runs with your secrets
           fix: use `pull_request`, or split into an untrusted build job and a
                privileged job that never checks out the head

  2 new, 340 accepted (carabiner debt)   0.02s
```

## Why another one

Every scanner already exists and is free — gitleaks, Trivy, Semgrep,
OSV-Scanner. They are excellent and carabiner does not reimplement any of them.
And the median repository runs none of them, for three specific reasons:

1. **Setup is per-tool, per-language, per-CI.** A two-hour job you do once.
2. **The first run returns 400 findings and everyone gives up.** The gate gets
   turned off, and the tool now has *negative* value — it looks like coverage.
3. **A configured control is not a working control.** The hook is in
   `.pre-commit-config.yaml` but nobody ran `pre-commit install`.

## The three things that aren't a wrapper

**The ratchet.** `carabiner lock` accepts every existing finding into a
baseline. From then on CI fails only on what's *new*. You can adopt this in a
ten-year-old repo on a Tuesday afternoon, and security only tightens from
there. Accepted findings stay visible via `carabiner debt` — the debt is
tracked, not deleted — and `--expires 90` puts a deadline on it, because
without one "accepted" quietly means "forever".

Findings are fingerprinted on `(engine, rule, path, normalized snippet)`, never
on line numbers. Adding an import at the top of a file must not resurrect 400
accepted findings; that's why baseline features elsewhere get abandoned.
Repeats are counted: the same injection pasted into a second job is a second
finding, so a baseline that accepted one fails on two. `lock` replaces only
what it scanned -- `lock --engine repo` leaves every other engine's accepted
findings alone, and a plain `lock` keeps what only `--all` can see.

**The drill.** `carabiner drill` doesn't read configuration — it attacks the
repo. It plants a private key and checks the installed pre-commit hooks actually
stop it; asks GitHub whether push protection is really on; and verifies the
security workflow is a *required* check rather than one that runs, fails, and
merges anyway.

```
$ carabiner drill
  HIGH     DRILL002  pre-commit hooks are configured but NOT installed -- the config looks right and nothing runs
  HIGH     DRILL019  'main' (protection rule) doesn't require a pull request -- changes can be pushed straight to it, past every review and check
  MEDIUM   DRILL017  Dependabot vulnerability alerts are disabled
  LOW      DRILL016  branch protection on 'main' does not apply to admins
```

(Real output: carabiner drilling its own repository.)

| Drill | What it proves |
|---|---|
| DRILL001-004 | the pre-commit hooks exist, are installed, and actually block a planted private key |
| DRILL011 / 024 | secret scanning and its push protection are really on |
| DRILL012 | the default workflow token is read-only |
| DRILL023 | workflows can't approve pull requests (which would let a bot satisfy a required review) |
| DRILL013 / 014 | the default branch is protected -- by a classic rule *or* a ruleset -- and the job that runs carabiner is one of its required checks |
| DRILL019 / 020 | a pull request is required, with at least one approval |
| DRILL015 / 016 | no force pushes, and no admin bypass |
| DRILL021 / 022 | CODEOWNERS has no lines GitHub silently ignores, and code-owner review is actually required |
| DRILL017 / 018 | Dependabot alerts are on, and SARIF uploads actually arrive |

A drill that could not run **never reports as passing** — no token, no network,
no `pre-commit` binary all produce "could NOT be verified", not a green check.
Unverified is not secure. Drills are also never ratcheted: a control that
stopped working is a regression today, not pre-existing debt to accept.

> Most security tools check your configuration. carabiner checks your defenses
> by trying to get past them.

**One normalized model.** Every engine reports into one `Finding`. Deduplicated
across engines, keeping the worse severity — two scanners reporting one CVE is
one finding, and a developer shown the same problem twice trusts the tool less
each time. Emitted as SARIF so findings land in the PR Security tab — which is exactly why `snippet` is scrubbed in `Finding.__post_init__` rather than at each call site: a credential that reaches a finding reaches a code-scanning alert. Token-shaped runs are shortened to first4…last4, and a credential in a URL is removed outright. That second rule deliberately over-reaches, because a redactor is the one place in this tool where a false positive is cheaper than a false negative.

`--json`'s shape is [`schema/finding.schema.json`](schema/finding.schema.json)
— versioned (`schema_version`, bumped only on a breaking change), so a
downstream consumer isn't trusting an implicit contract. This is what
[invariant](https://github.com/MaXiMo000/invariant)'s `security_scan` check
type demonstrates for a different pair of tools: read one project's evidence,
assert on it from another.

## Adopt it

```bash
carabiner init          # detect, configure, ratchet. Once per repo.
carabiner scan          # what is new. Pre-commit and CI.
carabiner scan --diff   # only what this commit touches. The pre-commit hook.
carabiner scan --all    # every engine, whole history. CI cadence.
carabiner drill         # prove the controls fire. After init, and weekly.
carabiner scan --info   # also list informational findings (hidden by default).
carabiner debt          # what you carry, since when, and what is overdue.
carabiner lock --expires 90   # accept it, but only for 90 days.
carabiner --version
```

Each command takes only its own options (`carabiner <command> --help`), and
`scan`, `drill`, `lock`, `debt` and `fix` all take `--json` for scripts.

`init` prints every file it will write before writing it, and `--dry-run` writes
nothing. A security tool that silently rewrites your config has no business
asking to be trusted.

## Fix the biggest finding in one command

```
$ carabiner fix --dry-run
  .github/workflows/ci.yml:12
    - uses: actions/checkout@v7
    + uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7
  ...
would pin 59 action reference(s)
$ carabiner fix
```

Unpinned actions (`CI003`) are 300 of the 576 findings in the
[pinned benchmark](#accuracy-measured). `carabiner fix` resolves each tag or
branch to the commit it points at today and pins it, keeping the tag as a
`# v7` comment -- which is what Dependabot reads to keep bumping a pinned
action. Nothing that runs changes; it just stops being able to change
without a diff.

Lines are rewritten in place, never re-serialised, so comments, quoting and
CRLF line endings survive; your own repository's actions and local
`./`/`$/` actions are left alone; a reference that can't be resolved is listed
and fails the command rather than being guessed. Workflows, the root
`action.yml` and local composite actions are all covered. Set `GITHUB_TOKEN`
for more than 60 lookups an hour.

It deliberately does **not** add `permissions:` or `persist-credentials:
false` for you: either can break a job that pushes, comments or publishes,
and only someone who knows that job can tell. Those stay findings, with the
exact change to make.

## In CI

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0   # --all reads secrets from the whole history
  - uses: MaXiMo000/carabiner@v0.5.0
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: carabiner.sarif
```

Findings land in the PR's Security tab, tracked across commits by the same
stable fingerprint the ratchet uses — so reformatting a file does not report
everything as new.

Add `args: --all --summary carabiner.md` and post that file as a PR comment to
get one short line per PR — `2 new · 1 fixed · 340 accepted` — instead of the
whole backlog restated every time.

## On GitLab CI

```yaml
carabiner:
  script:
    - pip install carabiner-sec
    - carabiner scan --all --gitlab-sast gl-sast-report.json --fail-on low
  artifacts:
    reports:
      sast: gl-sast-report.json
```

`--gitlab-sast` writes a report GitLab's own merge-request Security widget
reads natively — the same adoption surface `--sarif` gives on GitHub.
Validated against GitLab's own published schema in the test suite, not just
hand-checked field names, for the same reason the SARIF output is.

## Anywhere else — GitLab CI, Jenkins, CircleCI

```bash
docker run --rm -v "$PWD:/repo:ro" ghcr.io/maximo000/carabiner:0.5.0 scan --all
```

The image bundles gitleaks and osv-scanner, runs as a non-root user, pins its
base by digest, checksum-verifies every binary it downloads, and ships with a
build-provenance attestation. Mount the repository at `/repo`: it is the one
directory git inside the image is told to trust.

## As a pre-commit hook

```yaml
repos:
  - repo: https://github.com/MaXiMo000/carabiner
    rev: v0.5.0
    hooks:
      - id: carabiner
```

The hook runs `carabiner scan --diff`: only the files the commit touches, and
gitleaks' own staged-changes mode for secrets. A hook that costs seconds gets
uninstalled inside a week, so the fast path has a 2s budget, and `deps` runs
only under `--all`: its OSV lookups go over the network on every run. A test
keeps `deps` out of the fast path.

## Engines

| Engine | Checks | Needs |
|---|---|---|
| `ci` — GitHub Actions workflows and composite actions (`action.yml`) | CI001 `pull_request_target` + PR-head checkout · CI002 script injection from `github.event`, a `workflow_run`'s branch or an input into `run:` or `github-script` · CI003 unpinned actions and reusable workflows · CI004/5 token blast radius · CI006 secrets in reach of checked-out contributor code · CI007 self-hosted runners · CI008 `persist-credentials` left on · CI009 `secrets: inherit` across repos · CI010 cache poisoning · CI011 ships artefacts on a tag without creating a Release | nothing |
| `ci` — GitLab CI | GL001 script injection from a merge-request title or branch name · GL002 unpinned remote `include:` · GL003 mutable image and service tags | nothing |
| `repo` | REPO001 `.gitignore` gaps · REPO002 committed key material · REPO003 no disclosure policy · REPO004 credentials in git remotes | nothing |
| `ci` — Jenkins / CircleCI / Azure | JEN001 Groovy interpolation into `sh` · JEN002 literal credential in a pipeline · CIR001 `@volatile` orb · CIR002 pipeline parameter into a run step · AZP001 branch name into a script | nothing |
| `kubernetes` | K8S001 `hostNetwork`/`hostPID`/`hostIPC` · K8S002 privileged container · K8S003 privilege escalation · K8S004 nothing preventing root · K8S005 a literal credential in `env` | nothing |
| `docker` | DOCK001 final stage never drops root · DOCK002 untagged or `:latest` base · DOCK003 credential baked into `ARG`/`ENV` · DOCK004 remote script piped into a shell · DOCK005 TLS verification disabled at build time · DOCK006 copies the whole build context with no `.dockerignore`, so `.git` and every secret ever committed to it ship inside the image | nothing |
| `secrets` | working tree every commit; history behind `--all` and one severity higher, because deleting the file is not remediation | `gitleaks` |
| `deps` | lockfile advisories across PyPI, npm, Go, Maven, crates.io and more; ids normalised to CVE so two scanners cannot report one problem twice | `osv-scanner` |

**Severity is calibrated against real repositories.** Informational findings
are counted but not listed until you ask with `--info`. A version tag on an
action is informational; a *moving branch* in someone else's repository is
not. A private key under `tests/` is reported lower than one in `config/`:
a raw secrets scanner flags fixtures, example tokens in docs and placeholders
in nearly every mature codebase, and those should not bury a live credential.

**A repository referencing its own action is not reported at all.** Moving that
tag needs push access to the repository being scanned — the same access that
would let someone rewrite the workflow outright — so no boundary is crossed and
there is nothing to pin against. It is also the universal shape for an action
repository: the only honest way to test the tag your users consume is to consume
it. CI003 resolves the repository from `$GITHUB_REPOSITORY`, falling back to the
origin remote. The exemption is that repository, never the action: the same
`owner/action@v1` referenced from anywhere else is a third party and still
reported.

A missing scanner degrades to an install hint, never a crash. And a scanner that
*fails* produces a finding saying the check did not happen — a tool that errors
is not a repo that is clean. That rule covers a native engine raising too, not
just a wrapped one exiting non-zero: one engine's bug is reported and every
other engine still runs, rather than the whole scan going down with it.

## Accuracy, measured

[`benchmarks/ci_accuracy.py`](benchmarks/ci_accuracy.py) runs the `ci` engine
over the CI configuration of 40 well-known repositories, each pinned to one
commit (its default branch on 2026-12-16): pytest, black, ruff, uv, click,
numpy, pandas, scikit-learn, transformers, langchain, react, vue (`vuejs/core`),
svelte, next.js, vscode, TypeScript, deno, bun, node, express, tokio, axum,
ripgrep, bat, rust, go, fzf, gin, prometheus, traefik, kubernetes, terraform,
compose, rails, laravel (`laravel/framework`), mastodon, discourse,
spring-boot, elasticsearch and airflow. Same pins, same carabiner, same
numbers:

```bash
python benchmarks/ci_accuracy.py
```

| Severity | Findings |
|---|---|
| critical, high | 0 |
| medium | 293 |
| low | 28 |
| informational, counted but not listed without `--info` | 255 |

A median repository lists **3** findings; 11 of the 40 list none.

Every high finding was read by hand. The first run had four and all four were
wrong: discourse checks out its own `refs/heads/main` in a step named "Check
out trusted scripts from main", and the `heads` in it read as a pull request's
head (three findings); spring-boot passes a commit message to `startsWith()`,
and only the boolean reaches the shell. Both are fixed, with tests.

The 57 script-injection findings (`CI002`) are all inputs interpolated into
`run:` or `github-script`: 33 `workflow_dispatch` inputs, rated medium, and 24
inputs of reusable workflows and composite actions, rated low because they
hold whatever the caller passes. A random twelve, checked against the source,
were all real interpolations of free text. The rest is mostly token
permissions (`CI005` and `CI004`, 177) and unpinned references (`CI003`, 300,
of which 255 are informational version tags) -- what a `permissions:` block
and `carabiner fix` clear.

## Known limits, stated plainly

- The `ci` engine reads GitHub Actions (workflows and composite actions) and
  GitLab CI in depth. Jenkinsfiles get regex-level checks, because Groovy is
  not parsed; CircleCI and Azure Pipelines get the few rules in the table;
  Bitbucket Pipelines gets nothing from it.
- The published Docker image is `linux/amd64` only.
- Without `--diff` the fast path scans the whole working tree, so a very large
  monorepo can exceed the 2s target.
- Once gitleaks redacts them, two keys of the same shape in one file look
  identical. The working-tree scan counts them; `--diff`, which reads only
  staged lines, and the history scan, which sees a key again in every commit
  that touches its line, do not. A second key committed and deleted again
  between two scans is not told apart from the first.
- History is only as deep as the clone. A shallow CI checkout shows `--all`
  one commit (hence `fetch-depth: 0` above), and `lock` never prunes accepted
  history secrets from a shallow clone.
- An accepted finding whose severity later rises -- `secrets: inherit` after
  its workflow moves to `pull_request_target`, say -- stays accepted until the
  next `lock`. Its fingerprint is unchanged.
- The `secrets` engine's working-tree scan skips `node_modules`, `.venv`,
  `__pycache__`, `dist`, `build`, `vendor`, `target` and `.git` — generated or
  vendored content that has no business being read as source, and that
  gitleaks' non-git scan mode has no `.gitignore` of its own to tell it to
  skip. Measured, not theoretical: a compiled `.pyc` embedded a string this
  project's own `drill.py` deliberately split across a concatenation to keep
  out of a scanner's sight in the `.py` source, because CPython folds that
  concatenation back into one literal at compile time. If one of those
  directories is ever *actually committed* to a repo, `--all`'s history scan
  still finds what's in it — a real secret checked into `node_modules` is a
  problem regardless of what carabiner shows on a pre-commit run.

Tested on Linux, Windows and macOS with Python 3.10, 3.13 and 3.14, with
pyright and branch coverage in CI. `--offline` is enforced by a test that
blocks socket creation and asserts a full scan still completes — the claim is
checked, not documented.

## Project layout

```
carabiner/
  cli.py         the commands: init, scan, drill, lock, debt, fix
  baseline.py    the ratchet: accepting, scope, repeats, expiry
  finding.py     the one Finding model: redaction and fingerprints
  config.py      .carabiner.yml, and the written reason every ignore needs
  drill.py       the hook drill and the GitHub settings drills
  fix.py         pins action references to commit SHAs
  engines/       one module per engine; ci dispatches to _github, _gitlab, _otherci
  report/        human, SARIF and GitLab SAST output
schema/          the published schema of --json findings
benchmarks/      the pinned 40-repository run behind "Accuracy, measured"
tests/           the suite (python tests/test_carabiner.py) and fixture repos
site/, docs/     the project page and the README demo
```

## What it will never do

No SaaS. No dashboard. No account. No telemetry. No AI. No auto-rewriting your
security config. And it never reimplements a scanner that already exists —
the value is the ratchet, the drill, and the normalized model.

Dependencies: PyYAML and the standard library. That is the whole list, on
purpose — every dependency is a package a security auditor now implicitly
vouches for.

## License

MIT. See [SECURITY.md](SECURITY.md) to report a vulnerability.
