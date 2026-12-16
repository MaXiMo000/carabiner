# Changelog

## 0.5.0 - 2026-12-16

- `lock` replaces only what it scanned. A plain `lock` keeps the dependency
  and history-secret findings only `--all` can see, `lock --engine X` leaves
  other engines' findings alone, and a check that failed is never accepted.
  `debt` and the scan report count only scanned findings as fixed.
- Repeats count: a second copy of an accepted finding, such as the same
  injection in a new job, is new. Baselines move to format 2. A format 1
  baseline still works as written; `carabiner lock --all` upgrades it.
- Working-tree secrets are reported by repository-relative path, so their
  baseline entries match on every machine.
- An unreadable baseline, or one from a newer carabiner, is an error.
- DRILL017 passes when Dependabot alerts are on. DRILL014 requires the job
  that runs carabiner to be a required check, not just any check.
- Composite actions are scanned, reusable workflows must be pinned, and
  script injection is caught in `github-script`, in a `workflow_run`'s
  branch name and through inputs, each input rated by who supplies it.
- CI004 no longer fires when every job sets its own `permissions:`. Two
  false highs are fixed: checking out `refs/heads/<branch>`, and a context
  only tested by `startsWith()` or compared.
- Subcommands with their own options, `--version`, and `--json` for `drill`,
  `debt` and `lock`. Options now come after the command.
- The pre-commit hook scans only what the commit touches.
- The container image trusts only `/repo` for git.
- pyright, branch coverage and the schema tests run in CI, and a pinned
  benchmark stands behind the README's accuracy numbers.

## 0.4.1 - 2026-10-16

- Documentation: a demo of real output at the top of the README, a security policy, a changelog, and issue templates.

## 0.4.0 - 2026-10-02

- `carabiner fix` pins every GitHub Action to its commit SHA.

## 0.3.1 - 2026-09-27

- Fixed three false results found by scanning well-known repositories.

## 0.3.0 - 2026-09-26

- Five new drills; repository rulesets count as protection.
- GitLab SAST output.
- Detects a Docker build context that ships `.git`.
- Every tag gets a Release, checked by CI011.

## 0.2.1 - 2026-08-23

- `--diff` scanned nothing on Windows.

## 0.2.0 - 2026-08-23

- `--diff` mode for pre-commit.
- Kubernetes, Jenkins, CircleCI and Azure Pipelines checks.
- Two more drills.

## 0.1.x - 2026-08-23

- Untrusted-trigger rule family, a native Dockerfile engine, severity calibration from a 60-repository sweep, and Windows fixes.

## 0.1.0 - 2026-08-22

- First release: scan, the ratchet baseline, expiring debt, SARIF, a GitHub Action, a pre-commit hook, the drill, and GitLab CI support.
