"""Secrets. Wraps gitleaks -- never reimplements it.

gitleaks is better at this than anything written here would be, and its rule
set is maintained by people who do nothing else. carabiner's job is to
normalize the output, sort history findings from working-tree ones, and put
them in the ratchet.

History matters more than the working tree: a secret deleted in a later commit
is still in the pack file and still needs rotating. Deleting the file is not
remediation, which is why those are reported one severity higher.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import shutil
import subprocess
import tempfile

from . import _tool

from ..finding import Finding
from .repo import _is_fixture

REQUIRES = "gitleaks"
INSTALL = "brew install gitleaks   (or https://github.com/gitleaks/gitleaks/releases)"

# gitleaks exits 1 when it finds leaks, 0 when clean. Anything else is a real
# failure. Not treating 1 as success is how a wrapper silently reports "clean".
_LEAKS_FOUND = 1


def _bin() -> str | None:
    return shutil.which(REQUIRES)


def available(root: pathlib.Path) -> bool:
    return _bin() is not None


def missing(root: pathlib.Path) -> str | None:
    """Install hint if this engine could contribute but cannot run."""
    return None if _bin() else INSTALL


def _relative(path: str, root: pathlib.Path) -> str:
    """gitleaks names a working-tree file by the path it was told to scan, and
    that is absolute here. Kept that way, one file has a different path -- so a
    different fingerprint, and no baseline entry -- on every machine, no
    `ignore:` glob matches it, and a repository cloned under a directory
    called `tests` reads every secret as a fixture. History paths come from
    git and are already relative."""
    try:
        return pathlib.Path(path).relative_to(root).as_posix()
    except ValueError:
        return path


def _parse(payload: list[dict], in_history: bool, root: pathlib.Path) -> list[Finding]:
    """Split out from the subprocess call so it is testable without the binary.

    Fields are read defensively: gitleaks' JSON schema has moved between
    majors, and an engine that raises on an unknown key takes the whole scan
    down with it.
    """
    out = []
    for item in payload or []:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("RuleID") or item.get("Rule") or "unknown")
        path = _relative(str(item.get("File") or item.get("file") or "?"), root)
        line = item.get("StartLine") or item.get("startLine")
        commit = str(item.get("Commit") or "")[:8]
        out.append(Finding(
            engine="secrets",
            rule=f"SECRET-{rule}",
            # A match under tests/ or examples/ is usually a fixture. Still
            # reported -- real keys do land there -- one level down.
            severity=("critical" if in_history else "high")
                     if not _is_fixture(pathlib.PurePosixPath(path).parts[:-1])
                     else ("high" if in_history else "medium"),
            path=path,
            line=int(line) if isinstance(line, int) else None,
            message=(str(item.get("Description") or "credential detected")
                     + (f" (in history, commit {commit})" if in_history else "")),
            fix=("rotate the credential now, then purge it from history with "
                 "git-filter-repo -- it is in the pack file and deleting the "
                 "file does not remove it"
                 if in_history else
                 "remove it from the file and rotate the credential; assume it "
                 "is already compromised"),
            # gitleaks --redact already masks this; Finding redacts again on
            # construction. Two layers, because one is a promise.
            snippet=str(item.get("Match") or item.get("Secret") or "")))
    return out


def _err(detail: str) -> Finding:
    return _tool.error("secrets", REQUIRES, detail)


# gitleaks' non-git scan (`dir`, or `detect --no-git`) walks the raw
# filesystem with no idea a .gitignore exists -- unlike the `git` mode used
# for history, which only ever sees committed blobs. Measured on this
# project's own repo: `carabiner/__pycache__/drill.cpython-312.pyc` tripped
# SECRET-private-key on every single working-tree scan, because a string
# split across a concatenation specifically to keep it out of the .py source
# (drill.py's canary) still lands whole in the compiled bytecode -- CPython
# folds the concatenation at compile time. Fixed at the source too (drill.py
# no longer produces a foldable literal), but __pycache__ is one directory;
# node_modules, .venv and the rest are the same shape of problem waiting to
# happen in someone else's repo, and none of it is ever something a working
# tree scan should have been reading in the first place.
def _skip_config(tmp: pathlib.Path) -> pathlib.Path:
    path = tmp / "skip.toml"
    paths = ",\n  ".join(f"'''(^|/){d}/'''" for d in sorted(_tool.SKIP_DIRS))
    path.write_text(f"[extend]\nuseDefault = true\n\n[allowlist]\npaths = [\n  {paths},\n]\n",
                    encoding="utf-8")
    return path


def _scan(binary: str, root: pathlib.Path, history: bool) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        report = tmp / "gitleaks.json"
        if _tool.supports(binary, "\n  dir "):
            cmd = [binary, "git" if history else "dir", str(root)]
        else:
            cmd = [binary, "detect", "--source", str(root)]
            if not history:
                cmd.append("--no-git")
        cmd += ["--no-banner", "--redact", "--exit-code", str(_LEAKS_FOUND),
                "--report-format", "json", "--report-path", str(report)]
        if not history:
            # History scanning needs none of this: git objects were committed,
            # so a .gitignore'd directory cannot appear there to begin with.
            cmd += ["--config", str(_skip_config(tmp))]
        return _run_report(cmd, report, history, root)


def _run_report(cmd: list[str], report: pathlib.Path, history: bool,
                root: pathlib.Path) -> list[Finding]:
    """Run gitleaks and read its JSON report: a failure or an unreadable
    report is a finding, never an empty result."""
    _, err = _tool.invoke(cmd, ok_codes=(0, _LEAKS_FOUND))
    if err:
        return [_err(err)]
    if not report.exists():
        return []
    try:
        return _parse(json.loads(report.read_text(encoding="utf-8", errors="replace") or "[]"),
                      history, root)
    except (json.JSONDecodeError, ValueError) as e:
        return [_err(f"unparseable report: {e}")]


def _scan_staged(binary: str, root: pathlib.Path) -> list[Finding]:
    """gitleaks' own pre-commit mode. Filtering a whole-tree scan afterwards
    saves nothing -- the work has already happened -- so diff mode has to stop
    the scan being done, not hide its results."""
    with tempfile.TemporaryDirectory() as tmp:
        report = pathlib.Path(tmp) / "gitleaks.json"
        cmd = [binary, "git", "--staged", str(root), "--no-banner", "--redact",
               "--exit-code", str(_LEAKS_FOUND),
               "--report-format", "json", "--report-path", str(report)]
        return _run_report(cmd, report, False, root)


def _merge_history(tree: list[Finding], history: list[Finding]) -> list[Finding]:
    """One credential, one problem, however many views of it there are.

    History repeats collapse: every commit that touched a line holding the
    secret reports it again, and editing around an accepted key must not make
    it new. Working-tree repeats stay, because those are separate places in
    the files -- with --redact, two different keys of the same shape in one
    file look identical, and only the count tells them apart.

    Severity is load-bearing, not cosmetic. A secret in the tree that is also
    in history takes the history version: only that one carries the right
    remediation -- rotate and purge, not just delete.
    """
    once: dict[str, Finding] = {}
    for f in history:
        once.setdefault(f.base_fingerprint, f)
    out = [dataclasses.replace(once[f.base_fingerprint], line=f.line)
           if f.base_fingerprint in once else f for f in tree]
    seen = {f.base_fingerprint for f in tree}
    return out + [f for fp, f in once.items() if fp not in seen]


def _has_history(root: pathlib.Path) -> bool:
    return (root / ".git").exists()


def _shallow(root: pathlib.Path) -> bool:
    """Asked of git, not read from .git/shallow: in a worktree .git is a file.
    Any answer but a plain no counts as shallow."""
    try:
        r = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=root,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return True
    return r.stdout.strip() != "false"


def complete(root: pathlib.Path, full: bool, changed: set[str] | None) -> bool:
    """Only a full scan of a whole clone sees every secret it could report:
    without --all no history is read, --diff reads only staged lines, and a
    shallow clone holds only the newest commits."""
    return full and changed is None and _has_history(root) and not _shallow(root)


def run(root: pathlib.Path, full: bool = False,
        changed: set[str] | None = None) -> list[Finding]:
    """History scanning is `full` only.

    Rewalking every commit is seconds, not milliseconds, and a pre-commit hook
    that costs seconds gets uninstalled inside a week. The working tree is
    checked on every commit; history is checked in CI.
    """
    binary = _bin()
    if not binary:
        return []
    if changed is not None:
        # Only what is about to be committed. Whole-tree scanning here is what
        # made --diff slower than a full scan in the first implementation.
        return _scan_staged(binary, root)
    findings = _scan(binary, root, history=False)
    if full and _has_history(root):
        findings = _merge_history(findings, _scan(binary, root, history=True))
    return findings
