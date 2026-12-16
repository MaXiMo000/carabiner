"""The ratchet.

Existing findings are accepted once and recorded. From then on only *new*
findings fail the build. Security tightens or holds; it does not loosen.

This is what makes the tool installable in a ten-year-old repo on a Tuesday
afternoon instead of requiring a cleanup sprint nobody will schedule.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass
from datetime import date, timedelta

from .finding import NOT_CHECKED, Finding

BASELINE_PATH = pathlib.Path(".carabiner/baseline.json")

# 2: fingerprints count repeats (finding.number). 1, written by carabiner 0.4
# and earlier, accepted every repeat of a finding under one fingerprint.
VERSION = 2


class BaselineError(ValueError):
    """The baseline exists and cannot be read. Never guessed at: read as empty
    it fails every build, read as anything else it can hide a finding."""


# Rule prefix -> engine, for entries written before the engine was recorded.
_RULE_ENGINE = (("SECRET-", "secrets"), ("DEP-", "deps"), ("REPO", "repo"),
                ("DOCK", "docker"), ("K8S", "kubernetes"), ("CI", "ci"),
                ("GL", "ci"), ("JEN", "ci"), ("AZP", "ci"))
_TOOL_ENGINE = {"gitleaks": "secrets", "osv-scanner": "deps"}


def engine_of(entry: dict) -> str | None:
    """The engine an accepted entry belongs to, or None if it cannot be told.
    An entry no engine owns is in no scan's scope, so it is never dropped."""
    if entry.get("engine"):
        return entry["engine"]
    rule = str(entry.get("rule", ""))
    if rule == "ENGINE-ERROR":
        path = str(entry.get("path", ""))
        return _TOOL_ENGINE.get(path, path or None)
    return next((engine for prefix, engine in _RULE_ENGINE if rule.startswith(prefix)), None)


@dataclass(frozen=True)
class Scope:
    """What one scan actually looked at: the engines that ran to completion
    and, under --diff, the only files they read; less the files an engine
    could not parse, and the findings .carabiner.yml tells it to ignore.

    Only entries inside it can be called fixed or replaced. An engine that was
    filtered out, could not run, failed, or saw part of its ground (secrets
    without --all reads no history) says nothing about what it accepted
    before, and silence from it is not evidence that anything was fixed.
    """
    engines: frozenset[str]
    paths: frozenset[str] | None = None
    unread: frozenset[str] = frozenset()
    ignored: frozenset[str] = frozenset()

    def covers(self, fp: str, entry: dict) -> bool:
        path = entry.get("path")
        return (engine_of(entry) in self.engines
                and (self.paths is None or path in self.paths)
                and path not in self.unread and fp not in self.ignored)


def load(root: pathlib.Path) -> dict[str, dict]:
    """Accepted entries by fingerprint. Entries from a version 1 file are
    marked legacy: each still stands for every repeat of its finding, as it
    did when written, until `lock` rewrites it."""
    path = root / BASELINE_PATH
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
    except json.JSONDecodeError as e:
        raise BaselineError(f"{BASELINE_PATH} is not valid JSON: {e}") from e
    version = data.get("version", 1) if isinstance(data, dict) else None
    if not isinstance(version, int) or version > VERSION:
        raise BaselineError(f"{BASELINE_PATH} has format {version!r}; this carabiner "
                            f"reads up to {VERSION}, so upgrade carabiner")
    accepted = data.get("accepted") or {}
    if not isinstance(accepted, dict) or not all(isinstance(e, dict) for e in accepted.values()):
        raise BaselineError(f"{BASELINE_PATH} has no readable `accepted` entries")
    if version < 2:
        accepted = {fp: {**e, "legacy": True} for fp, e in accepted.items()}
    return accepted


def entry_for(f: Finding, accepted: dict[str, dict]) -> dict | None:
    """The entry that accepts this finding: its own, or the legacy entry its
    first occurrence was accepted under, which covers every repeat. A check
    that did not run is never accepted, even by a baseline that says so."""
    if f.rule in NOT_CHECKED:
        return None
    entry = accepted.get(f.fingerprint)
    if entry is None:
        first = accepted.get(f.base_fingerprint)
        entry = first if first and first.get("legacy") else None
    return entry


def expired(entry: dict, today: str | None = None) -> bool:
    """An accepted finding with a date on it stops being accepted when that date
    passes. Without expiry, 'accepted' quietly means 'forever', which is how a
    baseline turns into a place debt goes to be forgotten."""
    stamp = entry.get("expires")
    return bool(stamp) and stamp < (today or date.today().isoformat())


def fixed(findings: list[Finding], accepted: dict[str, dict],
          scope: Scope) -> list[dict]:
    """Accepted entries in scope whose finding is gone. Worth saying out loud --
    a review that only ever reports new problems never tells anyone they are
    winning."""
    live = {f.fingerprint for f in findings}
    return [e for fp, e in accepted.items() if fp not in live and scope.covers(fp, e)]


def outside(accepted: dict[str, dict], scope: Scope) -> dict[str, dict]:
    """The entries a lock over `scope` keeps exactly as they are. Never a
    check that did not run: that is not debt, whoever accepted it."""
    return {fp: e for fp, e in accepted.items()
            if not scope.covers(fp, e) and e.get("rule") not in NOT_CHECKED}


def save(root: pathlib.Path, findings: list[Finding], scope: Scope,
         reason: str = "", expires_days: int | None = None) -> int:
    """Accept what this scan found, replacing only what it looked at.

    Entries outside `scope` are kept exactly as they were. Rebuilding the whole
    baseline from one scan dropped every accepted finding that scan could not
    see, and with them their first_seen dates, reasons and deadlines. A check
    that did not run (finding.NOT_CHECKED) is never accepted: that would hide
    the broken check for good. Keeps first_seen for entries we already knew
    about, so the age of the debt survives a re-lock.
    """
    path = root / BASELINE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = load(root)
    today = date.today().isoformat()
    horizon = ((date.today() + timedelta(days=expires_days)).isoformat()
               if expires_days else None)
    accepted = outside(existing, scope)
    for f in findings:
        if f.rule in NOT_CHECKED:
            continue
        if f.fingerprint in accepted:
            # Seen again by an engine that read only part of its ground
            # (secrets without --all): what a fuller scan recorded -- a
            # secret's history severity and its rotate-and-purge remedy --
            # stands. Only a new deadline applies.
            if horizon:
                accepted[f.fingerprint] = {**accepted[f.fingerprint], "expires": horizon}
            continue
        prior = entry_for(f, existing) or {}
        entry = {
            "engine": f.engine, "rule": f.rule, "path": f.path,
            "severity": f.severity, "message": f.message,
            "first_seen": prior.get("first_seen", today),
            "reason": prior.get("reason") or reason,
        }
        deadline = horizon or prior.get("expires")
        if deadline:
            entry["expires"] = deadline
        accepted[f.fingerprint] = entry
    path.write_text(json.dumps(
        {"version": VERSION, "accepted": accepted}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    return len(accepted)


def partition(findings: list[Finding], accepted: dict[str, dict]
              ) -> tuple[list[Finding], list[Finding]]:
    """-> (new, still_accepted). Only the first list should fail a build.

    An expired acceptance counts as new. That is the whole point of putting a
    date on it: the deadline has to actually arrive.
    """
    new, old = [], []
    for f in findings:
        entry = entry_for(f, accepted)
        (old if entry and not expired(entry) else new).append(f)
    return new, old
