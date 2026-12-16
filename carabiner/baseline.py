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

from .finding import Finding

BASELINE_PATH = pathlib.Path(".carabiner/baseline.json")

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
    and, under --diff, the only files they read.

    Only entries inside it can be called fixed or replaced. An engine that was
    filtered out, could not run, failed, or saw part of its ground (secrets
    without --all reads no history) says nothing about what it accepted
    before, and silence from it is not evidence that anything was fixed.
    """
    engines: frozenset[str]
    paths: frozenset[str] | None = None

    def covers(self, entry: dict) -> bool:
        return (engine_of(entry) in self.engines
                and (self.paths is None or entry.get("path") in self.paths))


def load(root: pathlib.Path) -> dict[str, dict]:
    path = root / BASELINE_PATH
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8", errors="replace") or "{}")
    return data.get("accepted", {})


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
    return [e for fp, e in accepted.items() if fp not in live and scope.covers(e)]


def save(root: pathlib.Path, findings: list[Finding], scope: Scope,
         reason: str = "", expires_days: int | None = None) -> int:
    """Accept what this scan found, replacing only what it looked at.

    Entries outside `scope` are kept exactly as they were. Rebuilding the whole
    baseline from one scan dropped every accepted finding that scan could not
    see, and with them their first_seen dates, reasons and deadlines. A check
    that did not run (ENGINE-ERROR) is never accepted: that would hide the
    broken check for good. Keeps first_seen for entries we already knew about,
    so the age of the debt survives a re-lock.
    """
    path = root / BASELINE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = load(root)
    today = date.today().isoformat()
    horizon = ((date.today() + timedelta(days=expires_days)).isoformat()
               if expires_days else None)
    accepted = {fp: e for fp, e in existing.items() if not scope.covers(e)}
    for f in findings:
        if f.rule == "ENGINE-ERROR":
            continue
        prior = existing.get(f.fingerprint, {})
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
        {"version": 1, "accepted": accepted}, indent=2, sort_keys=True) + "\n",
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
        entry = accepted.get(f.fingerprint)
        (old if entry and not expired(entry) else new).append(f)
    return new, old
