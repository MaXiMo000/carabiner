"""carabiner -- make a repo secure by default, keep it that way, prove it fires.

    carabiner init     adopt: detect, configure, ratchet    once per repo
    carabiner scan     what is new since the baseline       pre-commit, CI
    carabiner drill    attack the repo, prove the controls  after init, weekly
    carabiner lock     accept what exists today             deliberate debt
    carabiner debt     what we are carrying                 sprint planning
    carabiner fix      pin every action to a commit SHA     once, then Dependabot
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

from . import __version__, baseline, config, drill
from .engines import ALL
from .engines import complete as engines_complete
from .engines import missing as engines_missing
from .engines import networked as engines_networked
from .engines import full_only as engines_full_only
from .engines._tool import error as _engine_error
from .finding import NOT_CHECKED, SEVERITIES, number, rank
from .report import gitlab, human, sarif


def _run(root: pathlib.Path, only: list[str] | None, full: bool = False,
         cfg: config.Config | None = None, offline: bool = False,
         changed: set[str] | None = None):
    """-> (findings, scope): what was found, and what was looked at to find it."""
    cfg = cfg or config.Config()
    findings, ran = [], []
    for name, engine in ALL.items():
        if only and name not in only:
            continue
        if not cfg.enabled(name):
            continue
        # --offline is a promise, not a preference: an engine that reaches the
        # network does not run at all, rather than running and failing.
        if offline and engines_networked(name):
            continue
        # Cadence, not capability: too slow for a pre-commit hook, so it waits
        # for --all rather than quietly making every commit take five seconds.
        if not full and engines_full_only(name) and not only:
            continue
        if engine.available(root):
            ran.append(name)
            try:
                findings.extend(engine.run(root, full, changed))
            except Exception as exc:  # noqa: BLE001 -- see below
                # A bug in one engine must not blind every other one, and it
                # must not report the repo as clean either: the same
                # "a tool that failed is not a repo that is clean" rule
                # _tool.error() already enforces for a subprocess that errors
                # applies just as much to a native engine that raises.
                findings.append(_engine_error(name, name, str(exc)))
        elif not (hint := getattr(engine, "missing", None)) or not hint(root):
            # Nothing here for it to read -- no workflow, Dockerfile or
            # lockfile -- rather than no tool to read it with: it saw
            # everything it could, and found nothing.
            ran.append(name)
    failed = {f.engine for f in findings if f.rule == "ENGINE-ERROR"}
    numbered = number(findings)
    ignored = frozenset(f.fingerprint for f in numbered if cfg.ignored(f))
    scope = baseline.Scope(
        frozenset(n for n in ran if n not in failed
                  and engines_complete(n, root, full, changed)),
        None if changed is None else frozenset(changed),
        unread=frozenset(f.path for f in findings if f.rule in NOT_CHECKED),
        ignored=ignored)
    return [f for f in numbered if f.fingerprint not in ignored], scope


def _collect(root: pathlib.Path, only: list[str] | None, full: bool = False,
             cfg: config.Config | None = None, offline: bool = False,
             changed: set[str] | None = None):
    return _run(root, only, full, cfg, offline, changed)[0]


TEMPLATE = """\
# carabiner -- https://github.com/MaXiMo000/carabiner
version: 1

engines:
{engines}
# Every suppression must carry a written reason. An ignore without one is a
# config error, not a warning -- an unexplained ignore list is how a scan
# quietly becomes decorative.
#
# ignore:
#   - path: tests/fixtures/**
#     reason: "deliberately vulnerable corpus"
"""


def _init(args, root: pathlib.Path, cfg: config.Config) -> int:
    detected = config.detect(root)
    print("detected:")
    for name, why in detected.items():
        print(f"  {name:<9} {why}")

    skipped = engines_missing(root)
    for name, hint in skipped:
        print(f"\n  '{name}' has nothing installed to run -- {hint}")

    lines = "".join(
        f"  {n}: {{enabled: true, fail_on: {'high' if n == 'deps' else 'medium'}}}\n"
        for n in detected)
    body = TEMPLATE.format(engines=lines)
    cfg_path = root / config.CONFIG_NAME

    print(f"\nwould write {config.CONFIG_NAME}:" if args.dry_run
          else f"\nwriting {config.CONFIG_NAME}:")
    print("".join(f"  | {line}\n" for line in body.splitlines()))

    findings, scope = _run(root, None, full=True)
    print(f"first scan: {len(findings)} findings")

    if args.dry_run:
        print("\n--dry-run: nothing written. Drop the flag to adopt.")
        return 0

    if cfg_path.exists():
        print(f"{config.CONFIG_NAME} already exists -- left alone.")
    else:
        cfg_path.write_text(body, encoding="utf-8")
    n = baseline.save(root, findings, scope, reason="accepted at carabiner init")

    print(f"ratcheted {n} findings into {baseline.BASELINE_PATH}\n")
    print("CI is green from here, and only NEW findings will fail it.")
    print("Existing debt is recorded, not deleted -- see `carabiner debt`.")
    print("Commit .carabiner.yml and .carabiner/ so the ratchet is shared.")
    return 0


def _scanned(args, root: pathlib.Path, cfg: config.Config,
             changed: set[str] | None = None):
    """What scan, lock and debt all start from: (findings, scope, accepted)."""
    findings, scope = _run(root, args.engines, args.full, cfg, args.offline, changed)
    accepted = baseline.load(root)
    if args.command != "lock" and any(e.get("legacy") for e in accepted.values()):
        print(f"note: {baseline.BASELINE_PATH} predates counted repeats, so a second "
              "copy of an accepted finding still passes; run `carabiner lock --all` "
              "once to count them", file=sys.stderr)
    return findings, scope, accepted


def _scan(args, root: pathlib.Path, cfg: config.Config) -> int:
    started = time.monotonic()
    changed = None
    if args.diff:
        from .engines.repo import changed_files
        changed = changed_files(root)
        if changed is None:
            # Never silently degrade into "nothing changed, therefore clean".
            print("error: --diff needs a git repository; git could not list "
                  "changed files", file=sys.stderr)
            return 2
    findings, scope, accepted_map = _scanned(args, root, cfg, changed)
    skipped = engines_missing(root)
    if changed is not None:
        skipped.append(("--diff", f"only the {len(changed)} changed file(s) were "
                                  "examined; run without --diff for the whole tree"))
    if not args.full:
        skipped += [(n, "fast path; run `carabiner scan --all` in CI for this one")
                    for n in ALL if engines_full_only(n)
                    and ALL[n].available(root)]
    if args.offline:
        # One reason per engine. Telling someone both that osv-scanner is missing
        # and that they asked for --offline is two notes for one fact.
        skipped = [(n, hint) for n, hint in skipped if not engines_networked(n)]
        skipped += [(n, "--offline was requested; this engine needs the network")
                    for n in ALL if engines_networked(n)]
    new, accepted = baseline.partition(findings, accepted_map)
    gone = baseline.fixed(findings, accepted_map, scope)

    # Informational findings are counted, never listed unless asked for. A wall
    # of things nobody will act on is how a scanner gets uninstalled; keeping the
    # count stops "hidden" from becoming "disappeared".
    hidden = 0
    if not args.info:
        before = len(new)
        new = [f for f in new if rank(f.severity) > rank("info")]
        hidden = before - len(new)

    if args.summary:
        # Deliberately terse. A bot that restates the entire backlog on every PR
        # gets muted, and then the two lines that mattered are muted with it.
        bits = [f"**{len(new)} new**"]
        if gone:
            bits.append(f"{len(gone)} fixed")
        bits.append(f"{len(accepted)} accepted")
        lines = [f"### carabiner — {' · '.join(bits)}", ""]
        for f in sorted(new, key=lambda x: -rank(x.severity))[:10]:
            loc = f"`{f.path}`" + (f" line {f.line}" if f.line else "")
            lines.append(f"- **{f.severity.upper()}** `{f.rule}` {loc} — {f.message}")
        if len(new) > 10:
            lines.append(f"- …and {len(new)-10} more")
        if not new:
            lines.append("No new findings.")
        pathlib.Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Status lines stay off stdout when stdout is JSON for a script to parse.
    status = sys.stderr if args.json else sys.stdout
    if args.sarif:
        # Every finding, not just the new ones: the Security tab is an inventory,
        # not a diff, and GitHub does its own resolved/new tracking from the
        # fingerprints. The build gate below still only considers what is new.
        pathlib.Path(args.sarif).write_text(sarif.render(findings, __version__), encoding="utf-8")
        print(f"wrote {len(findings)} findings to {args.sarif}", file=status)

    if args.gitlab_sast:
        # Same inventory-not-diff reasoning as --sarif above.
        pathlib.Path(args.gitlab_sast).write_text(
            gitlab.render(findings, __version__), encoding="utf-8")
        print(f"wrote {len(findings)} findings to {args.gitlab_sast}", file=status)

    if args.json:
        print(json.dumps({"new": [f.as_dict() for f in new],
                          "accepted": len(accepted)}, indent=2))
    else:
        print(human.render(new, accepted, time.monotonic() - started, skipped,
                           len(gone), hidden))

    if args.fail_on:
        # --fail-on replaces cfg.gate() outright: one global threshold for
        # every engine, not a floor on top of the per-engine ones. Silent,
        # that reads as "the config's thresholds still apply, just raised" --
        # exactly backwards for whichever engine had a *stricter* per-engine
        # setting than this flag.
        overridden = sorted(n for n, e in cfg.engines.items()
                            if isinstance(e, dict) and "fail_on" in e)
        if overridden:
            print(f"note: --fail-on {args.fail_on} replaces the per-engine "
                  f"fail_on in {config.CONFIG_NAME} for: {', '.join(overridden)}",
                  file=sys.stderr)
        worst = max((rank(f.severity) for f in new), default=-1)
        return 1 if worst >= rank(args.fail_on) else 0
    return cfg.gate(new)


def _lock(args, root: pathlib.Path, cfg: config.Config) -> int:
    findings, scope, accepted_map = _scanned(args, root, cfg)
    gone = baseline.fixed(findings, accepted_map, scope)
    kept = sorted({baseline.engine_of(e) or "unknown"
                   for e in baseline.outside(accepted_map, scope).values()})
    n = baseline.save(root, findings, scope, expires_days=args.expires)
    if args.json:
        print(json.dumps({"accepted": n, "pruned": len(gone), "kept": kept,
                          "expires_days": args.expires,
                          "baseline": baseline.BASELINE_PATH.as_posix()}, indent=2))
        return 0
    print(f"ratcheted: {n} findings accepted -> {baseline.BASELINE_PATH}")
    if gone:
        print(f"pruned {len(gone)} that are fixed.")
    if kept:
        print(f"kept as they were: what this run did not fully scan "
              f"({', '.join(kept)}); `carabiner lock --all` re-checks them.")
    if args.expires:
        print(f"expires in {args.expires} days, after which they fail again.")
    print("only new findings will fail the build from here.")
    return 0


def _debt(args, root: pathlib.Path, cfg: config.Config) -> int:
    findings, scope, accepted_map = _scanned(args, root, cfg)
    gone = baseline.fixed(findings, accepted_map, scope)
    entries = sorted(accepted_map.items(), key=lambda kv: -rank(kv[1]["severity"]))
    overdue = sum(baseline.expired(e) for _fp, e in entries)
    if args.json:
        print(json.dumps({"accepted": [{"fingerprint": fp, **e, "overdue": baseline.expired(e)}
                                       for fp, e in entries],
                          "overdue": overdue, "fixed": len(gone)}, indent=2))
        return 0
    for _fp, e in entries:
        late = baseline.expired(e)
        tail = f"   since {e['first_seen']}"
        if e.get("expires"):
            tail += f"   {'OVERDUE since' if late else 'due'} {e['expires']}"
        print(f"  {e['severity']:<8} {e['rule']:<8} {e['path']}{tail}")
        if e.get("reason"):
            print(f"           {e['reason']}")
    print(f"\n{len(accepted_map)} accepted"
          + (f", {overdue} overdue" if overdue else "")
          + (f", {len(gone)} already fixed (run `carabiner lock` to prune)"
             if gone else ""))
    return 0


def _drill(args, root: pathlib.Path, cfg: config.Config) -> int:
    started = time.monotonic()
    found = drill.run(root, offline=args.offline)
    if args.json:
        print(json.dumps({"findings": [f.as_dict() for f in found]}, indent=2))
    else:
        print(human.render(found, [], time.monotonic() - started))
    # Drills are not ratcheted. A control that stopped working is not
    # pre-existing debt to accept -- it is a regression, today.
    return cfg.gate(found)


def _fix(args, root: pathlib.Path, cfg: config.Config) -> int:
    from . import fix
    return fix.run(root, args.dry_run, args.json)


_COMMANDS = {"init": _init, "scan": _scan, "drill": _drill, "lock": _lock,
             "debt": _debt, "fix": _fix}


def _days(text: str) -> int:
    days = int(text)
    if days < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return days


def _parser() -> argparse.ArgumentParser:
    """One parser per command, so a flag is accepted only where it means
    something. One flat parser took `scan --expires 30` and `lock --sarif x`
    and quietly did nothing with them."""
    ap = argparse.ArgumentParser(
        prog="carabiner",
        description="Make any repository secure by default in one command, "
                    "keep it that way, and prove the protections actually fire.",
        epilog="  carabiner init     adopt: detect, configure, ratchet    once per repo\n"
               "  carabiner scan     what is new since the baseline       pre-commit, CI\n"
               "  carabiner drill    attack the repo, prove the controls  after init, weekly\n"
               "  carabiner lock     accept what exists today             deliberate debt\n"
               "  carabiner debt     what we are carrying                 sprint planning\n"
               "  carabiner fix      pin every action to a commit SHA     once, then Dependabot\n\n"
               "`carabiner <command> --help` lists that command's options.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"carabiner {__version__}")
    sub = ap.add_subparsers(dest="command", required=True, metavar="command")

    # No --token flag, deliberately: argv is world-readable via /proc and CI
    # logs echo commands. Tokens come from the environment only.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."),
                        help="the repository (default: the current directory)")
    offline = argparse.ArgumentParser(add_help=False)
    offline.add_argument("--offline", action="store_true",
                         help="make no network calls: engines that need the network "
                              "do not run, and API drills report as unverified")
    scope = argparse.ArgumentParser(add_help=False, parents=[offline])
    scope.add_argument("--engine", action="append", dest="engines", choices=list(ALL),
                       metavar="ENGINE", help=f"only this engine, repeatable: {', '.join(ALL)}")
    scope.add_argument("--all", action="store_true", dest="full",
                       help="every engine, whole history. CI cadence, not pre-commit.")
    as_json = argparse.ArgumentParser(add_help=False)
    as_json.add_argument("--json", action="store_true",
                         help="machine-readable output on stdout")
    dry = argparse.ArgumentParser(add_help=False)
    dry.add_argument("--dry-run", action="store_true", help="write nothing")

    def command(name: str, summary: str, *parents: argparse.ArgumentParser):
        return sub.add_parser(name, description=summary, parents=[common, *parents])

    command("init", "Adopt: detect, configure and ratchet the first scan.", dry)
    scan = command("scan", "What is new since the baseline.", scope, as_json)
    scan.add_argument("--fail-on", choices=SEVERITIES, default=None,
                      help="one global threshold for every engine, replacing "
                           "(not layering on) any per-engine fail_on in "
                           ".carabiner.yml")
    scan.add_argument("--diff", action="store_true",
                      help="only what this commit touches: staged, unstaged and "
                           "untracked files. The pre-commit path.")
    scan.add_argument("--info", action="store_true",
                      help="also list informational findings, which are hidden by "
                           "default and only counted")
    scan.add_argument("--sarif", metavar="PATH",
                      help="write SARIF 2.1.0 for GitHub code scanning")
    scan.add_argument("--gitlab-sast", metavar="PATH",
                      help="write a GitLab SAST report for the merge request "
                           "Security widget (report schema 15)")
    scan.add_argument("--summary", metavar="PATH",
                      help="write a short markdown summary for a PR comment")
    command("drill", "Attack the repository and prove its controls fire.", offline, as_json)
    lock = command("lock", "Accept what this scan finds; replaces only what it scanned.",
                   scope, as_json)
    lock.add_argument("--expires", type=_days, metavar="DAYS",
                      help="accept these findings for DAYS, then they fail again")
    command("debt", "What is accepted, since when, and what is overdue.", scope, as_json)
    command("fix", "Pin every action to the commit its tag points at today.", dry, as_json)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    root = args.root.resolve()
    try:
        cfg = config.load(root)
        return _COMMANDS[args.command](args, root, cfg)
    except (config.ConfigError, baseline.BaselineError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
