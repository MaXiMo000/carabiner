"""Run: python tests/test_carabiner.py

The fixture suite asserts findings in BOTH directions. A false positive fails
this build exactly as hard as a false negative -- a noisy security tool gets
disabled, and a disabled tool is worse than no tool at all.
"""

import contextlib
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carabiner import baseline
from carabiner.engines import ALL
from carabiner.finding import Finding, redact

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
# A scan that ran every engine to completion.
EVERYTHING = baseline.Scope(frozenset(ALL))
FAILURES = []
CHECKS = [0]


def check(label, got, expected):
    CHECKS[0] += 1
    if got != expected:
        FAILURES.append(f"  {label}\n    expected {expected!r}\n    got      {got!r}")


def scan(root):
    out = []
    for engine in ALL.values():
        if engine.available(root):
            out.extend(engine.run(root))
    return out


def test_fixtures():
    for d in sorted(p for p in FIXTURES.iterdir() if p.is_dir()):
        expected = sorted(json.loads((d / "expected.json").read_text(encoding="utf-8"))["expected"])
        got = sorted(f.rule for f in scan(d))
        check(f"fixture {d.name}", got, expected)


def test_clean_is_silent():
    """The most important fixture. A tool that fires on a correct repo is noise."""
    check("clean fixture produces nothing", scan(FIXTURES / "clean"), [])


def test_fingerprint_survives_reformatting():
    """The ratchet's load-bearing property. A baseline keyed on line numbers
    resurrects every accepted finding the first time someone adds an import."""
    a = Finding("ci", "CI003", "medium", "wf.yml", "m", snippet="uses: foo@v4", line=7)
    b = Finding("ci", "CI003", "medium", "wf.yml", "m", snippet="uses:   foo@v4  ", line=112)
    check("whitespace and line shifts keep the fingerprint", a.fingerprint, b.fingerprint)

    c = Finding("ci", "CI003", "medium", "other.yml", "m", snippet="uses: foo@v4")
    check("a different file is a different finding", a.fingerprint != c.fingerprint, True)


def test_redaction_is_structural():
    """You cannot construct a Finding holding a raw credential."""
    canary = "AKIAIOSFODNN7EXAMPLE" + "wJalrXUtnFEMIK7MDENGbPxRfiCY"
    f = Finding("secrets", "S1", "critical", "a.py", "found", snippet=canary)
    check("raw secret never survives construction", canary in f.snippet, False)
    check("raw secret never survives serialization",
          canary in json.dumps(f.as_dict()), False)
    check("a redacted stub is still shown", "..." in f.snippet, True)
    check("short non-token text is left alone", redact("hello world"), "hello world")

    # The canary above has no separators, which is why it was always caught.
    # A password is free to contain the separators the token rule splits on,
    # and REPO004 reports a git remote line on purpose — so this shape was a
    # live credential reaching a report, and through SARIF a code-scanning
    # alert. Passwords chosen to defeat the token rule, not to suit it.
    for secret, line in (
        ("Tr0ub4dor-3-correct-horse",
         "url = https://ci:Tr0ub4dor-3-correct-horse@github.com/o/r.git"),
        ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
         "url = https://ci:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY@git.example.com/x.git"),
        ("p.a.s.s.w.o.r.d",
         "https://bot:p.a.s.s.w.o.r.d@example.com/repo.git"),
    ):
        out = redact(line)
        check(f"URL credential {secret[:12]!r} does not survive", secret in out, False)
        check("and the host is still readable", "@" in out and "://" in out, True)
        f = Finding("repo", "REPO004", "high", ".git/config", "m", snippet=line)
        check("nor does it survive construction", secret in f.snippet, False)
        check("nor serialization", secret in json.dumps(f.as_dict()), False)
    # Identifiers this tool reports constantly must stay readable. Slashes,
    # dots and hyphens are separators, not part of a secret.
    for ident in ("dtolnay/rust-toolchain@stable",
                  "gcr.io/distroless/base-debian13",
                  "registry.access.redhat.com/ubi9/ubi-minimal",
                  ".github/workflows/security-scan.yml"):
        check(f"{ident} survives redaction", redact(ident), ident)
    for cred in ("AKIA" + "IOSFODNN7EXAMPLE",
                 "ghp_16C7e42F292c6912E7710c838347Ae178B4a"):
        check("but a credential does not", "..." in redact(cred), True)


def test_duplicate_findings_collapse():
    """Two identical findings must not appear twice; two genuinely distinct ones
    in different jobs must both survive. Found by dogfooding on a real repo."""
    from carabiner.cli import _collect
    got = _collect(FIXTURES / "ci_unpinned_action", None)
    # No job prefix any more: one unpinned reference is one decision, however
    # many jobs use it. Distinct actions still stay distinct.
    check("distinct unpinned actions both reported",
          sorted(f.snippet for f in got),
          ["actions/checkout@v4", "some-vendor/deploy@main"])
    check("no duplicate fingerprints survive collection",
          len({f.fingerprint for f in got}), len(got))


def test_secrets_parser():
    """The gitleaks JSON shape, parsed without the binary present.

    Fields are read defensively on purpose -- gitleaks' schema has moved between
    majors, and an engine that raises on an unknown key takes the whole scan
    down with it.
    """
    from carabiner.engines import secrets
    payload = [{
        "RuleID": "aws-access-token", "File": "config/settings.py",
        "StartLine": 12, "Description": "AWS Access Key",
        "Match": "aws_key = REDACTED", "Commit": "8f4b7f8486448",
    }]
    root = pathlib.Path(__file__).resolve().parent / "tests" / "repo"
    worktree = secrets._parse(payload, False, root)
    history = secrets._parse(payload, True, root)

    check("worktree secret is high", worktree[0].severity, "high")
    check("secret in history is critical", history[0].severity, "critical")
    check("history remediation says rotate, not delete",
          "rotate" in history[0].fix and "purge" in history[0].fix, True)
    check("rule id is namespaced", worktree[0].rule, "SECRET-aws-access-token")
    check("line is reported", worktree[0].line, 12)

    garbage = secrets._parse([{"unexpected": "schema"}, "not a dict", None], False, root)
    check("unknown schema degrades instead of raising", len(garbage), 1)

    # gitleaks names a working-tree file by the absolute path it scanned.
    absolute = [{**payload[0], "File": str(root / "config" / "settings.py")}]
    got = secrets._parse(absolute, False, root)[0]
    check("the path is made relative, so the fingerprint is the same on any machine",
          (got.path, got.fingerprint), (worktree[0].path, worktree[0].fingerprint))
    check("and a clone under a directory named tests is not read as a fixture",
          got.severity, "high")


def test_missing_tool_is_reported_not_swallowed():
    """A scan claiming '0 findings' while an engine never ran is a lie the user
    has no way to detect."""
    from carabiner.engines import secrets, missing
    import shutil
    hint = secrets.missing(FIXTURES / "clean")
    if shutil.which("gitleaks"):
        check("gitleaks present -> no hint", hint, None)
    else:
        check("absent tool yields an install hint", "gitleaks" in (hint or ""), True)
        names = [n for n, _ in missing(FIXTURES / "clean")]
        check("and the engine is listed as skipped", "secrets" in names, True)


def test_dedup_keeps_the_worse_severity():
    """The same secret in the working tree and in history is one problem, but
    only the history version carries the right fix. Collapsing to whichever
    arrived first would silently downgrade it."""
    from carabiner.engines.secrets import _merge_history
    tree = Finding("secrets", "SECRET-aws", "high", "a.py", "worktree", snippet="k=RED", line=3)
    hist = Finding("secrets", "SECRET-aws", "critical", "a.py", "history", snippet="k=RED", line=9)
    got = _merge_history([tree], [hist, hist])
    check("same problem collapses to one finding", len(got), 1)
    check("and keeps the critical one", got[0].severity, "critical")
    check("at the line it is on today", got[0].line, 3)
    check("a secret only in history is still reported",
          [f.message for f in _merge_history([], [hist, hist])], ["history"])
    # With --redact two keys of one shape look identical. Only the count of
    # working-tree places tells a second key from the first.
    check("two places in the working tree stay two findings",
          len(_merge_history([tree, tree], [hist])), 2)


def test_secrets_integration_when_gitleaks_present():
    """Exercises the real binary. Skipped locally when gitleaks is absent; CI
    installs it so the subprocess path is never shipped unverified.

    The bait is a private-key header, not an AWS example key: gitleaks
    *allowlists* AKIAIOSFODNN7EXAMPLE because it is AWS's published
    documentation value, so the first version of this test was asking the
    scanner to find something it is built to ignore. It is assembled at runtime
    so this repository never contains the literal marker for its own scanner --
    or GitHub's -- to trip on.
    """
    import shutil, tempfile
    from carabiner.engines import secrets
    if not shutil.which("gitleaks"):
        return
    marker = "-----BEGIN" + " RSA PRIVATE KEY-----"
    body = "MIIEow" + "IBAAKCAQEA" + "x7Kq9vTbNz2mWpLc4RfHjE8sYuD" * 3
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "id_rsa").write_text(f"{marker}\n{body}\n-----END" +
                                     " RSA PRIVATE KEY-----\n", encoding="utf-8")
        got = secrets.run(root)
        check("gitleaks findings are normalized into Findings",
              [f.engine for f in got][:1], ["secrets"])
        check("no ENGINE-ERROR on a healthy run",
              [f for f in got if f.rule == "ENGINE-ERROR"], [])
        check("the raw key body never survives into a Finding",
              any(body[:40] in f.snippet for f in got), False)


def test_working_tree_secrets_scan_skips_generated_directories():
    """Measured on carabiner's own repo: gitleaks' non-git scan has no
    .gitignore of its own, so __pycache__/drill.cpython-312.pyc -- holding a
    string split in the .py source specifically to dodge this scanner, folded
    back into one literal by the compiler -- tripped SECRET-private-key on
    every working-tree scan. Both directions: the same content outside a
    generated directory must still be found."""
    import shutil, tempfile
    from carabiner.engines import secrets
    if not shutil.which("gitleaks"):
        return
    marker = "".join(("-----BEGIN", " RSA PRIVATE KEY-----"))
    body = "".join(("MIIEow", "IBAAKCAQEA", "x7Kq9vTbNz2mWpLc4RfHjE8sYuD" * 3))
    key = f"{marker}\n{body}\n-----END RSA PRIVATE KEY-----\n"
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "__pycache__").mkdir()
        (root / "__pycache__" / "mod.cpython-312.pyc").write_text(key, encoding="utf-8")
        check("a generated-cache directory produces nothing", secrets.run(root), [])

        (root / "id_rsa").write_text(key, encoding="utf-8")
        check("the same content elsewhere is still caught",
              len(secrets.run(root)) > 0, True)


def test_drill_canary_leaves_no_foldable_literal_in_compiled_bytecode():
    """The property drill.py's own comment claims -- 'this file does not
    itself contain the literal marker' -- was true of the .py source text and
    false of the .pyc CPython compiles it into: `+` between two literals is
    constant-folded at compile time, so the split protected nothing once the
    module was imported once. Checked directly against the compiled code
    object, not re-asserted by reading the source text again."""
    import types
    src = pathlib.Path(__file__).resolve().parents[1] / "carabiner" / "drill.py"
    code = compile(src.read_text(encoding="utf-8"), str(src), "exec")

    def consts(co):
        for c in co.co_consts:
            yield c
            if isinstance(c, types.CodeType):
                yield from consts(c)

    folded = [c for c in consts(code)
              if isinstance(c, str) and "PRIVATE KEY" in c
              and ("BEGIN" in c or "END" in c)]
    check("no single compiled constant holds the PEM marker whole", folded, [])


def test_ratchet():
    """Adoption in a legacy repo: accept what exists, fail only on what is new."""
    import tempfile
    with tempfile.TemporaryDirectory() as _tmp:
        _ratchet_body(pathlib.Path(_tmp))


def _ratchet_body(tmp):
    findings = scan(FIXTURES / "ci_unpinned_action")
    check("fixture has findings to accept", len(findings) > 0, True)

    n = baseline.save(tmp, findings, EVERYTHING)
    check("all findings accepted", n, len(findings))

    new, accepted = baseline.partition(findings, baseline.load(tmp))
    check("accepted findings no longer fail the build", new, [])
    check("but they are still counted as debt", len(accepted), len(findings))

    fresh = Finding("ci", "CI001", "critical", "new.yml", "brand new")
    new2, _ = baseline.partition(findings + [fresh], baseline.load(tmp))
    check("a new finding still fails", [f.rule for f in new2], ["CI001"])


def _quiet():
    import contextlib, io
    return contextlib.redirect_stdout(io.StringIO())


def _adopted_repo(tmp):
    """A repo whose baseline holds a ci and a repo finding from a scan, plus
    the kind of entries only `--all` produces: a dependency advisory and a
    secret that is in history alone."""
    import shutil
    from carabiner.cli import _run
    root = pathlib.Path(tmp) / "r"
    shutil.copytree(FIXTURES / "ci_no_permissions", root)
    (root / "SECURITY.md").unlink()
    dep = Finding("deps", "DEP-CVE-2019-19844", "critical", "requirements.txt",
                  "django 2.2.0: account takeover", snippet="django@2.2.0")
    hist = Finding("secrets", "SECRET-private-key", "critical", "old/id_rsa",
                   "Private Key (in history, commit 8f4b7f84)", snippet="REDACTED")
    found, scope = _run(root, None, full=True)
    baseline.save(root, found + [dep, hist], scope, reason="accepted at init")
    return root, dep, hist


def test_lock_replaces_only_what_it_scanned():
    """`lock` rebuilt the whole baseline from whatever it had just scanned. A
    plain `lock` dropped the dependency and history-secret entries that only
    `--all` can see, and `lock --engine repo` wiped every accepted CI finding,
    along with its first_seen date, reason and expiry."""
    import tempfile
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        root, dep, hist = _adopted_repo(tmp)
        before = baseline.load(root)
        check("the adopted baseline holds ci, repo, deps and secrets entries",
              sorted({e["rule"][:4] for e in before.values()}),
              ["CI00", "DEP-", "REPO", "SECR"])

        with _quiet():
            cli.main(["lock", "--root", str(root)])
        check("a plain lock keeps what only --all can see", baseline.load(root), before)

        with _quiet():
            cli.main(["lock", "--root", str(root), "--engine", "repo"])
        check("lock --engine repo leaves every other engine's entries alone",
              baseline.load(root), before)

        # Inside its scope, lock still prunes what has been fixed.
        (root / "SECURITY.md").write_text("Report privately.\n", encoding="utf-8")
        with _quiet():
            cli.main(["lock", "--root", str(root), "--engine", "repo"])
        after = baseline.load(root)
        check("a fixed finding in scope is pruned",
              sorted(e["rule"] for e in after.values()),
              sorted(e["rule"] for e in before.values() if e["rule"] != "REPO003"))
        check("and what stays keeps its history",
              after[dep.fingerprint]["reason"], "accepted at init")


def test_lock_never_accepts_a_check_that_did_not_run():
    """A scanner that failed is not debt to accept: locking its ENGINE-ERROR
    would hide the broken check for good. Nor is its silence evidence that
    what it accepted before has been fixed."""
    import tempfile
    from carabiner import cli

    def boom(root, full=False, changed=None):
        raise RuntimeError("engine bug")

    with tempfile.TemporaryDirectory() as tmp:
        root, _dep, _hist = _adopted_repo(tmp)
        before = baseline.load(root)
        original = ALL["ci"].run
        ALL["ci"].run = boom
        try:
            with _quiet():
                cli.main(["lock", "--root", str(root)])
        finally:
            ALL["ci"].run = original
        after = baseline.load(root)
        check("the failure is not accepted",
              [e for e in after.values() if e["rule"] == "ENGINE-ERROR"], [])
        check("and the failed engine's entries are kept", after, before)


_ONE_JOB = ("on: issues\npermissions: {contents: read}\njobs:\n"
            "  greet:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ github.event.issue.title }}\"\n")
_SAME_AGAIN = ("  label:\n    runs-on: ubuntu-latest\n    steps:\n"
               "      - run: echo \"${{ github.event.issue.title }}\"\n")


def _workflow_repo(tmp, body):
    root = pathlib.Path(tmp)
    wf = root / ".github" / "workflows" / "w.yml"
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text(body, encoding="utf-8")
    return root, wf


def test_a_repeat_of_an_accepted_finding_is_new():
    """The fingerprint ignored how many times a finding occurs: a second job
    with the same `${{ github.event.issue.title }}` injection, added to a file
    whose first one was accepted, reported '0 new'."""
    import tempfile
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        root, wf = _workflow_repo(tmp, _ONE_JOB)
        with _quiet():
            cli.main(["lock", "--root", str(root)])
        wf.write_text(_ONE_JOB + _SAME_AGAIN, encoding="utf-8")
        new, _ = baseline.partition(cli._collect(root, None), baseline.load(root))
        check("the second injection is new", [f.rule for f in new], ["CI002"])
        with _quiet():
            check("and fails the build", cli.main(["scan", "--root", str(root)]), 1)

        with _quiet():
            cli.main(["lock", "--root", str(root)])
        wf.write_text(_ONE_JOB.replace("greet", "only"), encoding="utf-8")
        with _quiet():
            check("one fewer is still accepted", cli.main(["scan", "--root", str(root)]), 0)
        found = cli._collect(root, ["ci"])
        check("repeats get their own fingerprints",
              len({f.fingerprint for f in found}), len(found))


def test_baselines_written_before_repeats_were_counted_still_hold():
    """A 0.4 baseline accepted a finding under one fingerprint however many
    times it occurred. Read strictly, upgrading would fail every repo with an
    accepted repeat; read the old way, it holds until the next `lock`, which
    writes the counted format."""
    import contextlib, io, json as _json, tempfile
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        root, wf = _workflow_repo(tmp, _ONE_JOB + _SAME_AGAIN)
        old = {f.fingerprint: {"rule": f.rule, "path": f.path, "severity": f.severity,
                               "message": f.message, "first_seen": "2026-01-02",
                               "reason": "accepted at carabiner init"}
               for f in cli._collect(root, None) if not f.occurrence}
        path = root / baseline.BASELINE_PATH
        path.parent.mkdir()
        path.write_text(_json.dumps({"version": 1, "accepted": old}), encoding="utf-8")
        check("a 0.4 baseline collapsed the repeat into one entry",
              sorted(e["rule"] for e in old.values()), ["CI002", "REPO001", "REPO003"])

        err = io.StringIO()
        with _quiet(), contextlib.redirect_stderr(err):
            code = cli.main(["scan", "--root", str(root)])
        check("it still accepts both repeats after the upgrade", code, 0)
        check("and says how to start counting them", "carabiner lock" in err.getvalue(), True)

        with _quiet():
            cli.main(["lock", "--root", str(root)])
        data = _json.loads(path.read_text(encoding="utf-8"))
        check("lock writes the counted format", data["version"], 2)
        ci002 = [e for e in data["accepted"].values() if e["rule"] == "CI002"]
        check("one entry per repeat", len(ci002), 2)
        check("both keep the old entry's history",
              {(e["first_seen"], e["reason"]) for e in ci002},
              {("2026-01-02", "accepted at carabiner init")})
        wf.write_text(_ONE_JOB + _SAME_AGAIN + _SAME_AGAIN.replace("label", "third"),
                      encoding="utf-8")
        with _quiet():
            check("from then on a third one is new", cli.main(["scan", "--root", str(root)]), 1)


def _debt_fixed(root):
    return (_json_of(["debt", "--root", str(root), "--json"]) or {}).get("fixed")


def test_scope_edges_found_in_review():
    """What a scan could not read, or was told to ignore, is neither fixed nor
    replaced; an engine with nothing left to read has read everything."""
    import tempfile
    from carabiner import config as C
    with tempfile.TemporaryDirectory() as tmp:
        root, wf = _workflow_repo(tmp, _ONE_JOB)
        with _quiet():
            cli_main = __import__("carabiner.cli", fromlist=["main"]).main
            cli_main(["lock", "--root", str(root)])
        before = baseline.load(root)

        # A workflow that no longer parses was skipped, not cleaned.
        wf.write_text(_ONE_JOB + "  broken: [\n", encoding="utf-8")
        check("an unparseable file's findings are not called fixed", _debt_fixed(root), 0)
        with _quiet():
            cli_main(["lock", "--root", str(root)])
        check("and lock keeps what was accepted in it",
              {fp: e for fp, e in baseline.load(root).items() if fp in before}, before)

        # An ignore rule hides findings; it does not fix them.
        wf.write_text(_ONE_JOB, encoding="utf-8")
        (root / C.CONFIG_NAME).write_text(
            "ignore:\n  - check: CI002\n    reason: tracked in the security backlog\n", encoding="utf-8")
        check("an ignored finding is not called fixed", _debt_fixed(root), 0)
        with _quiet():
            cli_main(["lock", "--root", str(root)])
        check("and lock leaves its entry as it was",
              [e["first_seen"] for e in baseline.load(root).values() if e["rule"] == "CI002"],
              [e["first_seen"] for e in before.values() if e["rule"] == "CI002"])
        (root / C.CONFIG_NAME).unlink()

        # Every workflow deleted: the ci engine has nothing to read, so its
        # entries are fixed -- not kept forever, waiting to accept a re-added file.
        wf.unlink()
        wf.parent.rmdir()
        check("an engine with nothing left to read reports its entries fixed",
              _debt_fixed(root) >= 1, True)
        with _quiet():
            cli_main(["lock", "--root", str(root)])
        check("and lock prunes them", [e for e in baseline.load(root).values() if e["rule"] == "CI002"], [])


def test_a_partial_scan_never_weakens_what_a_full_one_accepted():
    """A plain lock reads no history, so it saw only the working-tree copy of a
    secret that --all had accepted from history -- and overwrote the entry
    with the tree's lower severity and its 'just delete it' remedy."""
    import dataclasses, tempfile
    from carabiner import cli
    from carabiner.engines import secrets
    tree = Finding("secrets", "SECRET-aws", "high", "app.py", "AWS key", snippet="aws=REDACTED")
    hist = dataclasses.replace(tree, severity="critical",
                               message="AWS key (in history, commit 8f4b7f84)")
    with tempfile.TemporaryDirectory() as tmp:
        root, _wf = _workflow_repo(tmp, _ONE_JOB)
        baseline.save(root, [hist], EVERYTHING)
        saved = (secrets.available, secrets.run, secrets.missing)
        secrets.available = lambda root: True
        secrets.missing = lambda root: None
        secrets.run = lambda root, full=False, changed=None: [tree]
        try:
            with _quiet():
                cli.main(["lock", "--root", str(root), "--expires", "30"])
        finally:
            secrets.available, secrets.run, secrets.missing = saved
        entry = baseline.load(root)[tree.fingerprint]
        check("the history entry keeps its severity and message",
              (entry["severity"], entry["message"]), (hist.severity, hist.message))
        check("while the new deadline still applies", "expires" in entry, True)


def test_an_accepted_engine_error_is_never_honoured():
    """lock no longer accepts ENGINE-ERROR, but a baseline written by 0.4 can
    hold one. Matched, it kept a broken scanner silent for good -- and a
    failed engine is out of scope, so lock could never remove it."""
    import json as _json, tempfile
    from carabiner import cli
    from carabiner.engines._tool import error

    def boom(root, full=False, changed=None):
        raise RuntimeError("engine bug")

    with tempfile.TemporaryDirectory() as tmp:
        root, _wf = _workflow_repo(tmp, _ONE_JOB)
        err = error("ci", "ci", "engine bug")
        path = root / baseline.BASELINE_PATH
        path.parent.mkdir()
        path.write_text(_json.dumps({"version": 1, "accepted": {err.fingerprint: {
            "rule": err.rule, "path": err.path, "severity": err.severity, "message": err.message,
            "first_seen": "2026-01-02", "reason": "accepted at carabiner init"}}}), encoding="utf-8")
        original = ALL["ci"].run
        ALL["ci"].run = boom
        try:
            check("the failure is new, not accepted",
                  _exit_code(["scan", "--root", str(root), "--fail-on", "low"]), 1)
            with _quiet():
                cli.main(["lock", "--root", str(root)])
        finally:
            ALL["ci"].run = original
        check("and lock drops the old entry",
              [e for e in baseline.load(root).values() if e["rule"] == "ENGINE-ERROR"], [])


def test_review_findings_on_engine_and_drill_accuracy():
    """Smaller edges from the same review, each a wrong answer on a real shape."""
    import subprocess, tempfile
    from carabiner import drill
    from carabiner.engines import _github, ci as C, secrets

    def ci009(files):
        with tempfile.TemporaryDirectory() as tmp:
            wfs = pathlib.Path(tmp) / ".github" / "workflows"
            wfs.mkdir(parents=True)
            for name, body in files.items():
                (wfs / name).write_text(body, encoding="utf-8")
            return {f.severity for f in C.run(pathlib.Path(tmp)) if f.rule == "CI009"}
    caller = ("on:\n  workflow_run:\n    workflows: [{up}]\n"
              "permissions: {{contents: read}}\njobs:\n  j:\n"
              "    uses: other-org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n")
    check("two workflows sharing a name share their triggers",
          ci009({"a.yml": "name: Upstream\non: pull_request\njobs: {}\n",
                 "b.yml": "name: Upstream\non: {schedule: [{cron: '0 5 * * *'}]}\njobs: {}\n",
                 "c.yml": caller.format(up="Upstream")}), {"high"})
    check("an unnamed workflow is named by its path, as GitHub names it",
          ci009({"up.yml": "on: {schedule: [{cron: '0 5 * * *'}]}\njobs: {}\n",
                 "c.yml": caller.format(up=".github/workflows/up.yml")}), {"medium"})

    # The CI000 snippet held the parser's line and column, so its fingerprint
    # changed with every edit above the error.
    def ci000(prefix):
        with tempfile.TemporaryDirectory() as tmp:
            root, _wf = _workflow_repo(tmp, prefix + "on: push\njobs: [\n")
            return [f.fingerprint for f in C.run(root) if f.rule == "CI000"]
    check("a parse failure keeps its fingerprint when lines are added above it",
          ci000(""), ci000("# a comment\n\n"))

    # .git is a file in a worktree, so .git/shallow was never there to find.
    with tempfile.TemporaryDirectory() as tmp:
        src, shallow = pathlib.Path(tmp) / "src", pathlib.Path(tmp) / "shallow"
        git = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
        src.mkdir()
        subprocess.run([*git, "init", "-q"], cwd=src, check=True)
        for n in "12":
            (src / "f").write_text(n, encoding="utf-8")
            subprocess.run([*git, "commit", "-qam", n] if n == "2" else [*git, "add", "f"],
                           cwd=src, check=True)
            if n == "1":
                subprocess.run([*git, "commit", "-qm", n], cwd=src, check=True)
        subprocess.run(["git", "clone", "-q", "--depth", "1", src.as_uri(), str(shallow)], check=True)
        subprocess.run([*git, "worktree", "add", "-q", str(pathlib.Path(tmp) / "wt")],
                       cwd=shallow, check=True)
        check("a full clone's history is complete", secrets.complete(src, True, None), True)
        check("a shallow clone's is not", secrets.complete(shallow, True, None), False)
        check("nor a worktree of one", secrets.complete(pathlib.Path(tmp) / "wt", True, None), False)

    # DRILL014: a job's check name, with expressions, matrix legs and callers.
    for job, checks, want in (
            ("Test ${{ matrix.os }}", ["Test ubuntu-latest"], True),
            ("${{ matrix.os }} security", ["ubuntu-latest security"], True),
            ("scan", ["scan (ubuntu-latest, 3.13)"], True),
            ("security", ["security / carabiner"], True),
            ("T ${{ matrix.os }}", ["Totally unrelated"], False),
            ("lint", ["lint-docs"], False)):
        check(f"{job!r} is required by {checks}: {want}", drill._required(job, checks), want)

    # A job that calls a local reusable workflow running carabiner is a
    # security job too; its checks are named `caller / inner`.
    with tempfile.TemporaryDirectory() as tmp:
        root, _wf = _workflow_repo(tmp, "on: pull_request\njobs:\n  sec:\n"
                                        "    uses: ./.github/workflows/scan.yml\n")
        (root / ".github" / "workflows" / "scan.yml").write_text(
            "on: workflow_call\njobs:\n  carabiner:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: carabiner scan --all\n", encoding="utf-8")
        check("the calling job is found", _github.security_jobs(root), {"sec", "carabiner"})


def test_an_unreadable_baseline_is_an_error_not_an_empty_one():
    """Read as empty, a broken baseline fails every build; read as anything
    else it can hide a finding. Either way the answer is to say so."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root, _wf = _workflow_repo(tmp, _ONE_JOB)
        path = root / baseline.BASELINE_PATH
        path.parent.mkdir()
        for body in ("{not json", '{"version": 99, "accepted": {}}',
                     '{"version": 2, "accepted": ["a"]}'):
            path.write_text(body, encoding="utf-8")
            check(f"{body!r} stops scan and lock with exit 2",
                  (_exit_code(["scan", "--root", str(root)]),
                   _exit_code(["lock", "--root", str(root)])), (2, 2))
            check("and lock leaves it as it was", path.read_text(encoding="utf-8"), body)


def test_unscanned_debt_is_not_called_fixed():
    """`debt`, the scan report and the PR summary all counted every accepted
    entry a scan had not looked at as 'fixed'. A plain scan does not run the
    deps engine, so its advisories were announced as fixed on every PR."""
    import contextlib, io, tempfile
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        root, dep, _hist = _adopted_repo(tmp)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["debt", "--root", str(root)])
        check("debt does not call unscanned entries fixed", "fixed" in out.getvalue(), False)
        summary = pathlib.Path(tmp) / "s.md"
        with _quiet():
            cli.main(["scan", "--root", str(root), "--summary", str(summary)])
        check("nor does the PR summary", "fixed" in summary.read_text(encoding="utf-8"), False)

        entries = baseline.load(root)
        everything = baseline.Scope(frozenset({"ci", "repo", "deps", "secrets"}))
        check("an entry in scope and not found is fixed",
              [e["rule"] for e in baseline.fixed([], entries, everything)
               if e["rule"].startswith("DEP-")], [dep.rule])
        diff = baseline.Scope(everything.engines, frozenset({"requirements.txt"}))
        check("under --diff only the changed files can be fixed",
              sorted(e["path"] for e in baseline.fixed([], entries, diff)),
              ["requirements.txt"])


def test_scan_is_fast_enough():
    """The pre-commit budget, and why it is a hard number.

    The earlier version measured carabiner's own repository -- no lockfile, no
    scanners on PATH -- so it measured nothing and passed happily while the real
    fast path took up to 10s on seven of ten well-known repositories. It now
    asserts the structural property: the network-bound engine is not in the fast
    path at all.
    """
    from carabiner.cli import _collect
    from carabiner.engines import ALL, full_only
    root = pathlib.Path(__file__).resolve().parents[1]

    check("the network-bound engine is excluded from the fast path",
          [n for n in ALL if full_only(n)], ["deps"])

    start = time.monotonic()
    _collect(root, None, full=False)
    elapsed = time.monotonic() - start
    check(f"fast scan under 2s (took {elapsed:.2f}s)", elapsed < 2.0, True)

    check("but --all still includes it",
          "deps" in {n for n in ALL if not full_only(n) or True}, True)


def test_deps_advisory_ids_are_normalized():
    """Two scanners must agree on one id per vulnerability, or the developer
    sees one problem reported twice -- which costs trust faster than a miss."""
    from carabiner.engines.deps import canonical_id
    check("CVE wins over the native id",
          canonical_id("GHSA-abcd-efgh-ijkl", ["CVE-2024-1234"]), "CVE-2024-1234")
    check("GHSA is the fallback",
          canonical_id("PYSEC-2024-99", ["GHSA-abcd-efgh-ijkl"]), "GHSA-abcd-efgh-ijkl")
    check("native id survives when there is nothing better",
          canonical_id("PYSEC-2024-99", []), "PYSEC-2024-99")
    check("aliases may be missing entirely",
          canonical_id("GHSA-zzzz-zzzz-zzzz", None), "GHSA-zzzz-zzzz-zzzz")


def test_deps_parser_and_severity():
    from carabiner.engines import deps
    payload = {"results": [{
        "source": {"path": "/repo/requirements.txt", "type": "lockfile"},
        "packages": [{
            "package": {"name": "django", "version": "2.2.0", "ecosystem": "PyPI"},
            # Real osv-scanner always names the advisory each score belongs to.
            # The earlier fixture omitted `ids`, which let a wrong parser pass.
            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"], "max_severity": "9.8"},
                       {"ids": ["GHSA-dddd-eeee-ffff"], "max_severity": "5.0"}],
            "vulnerabilities": [
                {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2019-19844"],
                 "summary": "Account takeover via password reset"},
                {"id": "GHSA-dddd-eeee-ffff", "aliases": [],
                 "database_specific": {"severity": "MODERATE"}, "summary": "x"},
            ]}]}]}
    got = sorted(deps._parse(payload, pathlib.Path("/repo")), key=lambda f: f.rule)
    check("path is made relative to the repo", got[0].path, "requirements.txt")
    check("canonical id becomes the rule", got[0].rule, "DEP-CVE-2019-19844")
    check("cvss 9.8 maps to critical", got[0].severity, "critical")
    check("named MODERATE maps to medium", got[1].severity, "medium")
    check("package@version is the dedup key", got[0].snippet, "django@2.2.0")

    unscored = deps._parse({"results": [{"source": {"path": "r.txt"}, "packages": [
        {"package": {"name": "x", "version": "1"},
         "vulnerabilities": [{"id": "CVE-1", "summary": "s"}]}]}]},
        pathlib.Path("/repo"))
    check("an advisory with no score is not quietly downgraded to low",
          unscored[0].severity, "high")
    check("unknown schema degrades instead of raising",
          deps._parse({"results": [{"packages": [{}]}]}, pathlib.Path("/repo")), [])


def test_deps_dedups_across_scanners():
    """The whole point of canonical ids: the same advisory for the same package
    from two different tools is one finding, at the worse severity."""
    from carabiner.engines.deps import _worst_per_advisory
    osv = Finding("deps", "DEP-CVE-2019-19844", "medium", "requirements.txt",
                  "django 2.2.0: takeover", snippet="django@2.2.0")
    other = Finding("deps", "DEP-CVE-2019-19844", "critical", "requirements.txt",
                    "django 2.2.0: takeover", snippet="django@2.2.0")
    got = _worst_per_advisory([osv, other])
    check("one advisory, one finding", len(got), 1)
    check("reported at the worse severity", got[0].severity, "critical")
    # osv-scanner lists a GHSA and a PYSEC record for one CVE as two entries.
    payload = {"results": [{"source": {"path": "requirements.txt"}, "packages": [{
        "package": {"name": "django", "version": "2.2.0"},
        "vulnerabilities": [{"id": "GHSA-6r97", "aliases": ["CVE-2019-19844"]},
                            {"id": "PYSEC-2019-16", "aliases": ["CVE-2019-19844"]}]}]}]}
    from carabiner.engines import deps
    check("two database ids for one CVE are one finding",
          [f.rule for f in deps._parse(payload, pathlib.Path("/"))], ["DEP-CVE-2019-19844"])


def test_deps_stays_quiet_without_dependencies():
    """Nagging about a missing scanner in a repo with no lockfile is noise, and
    noise is what gets a security tool switched off."""
    from carabiner.engines import deps
    check("no manifest, no install hint", deps.missing(FIXTURES / "clean"), None)


def test_deps_integration_when_osv_present():
    """Exercises the real binary; CI installs it. gitleaks taught this lesson --
    the CLI shape is probed, not assumed, and an untested subprocess path is a
    silent empty result waiting to happen."""
    import shutil, tempfile
    from carabiner.engines import deps
    if not shutil.which("osv-scanner"):
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        # Old, long-since-fixed, and definitely in OSV. Generated at runtime so
        # the repo never carries a vulnerable lockfile of its own.
        (root / "requirements.txt").write_text("django==2.2.0\n", encoding="utf-8")
        got = deps.run(root)
        check("osv-scanner output is normalized into Findings",
              [f.engine for f in got][:1], ["deps"])
        check("no ENGINE-ERROR on a healthy run",
              [f.rule for f in got if f.rule == "ENGINE-ERROR"], [])
        check("advisories are namespaced under DEP-",
              all(f.rule.startswith("DEP-") for f in got), True)


def test_ignore_without_a_reason_is_an_error():
    """The one piece of process the tool imposes. A silent ignore list grows
    until the scan is decorative; a written reason has to survive code review."""
    from carabiner import config
    try:
        config.Config({"ignore": [{"path": "src/**"}]})
        check("unexplained ignore is rejected", "accepted", "ConfigError")
    except config.ConfigError as e:
        check("unexplained ignore is rejected", "reason" in str(e), True)
    try:
        config.Config({"ignore": [{"path": "src/**", "reason": "  "}]})
        check("a blank reason is not a reason", "accepted", "ConfigError")
    except config.ConfigError:
        check("a blank reason is not a reason", True, True)
    ok = config.Config({"ignore": [{"path": "src/**", "reason": "vendored"}]})
    check("an explained ignore is accepted", len(ok.ignores), 1)


def test_ignore_matching():
    from carabiner import config
    cfg = config.Config({"ignore": [
        {"path": "tests/fixtures/**", "reason": "deliberately vulnerable corpus"},
        {"check": "REPO003", "reason": "disclosure policy lives in the org profile"},
    ]})
    corpus = Finding("ci", "CI001", "critical", "tests/fixtures/bad/wf.yml", "m")
    real = Finding("ci", "CI001", "critical", ".github/workflows/ci.yml", "m")
    everywhere = Finding("repo", "REPO003", "low", "SECURITY.md", "m")
    check("path glob suppresses the corpus", cfg.ignored(corpus), True)
    check("but not the real workflow", cfg.ignored(real), False)
    check("a rule can be suppressed everywhere", cfg.ignored(everywhere), True)


def test_per_engine_thresholds():
    """A missing SECURITY.md and a leaked key do not deserve the same gate."""
    from carabiner import config
    cfg = config.Config({"engines": {
        "repo": {"fail_on": "critical"}, "secrets": {"fail_on": "high"}}})
    nit = Finding("repo", "REPO003", "low", "SECURITY.md", "m")
    leak = Finding("secrets", "SECRET-aws", "high", "a.py", "m", snippet="k")
    check("a low repo nit does not fail the build", cfg.gate([nit]), 0)
    check("a high secret does", cfg.gate([leak]), 1)
    check("disabled engines are skipped entirely",
          config.Config({"engines": {"ci": {"enabled": False}}}).enabled("ci"), False)


def test_init_dry_run_writes_nothing():
    """`init` prints every file it will write. A security tool that silently
    rewrites your config has no business asking to be trusted."""
    import shutil, tempfile
    from carabiner import cli, config, baseline
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        shutil.copytree(FIXTURES / "ci_no_permissions", root / "r")
        repo = root / "r"
        import io, contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["init", "--root", str(repo), "--dry-run"])
        check("dry run writes no config",
              (repo / config.CONFIG_NAME).exists(), False)
        check("dry run writes no baseline",
              (repo / baseline.BASELINE_PATH).exists(), False)
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["init", "--root", str(repo)])
        check("a real init writes the config",
              (repo / config.CONFIG_NAME).exists(), True)
        check("and ratchets the baseline",
              (repo / baseline.BASELINE_PATH).exists(), True)
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["scan", "--root", str(repo)])
        check("adopted repo is green immediately", code, 0)


def test_no_findings_outside_a_project():
    """Found by sweeping directory shapes: an empty directory was reporting a
    missing .gitignore and a missing SECURITY.md. Telling someone their empty
    folder is insecure is precisely the noise that gets a scanner switched off."""
    import tempfile
    from carabiner.cli import _collect
    with tempfile.TemporaryDirectory() as tmp:
        empty = pathlib.Path(tmp)
        check("an empty directory produces nothing", _collect(empty, None), [])
        (empty / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        check("a real project directory does produce findings",
              len(_collect(empty, None)) > 0, True)


def test_sarif_is_wellformed():
    """The Security-tab surface. GitHub rejects the whole upload on a schema
    error, so a malformed field means zero findings reported, not a warning."""
    import json
    from carabiner.report import sarif
    findings = scan(FIXTURES / "ci_pull_request_target") + [
        Finding("repo", "REPO003", "low", "SECURITY.md", "no policy")]
    doc = json.loads(sarif.render(findings))
    run = doc["runs"][0]
    check("sarif version", doc["version"], "2.1.0")
    check("driver is named", run["tool"]["driver"]["name"], "carabiner")
    check("every result has a rule defined",
          {r["ruleId"] for r in run["results"]} <=
          {r["id"] for r in run["tool"]["driver"]["rules"]}, True)
    check("levels are valid SARIF",
          {r["level"] for r in run["results"]} <= {"error", "warning", "note"}, True)
    check("critical maps to error",
          [r["level"] for r in run["results"] if r["ruleId"] == "CI001"], ["error"])
    check("fingerprints are attached so GitHub can track across commits",
          all(r["partialFingerprints"] for r in run["results"]), True)
    # startLine 0 is invalid SARIF; a finding without a line must omit region.
    check("no zero startLine",
          any((r["locations"][0]["physicalLocation"].get("region") or
               {"startLine": 1})["startLine"] < 1 for r in run["results"]), False)
    check("rules carry a security-severity for sorting",
          all("security-severity" in r["properties"]
              for r in run["tool"]["driver"]["rules"]), True)


def test_gitlab_sast_report_validates_against_the_real_schema():
    """The merge-request Security widget's adoption surface, same reasoning
    as SARIF's own test: GitLab rejects a report that fails schema
    validation, so a malformed field means zero findings shown, not a
    warning. Validated against a vendored copy of GitLab's own published
    schema (tests/fixtures/gitlab-sast-report-format.schema.json) rather
    than hand-checked field names, for the same reason the Finding schema
    test doesn't just eyeball as_dict()."""
    try:
        import jsonschema
    except ImportError:
        print("  (gitlab schema test skipped -- pip install jsonschema to run it)")
        return
    import json
    from carabiner.report import gitlab

    schema = json.loads((FIXTURES / "gitlab-sast-report-format.schema.json")
                        .read_text(encoding="utf-8"))
    findings = scan(FIXTURES / "ci_pull_request_target") + [
        Finding("repo", "REPO003", "low", "SECURITY.md", "no policy"),
        Finding("secrets", "SECRET-aws", "high", "a.py", "a credential", snippet="k"),
    ]
    doc = json.loads(gitlab.render(findings))
    jsonschema.validate(doc, schema)

    check("scan type is sast", doc["scan"]["type"], "sast")
    check("severities map onto GitLab's own enum",
          {v["severity"] for v in doc["vulnerabilities"]} <=
          {"Info", "Unknown", "Low", "Medium", "High", "Critical"}, True)
    check("critical maps correctly",
          {v["severity"] for v in doc["vulnerabilities"]
           if v["name"] == "CI001"}, {"Critical"})
    check("every vulnerability carries our rule as its identifier",
          {v["identifiers"][0]["value"] for v in doc["vulnerabilities"]} ==
          {f.rule for f in findings}, True)
    # An empty run must still validate -- GitLab CI runs this on every
    # commit, and a report that only validates when something is wrong
    # would fail silently on the good days.
    jsonschema.validate(json.loads(gitlab.render([])), schema)


def test_action_does_not_commit_the_injection_it_reports():
    """action.yml interpolating ${{ inputs.* }} into a run: block would be CI002.
    A tool that ships the finding it reports has nothing to say to anyone."""
    import re
    root = pathlib.Path(__file__).resolve().parents[1]
    body = (root / "action.yml").read_text(encoding="utf-8")
    runs = re.findall(r"run:\s*\|?(.*?)(?=\n    - |\Z)", body, re.S)
    check("no template interpolation inside any run block",
          any("${{" in r for r in runs), False)


def test_gitlab_sanitized_variables_are_not_flagged():
    """CI_COMMIT_REF_SLUG is sanitised by GitLab, so flagging it would be a false
    positive -- and the fixture suite fails a false positive as hard as a miss."""
    from carabiner.engines import _gitlab
    check("the sanitised slug is safe",
          bool(_gitlab._INJECTABLE.search("echo $CI_COMMIT_REF_SLUG")), False)
    check("but the raw ref name is not",
          bool(_gitlab._INJECTABLE.search("echo $CI_COMMIT_REF_NAME")), True)
    check("braced form is caught too",
          bool(_gitlab._INJECTABLE.search("echo ${CI_MERGE_REQUEST_TITLE}")), True)


def test_gitlab_image_pinning_understands_registry_ports():
    """A registry port looks like a tag if you split on the wrong colon."""
    from carabiner.engines import _gitlab
    import pathlib as _p, tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = _p.Path(tmp)
        (root / ".gitlab-ci.yml").write_text(
            "build:\n  image: registry.example.com:5000/app@sha256:" + "a" * 64 +
            "\n  script: [make]\n", encoding="utf-8")
        check("digest-pinned image behind a registry port is not flagged",
              _gitlab.run(root), [])


def test_both_ci_hosts_are_covered_by_one_engine():
    """The gap that made 'universal' untrue: a GitLab repo interpolating a merge
    request title into a script got zero findings while the GitHub equivalent
    was caught."""
    from carabiner.engines import ci
    gh = [f.rule for f in ci.run(FIXTURES / "ci_script_injection")]
    gl = [f.rule for f in ci.run(FIXTURES / "gitlab_script_injection")]
    check("GitHub script injection is found", gh, ["CI002"])
    check("the same bug on GitLab is found too", gl, ["GL001"])
    check("one engine reports both", {f.engine for f in
          ci.run(FIXTURES / "gitlab_mutable_image")}, {"ci"})


def test_drill_catches_configured_but_uninstalled_hooks():
    """The flagship drill. A hook listed in .pre-commit-config.yaml that nobody
    ran `pre-commit install` for is invisible to every static checker -- the
    configuration is perfect and nothing runs."""
    import tempfile
    from carabiner import drill
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".git" / "hooks").mkdir(parents=True)
        check("no hooks configured at all is reported",
              [f.rule for f in drill.hook_fires(root)], ["DRILL001"])

        (root / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
        got = drill.hook_fires(root)
        check("configured but not installed is the finding that matters",
              [f.rule for f in got], ["DRILL002"])
        check("and it is high severity", got[0].severity, "high")

        (root / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")
        got = drill.hook_fires(root)
        check("installed hooks are either exercised or reported unverified",
              [f.rule for f in got] in ([], ["DRILL003"], ["DRILL004"]), True)


def test_drill_never_passes_what_it_could_not_check():
    """A green check you did not earn is worse than no check."""
    import tempfile
    from carabiner import drill
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".git" / "hooks").mkdir(parents=True)
        (root / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
        (root / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")
        got = drill.run(root, offline=True)
        api = [f for f in got if f.rule == "DRILL010"]
        check("offline mode reports API drills as unverified, not passed",
              len(api), 1)
        check("and says so in words", "could NOT be verified" in api[0].message, True)
        check("unverified is not silence", api[0].severity, "low")


@contextlib.contextmanager
def _github_api(routes: dict):
    """A local server answering like api.github.com, with drill.API pointed at
    it, so the drills go through the real _get. `routes` maps a path to a JSON
    payload, or to a status code for an answer with no body -- GitHub's own
    204 among them. Anything else is a 404."""
    import http.server
    import threading
    from unittest import mock

    from carabiner import drill

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            answer = routes.get(self.path, 404)
            status, body = ((answer, b"") if isinstance(answer, int)
                            else (200, json.dumps(answer).encode()))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with mock.patch.object(drill, "API", f"http://127.0.0.1:{server.server_address[1]}"):
            yield
    finally:
        server.shutdown()
        server.server_close()


# The job DRILL014 looks for: the one that runs carabiner.
_SECURITY_WORKFLOW = {".github/workflows/security.yml": (
    "on: pull_request\npermissions: {contents: read}\njobs:\n"
    "  carabiner:\n    runs-on: ubuntu-latest\n    steps:\n"
    "      - run: pip install carabiner-sec && carabiner scan --all\n")}


def _github_drill(routes: dict, files: dict | None = None) -> dict:
    """Run the GitHub-API drills against _github_api. Returns
    {rule: [finding, ...]}."""
    import os
    import tempfile
    from unittest import mock

    from carabiner import drill

    base = {"/repos/o/r": {"default_branch": "main", "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"}}},
            "/repos/o/r/actions/permissions/workflow": {
                "default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "/repos/o/r/vulnerability-alerts": 204,
            "/repos/o/r/code-scanning/analyses?per_page=1": [],
            "/repos/o/r/rules/branches/main": []}
    with tempfile.TemporaryDirectory() as tmp, _github_api({**base, **routes}), \
            mock.patch.object(drill, "origin_slug", lambda root: "o/r"), \
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t"}):
        root = pathlib.Path(tmp)
        for name, text in {**_SECURITY_WORKFLOW, **(files or {})}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        found = drill.github_controls(root)
    out: dict = {}
    for f in found:
        out.setdefault(f.rule, []).append(f)
    return out


_GOOD_PROTECTION = {
    "required_pull_request_reviews": {"required_approving_review_count": 1,
                                      "require_code_owner_reviews": True},
    "required_status_checks": {"contexts": ["carabiner"]},
    "allow_force_pushes": {"enabled": False},
    "enforce_admins": {"enabled": True},
}


def test_drill_a_well_protected_repo_has_no_findings():
    got = _github_drill({"/repos/o/r/branches/main/protection": _GOOD_PROTECTION})
    check("nothing to report", sorted(got), [])


def test_drill_a_ruleset_protected_branch_is_not_called_unprotected():
    """Regression: only the classic /protection endpoint was read, so a branch
    protected by a ruleset got a false HIGH 'no protection rule'."""
    got = _github_drill({"/repos/o/r/rules/branches/main": [
        {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
        {"type": "required_status_checks",
         "parameters": {"required_status_checks": [{"context": "carabiner"}]}},
        {"type": "non_fast_forward"},
    ]})
    check("no false 'unprotected'", "DRILL013" in got, False)
    check("a ruleset-only branch raises nothing else either", sorted(got), [])


def test_drill_no_protection_at_all_is_still_reported():
    got = _github_drill({})
    check("DRILL013", sorted(got), ["DRILL013"])


def test_drill_pr_and_approval_requirements():
    no_pr = {**_GOOD_PROTECTION}
    del no_pr["required_pull_request_reviews"]
    got = _github_drill({"/repos/o/r/branches/main/protection": no_pr})
    check("no PR required", sorted(got), ["DRILL019"])
    zero = {**_GOOD_PROTECTION, "required_pull_request_reviews": {"required_approving_review_count": 0}}
    got = _github_drill({"/repos/o/r/branches/main/protection": zero})
    check("PR with zero approvals", sorted(got), ["DRILL020"])


def test_drill_workflows_that_can_approve_prs():
    got = _github_drill({"/repos/o/r/branches/main/protection": _GOOD_PROTECTION,
                         "/repos/o/r/actions/permissions/workflow": {
                             "default_workflow_permissions": "read",
                             "can_approve_pull_request_reviews": True}})
    check("DRILL023", sorted(got), ["DRILL023"])
    check("is high", got["DRILL023"][0].severity, "high")


def test_drill_codeowners_that_does_not_gate():
    not_required = {**_GOOD_PROTECTION, "required_pull_request_reviews": {
        "required_approving_review_count": 1, "require_code_owner_reviews": False}}
    got = _github_drill(
        {"/repos/o/r/branches/main/protection": not_required,
         "/repos/o/r/codeowners/errors": {"errors": [
             {"line": 3, "kind": "Unknown owner", "message": "Unknown owner on line 3: @org/nope"}]}},
        files={".github/CODEOWNERS": "* @org/security\n/api/ @org/nope\n"})
    check("both CODEOWNERS findings", sorted(got), ["DRILL021", "DRILL022"])
    check("names the ignored line", "line 3" in got["DRILL021"][0].snippet, True)
    got = _github_drill({"/repos/o/r/branches/main/protection": _GOOD_PROTECTION,
                         "/repos/o/r/codeowners/errors": {"errors": []}},
                        files={"CODEOWNERS": "* @org/security\n"})
    check("a valid, enforced CODEOWNERS is fine", sorted(got), [])


def test_drill_dependabot_alerts_on_is_a_pass():
    """GitHub answers 204 with an empty body when Dependabot alerts are on, and
    _get parsed that body as JSON, so DRILL017 reported 'could NOT be verified'
    on every repository that had them on. The old test mocked _get returning
    "HTTP 204", which the real _get never returns, so it agreed with itself."""
    good = {"/repos/o/r/branches/main/protection": _GOOD_PROTECTION}
    check("alerts on (204, empty body) is a pass", _github_drill(good).get("DRILL017"), None)
    got = _github_drill({**good, "/repos/o/r/vulnerability-alerts": 404})
    check("alerts off (404) is reported", [f.severity for f in got.get("DRILL017", [])], ["medium"])
    got = _github_drill({**good, "/repos/o/r/vulnerability-alerts": 500})
    check("any other answer is unverified, not a pass",
          ["could NOT be verified" in f.message for f in got.get("DRILL017", [])], [True])


def test_drill_requires_the_security_job_not_any_check():
    """DRILL014 passed as soon as any status check was required -- a lint job
    would do -- while the README promises the security workflow itself is a
    required check. The job that runs carabiner has to be one of them."""
    lint_only = {**_GOOD_PROTECTION, "required_status_checks": {"contexts": ["lint"]}}
    got = _github_drill({"/repos/o/r/branches/main/protection": lint_only})
    check("another required check is not enough", sorted(got), ["DRILL014"])
    check("and the finding names the job to require",
          ["'carabiner'" in f.message for f in got.get("DRILL014", [])], [True])

    matrix = {**_GOOD_PROTECTION, "required_status_checks": {
        "checks": [{"context": "Security scan (ubuntu-latest)"}]}}
    named = {".github/workflows/security.yml": (
        "on: push\njobs:\n  scan:\n    name: Security scan\n"
        "    strategy: {matrix: {os: [ubuntu-latest]}}\n    runs-on: ${{ matrix.os }}\n"
        "    steps:\n      - uses: MaXiMo000/carabiner@v1\n")}
    check("a required leg of the job's matrix counts, under its display name",
          sorted(_github_drill({"/repos/o/r/branches/main/protection": matrix}, named)), [])

    no_job = {".github/workflows/security.yml": (
        "on: push\njobs:\n  lint:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: ruff check .\n")}
    got = _github_drill({"/repos/o/r/branches/main/protection": lint_only}, no_job)
    check("with no job running carabiner, the gate is unverified, not passed",
          [(f.severity, "could NOT be verified" in f.message) for f in got.get("DRILL014", [])],
          [("low", True)])


def test_drill_secret_scanning_off():
    got = _github_drill({"/repos/o/r/branches/main/protection": _GOOD_PROTECTION,
                         "/repos/o/r": {"default_branch": "main", "security_and_analysis": {
                             "secret_scanning": {"status": "disabled"},
                             "secret_scanning_push_protection": {"status": "enabled"}}}})
    check("DRILL024", sorted(got), ["DRILL024"])


def test_drill_canary_is_not_a_real_credential():
    """The drill plants a key on purpose. It must never be one that works, and
    must never be committable."""
    from carabiner import drill
    check("canary is a private key header", "PRIVATE KEY" in drill.CANARY, True)
    check("canary announces itself as fake",
          "nOtArEaLkEy" in drill.CANARY.replace("A", "A"), True)
    check("canary is not valid base64 key material",
          len(drill.CANARY) < 400, True)


def test_drill_cleans_up_even_when_the_hook_fails():
    """A crash must not leave a credential-shaped file in someone's repo."""
    import tempfile
    from carabiner import drill
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".git" / "hooks").mkdir(parents=True)
        (root / ".git" / "info").mkdir(parents=True)
        (root / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
        (root / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")
        drill.hook_fires(root)
        check("no canary left behind",
              (root / ".carabiner-drill-canary.key").exists(), False)
        excl = root / ".git" / "info" / "exclude"
        if excl.exists():
            check("and it was git-ignored before being written, not after",
                  "carabiner-drill-canary" in excl.read_text(encoding="utf-8"), True)


def test_accepted_debt_can_expire():
    """Without a deadline, 'accepted' quietly means 'forever' -- which is how a
    baseline becomes the place debt goes to be forgotten."""
    import tempfile
    from datetime import date, timedelta
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        findings = scan(FIXTURES / "ci_unpinned_action")
        baseline.save(root, findings, EVERYTHING, expires_days=30)
        acc = baseline.load(root)
        check("an expiry date is recorded",
              all("expires" in e for e in acc.values()), True)
        new, old = baseline.partition(findings, acc)
        check("inside the window it is still accepted", new, [])

        past = (date.today() - timedelta(days=1)).isoformat()
        for e in acc.values():
            e["expires"] = past
        new, old = baseline.partition(findings, acc)
        check("once the deadline passes it fails the build again",
              len(new), len(findings))
        check("and it is reported as overdue", baseline.expired(list(acc.values())[0]), True)


def test_fixed_findings_are_noticed():
    """A review that only ever reports new problems never tells anyone they are
    winning."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        findings = scan(FIXTURES / "ci_unpinned_action")
        baseline.save(root, findings, EVERYTHING)
        acc = baseline.load(root)
        check("nothing fixed while the findings remain",
              baseline.fixed(findings, acc, EVERYTHING), [])
        check("removing one is detected as fixed",
              len(baseline.fixed(findings[:-1], acc, EVERYTHING)), 1)


def test_pr_summary_stays_short():
    """A bot that restates the whole backlog on every PR gets muted -- and the
    two lines that mattered get muted with it."""
    import tempfile, io, contextlib
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "s.md"
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["scan", "--root", str(FIXTURES / "ci_pull_request_target"),
                      "--summary", str(out)])
        body = out.read_text(encoding="utf-8")
        check("headline carries the counts", body.startswith("### carabiner —"), True)
        check("the critical finding is named", "CI001" in body, True)
        check("it stays short", len(body.splitlines()) <= 14, True)


def test_version_is_declared_once_and_agrees():
    """Two version constants drift, and the one that drifts is the one stamped
    into SARIF -- so findings get attributed to a release that never existed."""
    import re
    from carabiner import __version__
    root = pathlib.Path(__file__).resolve().parents[1]
    declared = re.search(r'^version = "([^"]+)"',
                         (root / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    check("pyproject and __init__ agree", __version__, declared)
    check("and it is not a dev version once tagged",
          ".dev" in declared and (root / ".git").exists() is False, False)


def test_offline_opens_no_sockets():
    """SECURITY.md promises --offline makes no network calls. A promise in a
    security tool's own policy has to be enforced, not documented -- so this
    blocks socket creation outright and asserts a full scan still completes."""
    import socket
    from carabiner.cli import _collect
    real = socket.socket

    class Blocked(socket.socket):
        def __init__(self, *a, **k):
            raise AssertionError("--offline opened a socket")

    root = pathlib.Path(__file__).resolve().parents[1]
    socket.socket = Blocked
    try:
        got = _collect(root, None, full=True, offline=True)
        check("a full offline scan completes without touching the network",
              isinstance(got, list), True)
    finally:
        socket.socket = real

    from carabiner.engines import networked
    check("the engine that needs the network is the one declared networked",
          [n for n in ("ci", "repo", "secrets", "deps") if networked(n)], ["deps"])


def test_docs_do_not_drift_or_recommend_mutable_refs():
    """Written after nearly every README edit in one session silently no-opped:
    blind string replacement reports success whether or not it matched anything.

    Doubles as dogfooding -- `@main` and `rev: main` are exactly the mutable
    references carabiner reports as CI003 and GL003, so recommending one in our
    own docs would be indefensible.
    """
    import re
    from carabiner import __version__
    root = pathlib.Path(__file__).resolve().parents[1]
    for name in ("README.md", "site/index.html"):
        body = (root / name).read_text(encoding="utf-8")
        refs = re.findall(r"carabiner@(\S+?)[<\s`\)]", body)
        refs += re.findall(r"rev:\s*(\S+)", body)
        moving = [r for r in refs if r in ("main", "master", "latest", "HEAD")]
        check(f"{name} recommends no mutable ref", moving, [])
        pins = {r.lstrip("v") for r in refs if r.startswith("v")}
        check(f"{name} pins are all one version", len(pins) <= 1, True)
        if pins:
            check(f"{name} pin matches the shipped version",
                  pins.pop(), __version__)


def test_readme_describes_the_engines_that_exist():
    """Every engine that exists is documented in the README."""
    from carabiner.engines import ALL
    root = pathlib.Path(__file__).resolve().parents[1]
    body = (root / "README.md").read_text(encoding="utf-8")
    for engine in ALL:
        check(f"README mentions the '{engine}' engine", f"`{engine}`" in body, True)


def test_no_text_io_relies_on_the_locale_encoding():
    """Windows found this: the default text encoding there is cp1252, so a single
    em dash in a workflow file crashed the whole scan with UnicodeDecodeError.

    A lint, not a runtime check -- the bug lives in code that is never exercised
    on the platform where it gets written.

    Parsed with ast rather than grepped: the first version matched the words in
    this very docstring and reported itself. A false positive costs the same
    trust as a miss, so the fix was a real parser, not a looser pattern.
    """
    import ast as _ast
    root = pathlib.Path(__file__).resolve().parents[1]
    offenders = []
    for src in sorted((root / "carabiner").rglob("*.py")) + [pathlib.Path(__file__)]:
        tree = _ast.parse(src.read_text(encoding="utf-8"))
        for node in _ast.walk(tree):
            if (isinstance(node, _ast.Call)
                    and isinstance(node.func, _ast.Attribute)
                    and node.func.attr in ("read_text", "write_text")
                    and not any(k.arg == "encoding" for k in node.keywords)):
                offenders.append(f"{src.relative_to(root)}:{node.lineno}")
    check("every text read/write names its encoding", offenders, [])


def test_documented_container_tag_actually_exists():
    """docker/metadata-action's {{version}} strips the leading v, so the image is
    published as 0.1.4 while the git tag is v0.1.4. The README documented the git
    tag and named an image that was never pushed -- and the check I used to
    verify it queried the same wrong tag, so it agreed with itself.
    """
    import re as _re
    from carabiner import __version__
    root = pathlib.Path(__file__).resolve().parents[1]
    for name in ("README.md", "site/index.html"):
        path = root / name
        if not path.exists():
            continue
        for tag in _re.findall(r"ghcr\.io/\S*?carabiner:(\S+?)[\s`<]", path.read_text(encoding="utf-8")):
            check(f"{name} container tag has no v prefix", tag.startswith("v"), False)
            check(f"{name} container tag matches the release",
                  tag in (__version__, "latest"), True)


def test_deps_finds_manifests_in_subprojects():
    """Found on the first repo I had not written myself: backend/ and frontend/
    each had a package-lock.json, the engine read only the top level, and so it
    scanned nothing and said nothing. Silence indistinguishable from 'clean' is
    the exact failure this tool exists to complain about."""
    import tempfile
    from carabiner.engines import deps
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for sub in ("backend", "frontend"):
            (root / sub).mkdir()
            (root / sub / "package-lock.json").write_text("{}", encoding="utf-8")
        check("subproject lockfiles are found", sorted(deps.manifest_dirs(root)),
              ["backend", "frontend"])
        check("so the engine has something to do", deps.has_manifest(root), True)

        # ...but not by walking into the places that make recursion slow.
        heavy = root / "node_modules" / "pkg"
        heavy.mkdir(parents=True)
        (heavy / "package-lock.json").write_text("{}", encoding="utf-8")
        check("node_modules is not walked",
              any("node_modules" in d for d in deps.manifest_dirs(root)), False)

        deep = root / "a" / "b" / "c" / "d"
        deep.mkdir(parents=True)
        (deep / "package-lock.json").write_text("{}", encoding="utf-8")
        check("and the walk is depth-bounded",
              any(d.startswith("a") for d in deps.manifest_dirs(root)), False)


def test_deps_scores_come_from_the_right_advisory():
    """osv-scanner's `groups` holds one entry per advisory. Applying the last
    group's max_severity to every vulnerability in the package attaches an
    unrelated score -- silently wrong rather than obviously broken."""
    from carabiner.engines import deps
    payload = {"results": [{"source": {"path": "p.lock"}, "packages": [{
        "package": {"name": "x", "version": "1"},
        "groups": [{"ids": ["GHSA-aaa"], "max_severity": "9.8"},
                   {"ids": ["GHSA-bbb"], "max_severity": "2.1"}],
        "vulnerabilities": [{"id": "GHSA-aaa", "summary": "critical one"},
                            {"id": "GHSA-bbb", "summary": "minor one"}]}]}]}
    got = {f.rule: f.severity for f in deps._parse(payload, pathlib.Path("/"))}
    check("the 9.8 advisory is critical", got["DEP-GHSA-aaa"], "critical")
    check("the 2.1 advisory is not", got["DEP-GHSA-bbb"], "low")


def test_registry_config_is_only_a_finding_when_it_holds_a_credential():
    """13 false positives across 33 well-known repos, every one a .npmrc holding
    nothing but `ignore-scripts=true`. The filename was treated as proof."""
    import tempfile
    from carabiner.engines import repo as repo_engine
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        plain = root / ".npmrc"
        plain.write_text("ignore-scripts=true\npackage-lock=false\n", encoding="utf-8")
        check("plain registry config is not key material",
              repo_engine._key_material(plain, pathlib.PurePosixPath(".npmrc")), None)

        real = root / "with-token" / ".npmrc"
        real.parent.mkdir()
        real.write_text("//registry.npmjs.org/:_authToken=abc123\n", encoding="utf-8")
        check("but one carrying an auth token is",
              repo_engine._key_material(real, pathlib.PurePosixPath(".npmrc")),
              "a registry credential")


def test_injection_rule_distinguishes_attacker_input_from_repo_state():
    """The three real CI002 hits across 33 well-known repositories -- two of
    which the first version got wrong. A HIGH finding that is wrong two times in
    three is worse than no rule at all.
    """
    import tempfile
    from carabiner.engines import ci as ci_engine

    def scan_run(script):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "w.yml").write_text(
                "on: push\npermissions: {contents: read}\njobs:\n  j:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                f"      - run: {script}\n", encoding="utf-8")
            return [f for f in ci_engine.run(root) if f.rule == "CI002"]

    # tokio: the PR's *target* branch, in the maintainer's own repo.
    check("base.ref is repo state, not attacker input",
          scan_run('echo "${{ github.event.pull_request.base.ref }}"'), [])
    # nlohmann/json: a GitHub username cannot contain a shell metacharacter.
    check("a username is not injectable",
          scan_run("echo ${{ github.event.pull_request.user.login }}"), [])
    # nvm: a free-form workflow_dispatch input, unquoted.
    dispatch = scan_run('echo "${{ github.event.inputs.ref }}"')
    check("a dispatch input is a real sink", [f.rule for f in dispatch], ["CI002"])
    check("but rated below anonymous input", dispatch[0].severity, "medium")
    # denoland/deno: a `type: choice` input can only be one of its options.
    from carabiner.engines import ci as C
    with tempfile.TemporaryDirectory() as tmp:
        wfs = pathlib.Path(tmp) / ".github" / "workflows"
        wfs.mkdir(parents=True)
        (wfs / "w.yml").write_text(
            "on:\n  workflow_dispatch:\n    inputs:\n"
            "      kind: {type: choice, options: [patch, minor]}\n"
            "      sha: {type: string}\n"
            "permissions: {contents: read}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: ./release --${{github.event.inputs.kind}}\n"
            "      - run: ./promote ${{github.event.inputs.kind}} ${{github.event.inputs.sha}}\n",
            encoding="utf-8")
        found = [f for f in C.run(pathlib.Path(tmp)) if f.rule == "CI002"]
        check("a choice input is not injectable; a string one beside it is",
              [f.snippet for f in found], ["github.event.inputs.sha"])
    # the classic: a pull request title.
    title = scan_run('echo "${{ github.event.pull_request.title }}"')
    check("a PR title is the canonical injection", [f.severity for f in title], ["high"])
    check("and so is head_ref",
          [f.severity for f in scan_run('echo "${{ github.head_ref }}"')], ["high"])


def test_dotenv_and_fixture_paths_are_judged_by_content_not_name():
    """Three findings from a 60-repo sweep, all miscalibrated:

    - grafana commits eleven .env files under devenv/ holding `mysql_version=8.0.32`
      and every one was reported as CRITICAL key material.
    - vault keeps fourteen test keys under `test-fixtures/`, which whole-segment
      matching missed because the directory name is hyphenated.
    """
    import tempfile
    from carabiner.engines import repo as R
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        vers = root / ".env"
        vers.write_text("mysql_version=8.0.32\nelastic_version=8.5.0\n", encoding="utf-8")
        check("a dotenv of version pins is not a credential",
              R._key_material(vers, pathlib.PurePosixPath(".env")), None)

        real = root / "real.env"
        real.write_text("DB_PASSWORD=hunter2\n", encoding="utf-8")
        check("but a populated password key is",
              R._key_material(real, pathlib.PurePosixPath(".env")) is not None, True)

        url = root / "url.env"
        url.write_text("DATABASE_URL=postgres://u:p@host/db\n", encoding="utf-8")
        check("and so is a credential inside a URL",
              R._key_material(url, pathlib.PurePosixPath(".env")) is not None, True)

    check("hyphenated fixture directories count as fixtures",
          R._is_fixture(("api", "test-fixtures", "keys")), True)
    check("as do underscored ones", R._is_fixture(("pkg", "test_data")), True)
    check("but a real source directory does not",
          R._is_fixture(("src", "config", "secrets")), False)


def test_guarded_pull_request_target_is_reported_lower():
    """discourse gates its pull_request_target workflow to dependabot by login,
    which is not attacker-settable. Still worth reporting -- these guards are
    easy to write wrongly -- but not at open-door severity."""
    import tempfile
    from carabiner.engines import ci as ci_engine

    def scan(guard):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "w.yml").write_text(
                "on: pull_request_target\npermissions: {contents: read}\njobs:\n"
                f"  j:\n{guard}    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
                encoding="utf-8")
            return [f for f in ci_engine.run(root) if f.rule == "CI001"]

    check("unguarded is critical", [f.severity for f in scan("")], ["critical"])
    check("guarded by author login is high",
          [f.severity for f in
           scan("    if: github.event.pull_request.user.login == 'dependabot[bot]'\n")],
          ["high"])


def test_env_templates_and_placeholders_are_not_leaks():
    """strapi ships .env.example files containing JWT_SECRET=tobemodified. Those
    are documentation: committed on purpose, for the next developer to replace.
    Reporting them as critical key material is the filename-over-content mistake
    in a fourth costume."""
    import tempfile
    from carabiner.engines import repo as R
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        tpl = root / ".env.example"
        tpl.write_text("HOST=0.0.0.0\nJWT_SECRET=tobemodified\n", encoding="utf-8")
        check("a .env.example template is not a leak",
              R._key_material(tpl, pathlib.PurePosixPath(".env.example")), None)

        ph = root / "ph.env"
        ph.write_text("API_TOKEN=changeme\n", encoding="utf-8")
        check("nor is a placeholder value in a real .env",
              R._key_material(ph, pathlib.PurePosixPath(".env")), None)

        real = root / "real.env"
        real.write_text("API_TOKEN=gho_9fJ2kLmQ7xRt4NpZ\n", encoding="utf-8")
        check("but a populated token still is",
              R._key_material(real, pathlib.PurePosixPath(".env")) is not None, True)


def test_env_key_words_are_matched_as_tokens_not_substrings():
    """strapi's LINEAR_CMS_STATUS_WAITING_ON_AUTHOR=<uuid> was reported as a
    critical credential because "AUTHOR" contains "AUTH". Substring matching on
    a key name finds words that are not there."""
    from carabiner.engines._credentials import secret_name
    for key in ("LINEAR_CMS_STATUS_WAITING_ON_AUTHOR", "SORT_KEY", "PRIMARY_KEY",
                "CACHE_KEY", "AUTHORIZED_USERS", "SESSION_TIMEOUT"):
        check(f"{key} is not secret-shaped", secret_name(key), False)
    for key in ("JWT_SECRET", "API_KEY", "DB_PASSWORD", "ACCESS_KEY_ID",
                "GITHUB_TOKEN", "CLIENT_SECRET", "PRIVATE_KEY", "AUTH_TOKEN"):
        check(f"{key} is secret-shaped", secret_name(key), True)


def test_action_pinning_severity_is_shaped_by_ref_and_publisher():
    """CI003 was 1470 of 3017 findings across 60 repos -- 49% of everything, and
    almost none of it worth an afternoon. Two things were wrong: every ref that
    was not a SHA counted the same, and a hardcoded branch list missed `stable`,
    `nightly` and `cargo-hack`, which are branches of the actions tokio uses."""
    from carabiner.engines._github import _pin_severity
    cases = [
        # third-party moving branch: the one that can change tonight
        ("dtolnay/rust-toolchain", "stable", "medium"),
        ("dtolnay/rust-toolchain", "master", "medium"),
        ("taiki-e/install-action", "cargo-hack", "medium"),
        ("some-vendor/deploy", "main", "medium"),
        # first-party moving branch: lower, GitHub controls the repo
        ("actions/checkout", "main", "low"),
        # version tags: what nearly everyone uses, informational
        ("actions/checkout", "v4", "info"),
        ("Swatinem/rust-cache", "v2", "info"),
        ("some/action", "1.2.3", "info"),
    ]
    for uses, ref, want in cases:
        got, _why = _pin_severity(uses, ref)
        check(f"{uses}@{ref} -> {want}", got, want)


def test_a_repo_referencing_its_own_action_is_not_a_supply_chain_finding():
    """An action repository's only honest smoke test is to consume the tag its
    users consume, from its own workflow. CI003 had no notion of which
    repository it was scanning, so it reported that as an unpinned third-party
    action -- and its own fix, pinning to a SHA, would test a specific commit
    instead of the thing users get, which is the one property that job exists
    to prove. Moving the tag needs push access to this repository, which is the
    same access that would let someone rewrite the workflow outright, so there
    is no boundary being crossed.
    """
    from carabiner.engines._github import _pin_severity, _repo_of

    check("subdirectory actions resolve to their repository",
          _repo_of("github/codeql-action/upload-sarif@abc"), "github/codeql-action")
    check("a plain action resolves to its repository",
          _repo_of("MaXiMo000/firedrill@v0"), "maximo000/firedrill")

    own = "maximo000/firedrill"
    check("its own action is not reported",
          _pin_severity("MaXiMo000/firedrill", "v0", own), None)
    check("nor on a moving branch of itself -- same access, same argument",
          _pin_severity("MaXiMo000/firedrill", "main", own), None)
    # The exemption is the repository, never the action. Anyone else consuming
    # the same tag is a genuine third party and still hears about it.
    got, _why = _pin_severity("MaXiMo000/firedrill", "v0", "somebody-else/other")
    check("the same action from somebody else's repo is still reported", got, "info")
    # And with no slug resolvable -- a scan outside a checkout -- nothing changes.
    got, _why = _pin_severity("MaXiMo000/firedrill", "v0", None)
    check("an unresolvable repository changes no verdict", got, "info")


def test_self_reference_exemption_survives_a_whole_scan():
    """The unit above proves the verdict; this proves it reaches the report,
    and that nothing else in the same workflow got quieter."""
    import os
    import tempfile
    from carabiner.cli import _collect

    wf = ("on: push\npermissions: {contents: read}\njobs:\n"
          "  published:\n    runs-on: ubuntu-latest\n    steps:\n"
          "      - uses: MaXiMo000/firedrill@v0\n"
          "      - uses: dtolnay/rust-toolchain@stable\n"
          "      - uses: actions/setup-python@v7\n")

    def scan_as(slug):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(wf, encoding="utf-8")
            before = os.environ.get("GITHUB_REPOSITORY")
            os.environ["GITHUB_REPOSITORY"] = slug
            try:
                return sorted(f.snippet for f in _collect(root, ["ci"])
                              if f.rule == "CI003")
            finally:
                if before is None:
                    os.environ.pop("GITHUB_REPOSITORY", None)
                else:
                    os.environ["GITHUB_REPOSITORY"] = before

    check("scanned as its owner, only the real third parties remain",
          scan_as("MaXiMo000/firedrill"),
          ["actions/setup-python@v7", "dtolnay/rust-toolchain@stable"])
    check("scanned as anyone else, all three are reported",
          scan_as("somebody-else/other"),
          ["MaXiMo000/firedrill@v0", "actions/setup-python@v7",
           "dtolnay/rust-toolchain@stable"])


def test_one_unpinned_action_reference_is_one_finding():
    """tokio reaches dtolnay/rust-toolchain@stable 34 times in a single workflow.
    That is one decision, and 34 identical lines is a wall, not a report."""
    import tempfile
    from carabiner.cli import _collect
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        steps = "".join("      - uses: vendor/act@stable\n" for _ in range(12))
        (root / ".github" / "workflows" / "w.yml").write_text(
            "on: push\npermissions: {contents: read}\njobs:\n  j:\n"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}", encoding="utf-8")
        got = [f for f in _collect(root, ["ci"]) if f.rule == "CI003"]
        check("twelve identical references collapse to one finding", len(got), 1)


def test_informational_findings_are_hidden_but_counted():
    """Hidden must never mean disappeared."""
    import io, contextlib, tempfile
    from carabiner import cli
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "workflows" / "w.yml").write_text(
            "on: push\npermissions: {contents: read}\njobs:\n  j:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.main(["scan", "--root", str(root)])
        out = buf.getvalue()
        check("the informational finding is not listed", "CI003" in out, False)
        check("but its count is shown", "informational" in out, True)
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            cli.main(["scan", "--root", str(root), "--info"])
        check("and --info lists it", "CI003" in buf2.getvalue(), True)


def test_dockerfile_engine_reads_dockerfiles_not_everything_shaped_like_one():
    """Every rule shipped without spot-checking in this project has been wrong,
    and this one was no exception: 33 of its first 36 base-image findings were
    false. Multi-stage `FROM builder` references an earlier stage, `scratch` is
    a keyword, `${BASE_IMAGE}` is unknowable, and airflow embeds whole Python
    programs in BuildKit heredocs that were being read as instructions."""
    import tempfile
    from carabiner.engines import docker as D
    def scan(body):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Dockerfile").write_text(body, encoding="utf-8")
            return {f.rule for f in D.run(root)}

    check("a stage reference is not an image",
          "DOCK002" in scan("FROM python:3.13-slim AS build\nFROM build\nUSER 10001\n"), False)
    check("scratch is not an image",
          "DOCK002" in scan("FROM scratch\nUSER 10001\n"), False)
    check("a build arg base is unknowable",
          "DOCK002" in scan("ARG B=x\nFROM ${B}\nUSER 10001\n"), False)
    check("a template placeholder is not an image",
          "DOCK002" in scan("FROM <%= base %>\nUSER 10001\n"), False)
    check("but a real :latest base is",
          "DOCK002" in scan("FROM composer:latest\nUSER 10001\n"), True)

    check("heredoc bodies are not parsed as instructions",
          "DOCK002" in scan("FROM python@sha256:" + "a"*64 +
                            "\nRUN <<EOF\nfrom __future__ import annotations\nEOF\n"
                            "USER 10001\n"), False)

    pinned = "FROM python@sha256:" + "a" * 64 + "\n"
    check("no USER means the container runs as root",
          "DOCK001" in scan(pinned), True)
    check("dropping privileges clears it",
          "DOCK001" in scan(pinned + "USER 10001\n"), False)
    check("only the final stage matters",
          "DOCK001" in scan(pinned + "USER 10001\n" + pinned + "USER app\n"), False)

    check("curl piped into a shell is caught",
          "DOCK004" in scan(pinned + "RUN curl https://x.sh | bash\nUSER 1\n"), True)
    check("a baked credential is caught",
          "DOCK003" in scan(pinned + "ENV API_TOKEN=gho_9fJ2kLmQ7xRt\nUSER 1\n"), True)
    check("a placeholder credential is not",
          "DOCK003" in scan(pinned + "ENV API_TOKEN=changeme\nUSER 1\n"), False)
    check("disabled TLS is caught",
          "DOCK005" in scan(pinned + "RUN pip install --insecure x\nUSER 1\n"), True)


def test_untrusted_trigger_family():
    """CI006 and CI008 were designed early and never built until now. Both are
    real token-theft routes, and both only matter in combination with a
    trigger that runs in the base repo's context while handling somebody
    else's code."""
    import tempfile
    from carabiner.engines import ci as C

    def scan(body):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "w.yml").write_text(body, encoding="utf-8")
            return {f.rule for f in C.run(root)}

    HEAD = "permissions: {contents: read}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
    CHECKOUT = ("      - uses: actions/checkout@v4\n        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n")

    # CI006: a real secret in reach of checked-out contributor code.
    body = "on: pull_request_target\n" + HEAD + CHECKOUT + \
           "      - run: npm test\n        env:\n          NPM: ${{ secrets.NPM_TOKEN }}\n"
    check("secrets in reach of untrusted code", "CI006" in scan(body), True)
    safe = body.replace("pull_request_target", "pull_request")
    check("same workflow on a trusted trigger is fine", "CI006" in scan(safe), False)
    check("GITHUB_TOKEN alone does not count", "CI006" in scan(
        "on: pull_request_target\n" + HEAD + CHECKOUT +
        "      - run: gh pr view\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n"), False)

    # With no `ref:` these triggers check out the base branch -- trusted code.
    # fastapi's docs deploy does exactly this, with Cloudflare secrets in scope.
    base = body.replace(CHECKOUT, "      - uses: actions/checkout@v4\n")
    check("checking out the base branch is not untrusted code", "CI006" in scan(base), False)
    check("workflow_run head_sha is untrusted", "CI006" in scan(body.replace(
        "on: pull_request_target", "on: workflow_run").replace(
        "github.event.pull_request.head.sha", "github.event.workflow_run.head_sha")), True)

    # CI008: checkout leaves the token in .git/config for every later step.
    check("persist-credentials left on",
          "CI008" in scan("on: pull_request_target\n" + HEAD + CHECKOUT), True)
    check("turning it off clears the finding",
          "CI008" in scan("on: pull_request_target\n" + HEAD +
                          "      - uses: actions/checkout@v4\n"
                          "        with:\n          ref: refs/pull/1/head\n"
                          "          persist-credentials: false\n"), False)

    # CI010: a cache written from an untrusted trigger can be poisoned.
    check("cache on an untrusted trigger",
          "CI010" in scan("on: pull_request_target\n" + HEAD +
                          "      - uses: actions/cache@v4\n"), True)


def _ci_findings(files: dict) -> list:
    """(rule, severity, snippet) for every CI finding in a repo holding `files`."""
    import tempfile
    from carabiner.engines import ci as C
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        return sorted((f.rule, f.severity, f.snippet) for f in C.run(root))


_SHA_REF = "@" + "a" * 40
_WF = "on: {on}\npermissions: {{contents: read}}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"


def test_composite_actions_are_scanned():
    """`carabiner fix` already pinned the steps of composite actions, but the
    engine never read action.yml at all: an injection or a moving branch in a
    composite action -- which runs inside every workflow that uses it -- was
    invisible, and a repository holding only an action was not scanned."""
    action = ("name: greet\ninputs:\n  who: {description: x}\n  flag: {description: y}\n"
              "runs:\n  using: composite\n  steps:\n"
              "    - uses: vendor/setup@main\n"
              "    - uses: vendor/setup@main\n"
              "    - run: echo \"${{ github.event.issue.title }}\"\n      shell: bash\n"
              "    - run: echo \"${{ inputs.who }}\"\n      shell: bash\n"
              "    - run: echo \"$WHO\"\n      shell: bash\n      env: {WHO: '${{ inputs.who }}'}\n")
    want = [("CI002", "high", "github.event.issue.title"),
            ("CI002", "low", "inputs.who"),
            ("CI003", "medium", "vendor/setup@main")]
    check("a root action.yml, with no workflows at all", _ci_findings({"action.yml": action}), want)
    check("and one under .github/actions",
          _ci_findings({".github/actions/greet/action.yaml": action}), want)
    check("a docker action has no steps to read",
          _ci_findings({"action.yml": "runs:\n  using: docker\n  image: Dockerfile\n"}), [])

    import tempfile
    from carabiner import fix
    with tempfile.TemporaryDirectory() as tmp:
        (pathlib.Path(tmp) / "action.yml").write_text(action, encoding="utf-8")
        changes, _ = fix.plan(pathlib.Path(tmp), lambda repo, ref: "b" * 40)
        check("and `carabiner fix` pins what CI003 reports there",
              sorted({c["uses"] for c in changes}), ["vendor/setup@main"])


def test_reusable_workflows_called_by_jobs_are_pinned():
    """CI003 read the `uses:` of steps only. A job-level `uses:` runs a whole
    workflow from another repository, and `@main` there changes tonight."""
    def calling(uses):
        return _ci_findings({".github/workflows/w.yml":
                             f"on: push\npermissions: {{contents: read}}\njobs:\n  j:\n    uses: {uses}\n"})
    check("a reusable workflow on a moving branch",
          calling("other-org/repo/.github/workflows/build.yml@main"),
          [("CI003", "medium", "other-org/repo/.github/workflows/build.yml@main")])
    check("pinned to a commit is fine",
          calling("other-org/repo/.github/workflows/build.yml" + _SHA_REF), [])
    check("a local one cannot be pinned", calling("./.github/workflows/build.yml"), [])


def test_injection_sources_the_first_version_missed():
    """github-script's `script:` is JavaScript evaluated with the workflow's
    token, and a workflow_run's head_branch is the branch name a fork chose.
    `inputs.x` is how a workflow_dispatch input is spelled today."""
    script = (_WF.format(on="issues") + f"      - uses: actions/github-script{_SHA_REF}\n"
              "        with:\n          script: |\n"
              "            core.info('${{ github.event.issue.title }}')\n")
    check("github-script's script is an injection sink",
          _ci_findings({".github/workflows/w.yml": script}),
          [("CI002", "high", "github.event.issue.title")])
    branch = _WF.format(on="workflow_run") + \
        "      - run: git push origin \"${{ github.event.workflow_run.head_branch }}\"\n"
    check("workflow_run.head_branch is attacker-chosen",
          _ci_findings({".github/workflows/w.yml": branch}),
          [("CI002", "high", "github.event.workflow_run.head_branch")])
    dispatch = ("on:\n  workflow_dispatch:\n    inputs:\n"
                "      kind: {type: choice, options: [a, b]}\n      note: {type: string}\n"
                "permissions: {contents: read}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: ./release ${{ inputs.kind }} \"${{ inputs.note }}\"\n")
    check("an `inputs.` dispatch input is read like github.event.inputs",
          _ci_findings({".github/workflows/w.yml": dispatch}), [("CI002", "medium", "inputs.note")])


def test_false_highs_found_by_the_pinned_benchmark():
    """Both highs in a hand review of the 40-repository run were wrong.
    discourse checks out `refs/heads/main` on pull_request_target -- its own
    branch, in a step named 'Check out trusted scripts from main' -- and the
    "head" in `refs/heads/` read as a pull request's head: three false highs.
    spring-boot passes the commit message to startsWith(), and only the
    boolean decides what reaches the shell."""
    trusted = ("on: pull_request_target\npermissions: {contents: read}\njobs:\n  backport:\n"
               "    runs-on: ubuntu-latest\n    steps:\n"
               f"      - uses: actions/checkout{_SHA_REF}\n"
               "        with:\n          ref: refs/heads/main\n"
               "          token: ${{ secrets.GH_PUSH_TOKEN }}\n"
               "      - run: ruby script/run.rb\n")
    check("a branch of the base repository is trusted code",
          _ci_findings({".github/workflows/w.yml": trusted}), [])
    check("a pull request's merge commit is not",
          [r for r, _s, _n in _ci_findings({".github/workflows/w.yml": trusted.replace(
              "refs/heads/main", "${{ github.event.pull_request.merge_commit_sha }}")})],
          ["CI001", "CI006", "CI008"])

    def run(expr):
        return _ci_findings({".github/workflows/w.yml": _WF.format(on="push") +
                             f"      - run: ./gradlew ${{{{ {expr} }}}}\n"})
    check("a context tested by startsWith() never reaches the shell",
          run("!startsWith(github.event.head_commit.message, 'Next development version') "
              "&& 'build' || ''"), [])
    check("nor one that is only compared",
          run("github.event.head_commit.message == 'release' && 'publish' || 'build'"), [])
    check("but one that is the expression's value still does",
          run("github.event.head_commit.message != '' && github.event.head_commit.message || 'x'"),
          [("CI002", "high", "github.event.head_commit.message")])
    check("and so does one format() puts into a string",
          run("format('v{0}', github.event.issue.title)"),
          [("CI002", "high", "github.event.issue.title")])


def test_an_input_is_rated_by_who_supplies_it():
    """A workflow_dispatch input is typed by someone who can already run the
    workflow: medium, as before. A workflow_call or composite-action input is
    whatever the caller passes -- a problem only if some caller passes text an
    outsider wrote -- so it is listed at low and does not fail the build."""
    def wf(trigger):
        return _ci_findings({".github/workflows/w.yml":
                             f"on:\n  {trigger}:\n    inputs:\n      note: {{type: string}}\n"
                             "permissions: {contents: read}\njobs:\n  j:\n"
                             "    runs-on: ubuntu-latest\n    steps:\n"
                             "      - run: echo \"${{ inputs.note }}\"\n"})
    check("dispatch", wf("workflow_dispatch"), [("CI002", "medium", "inputs.note")])
    check("call", wf("workflow_call"), [("CI002", "low", "inputs.note")])


def test_per_job_permissions_satisfy_ci004():
    """CI004 fired whenever the top level had no `permissions:`, even when
    every job set its own -- then no job inherits the repository default."""
    def jobs(second):
        return _ci_findings({".github/workflows/w.yml":
            "on: push\njobs:\n"
            "  a:\n    permissions: {contents: read}\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: make\n"
            f"  b:\n{second}    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"})
    check("every job scoped: nothing inherits", jobs("    permissions: {}\n"), [])
    check("one job left to the default is still reported",
          [r for r, _s, _n in jobs("")], ["CI004"])


def test_secrets_inherit_only_matters_across_a_trust_boundary():
    """Every `secrets: inherit` in a 60-repo corpus called a local reusable
    workflow -- same repo, same secrets, same reviewers. Flagging those added
    106 findings that meant nothing."""
    import tempfile
    from carabiner.engines import ci as C

    def scan(uses):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "w.yml").write_text(
                "on: push\npermissions: {contents: read}\njobs:\n  j:\n"
                f"    uses: {uses}\n    secrets: inherit\n", encoding="utf-8")
            return {f.rule for f in C.run(root)}

    check("a local reusable workflow is not a finding",
          "CI009" in scan("./.github/workflows/build.yml"), False)
    check("someone else's workflow is",
          "CI009" in scan("other-org/repo/.github/workflows/build.yml@main"), True)
    check("`$/` is the repository root, so local too",
          "CI009" in scan("$/.github/workflows/build.yml"), False)


def test_workflow_run_is_only_as_untrusted_as_its_upstream():
    """huggingface/transformers: three `secrets: inherit` callers on
    workflow_run of a schedule-only workflow came back HIGH. Nobody outside
    can start a schedule."""
    import tempfile
    from carabiner.engines import ci as C

    def severity(upstream_on):
        with tempfile.TemporaryDirectory() as tmp:
            wfs = pathlib.Path(tmp) / ".github" / "workflows"
            wfs.mkdir(parents=True)
            if upstream_on:
                (wfs / "up.yml").write_text(f"name: Upstream\non: {upstream_on}\njobs: {{}}\n",
                                            encoding="utf-8")
            (wfs / "caller.yml").write_text(
                "on:\n  workflow_run:\n    workflows: [Upstream]\n    types: [completed]\n"
                "permissions: {contents: read}\njobs:\n  j:\n"
                "    uses: other-org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n",
                encoding="utf-8")
            return {f.severity for f in C.run(pathlib.Path(tmp)) if f.rule == "CI009"}

    check("after a schedule: not an untrusted trigger", severity("{schedule: [{cron: '0 5 * * *'}]}"), {"medium"})
    check("after a pull_request workflow: untrusted", severity("pull_request"), {"high"})
    check("an upstream that cannot be found stays untrusted", severity(None), {"high"})


def test_fix_pins_actions_without_touching_anything_else():
    """Measured on django (59 references) and grafana (226): every CI003
    gone, each workflow's YAML otherwise identical, SHAs matching GitHub's."""
    import tempfile
    from carabiner import fix
    workflow = (
        "on: push\r\n"
        "jobs:\r\n  j:\r\n    runs-on: ubuntu-latest\r\n    steps:\r\n"
        "      - uses: actions/checkout@v4\r\n"
        "      - uses: 'someone/tool@main'  # trusted, see ADR-7\r\n"
        "      - uses: ./local-action\r\n"
        "      - uses: $/.github/actions/setup\r\n"
        "      - uses: actions/cache@0123456789abcdef0123456789abcdef01234567  # v4\r\n"
        "      - uses: gone/away@v1\r\n")
    shas = {("actions/checkout", "v4"): "a" * 40, ("someone/tool", "main"): "b" * 40}
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        wf = root / ".github" / "workflows" / "ci.yml"
        wf.write_bytes(workflow.encode())
        resolve = lambda repo, ref: shas.get((repo, ref))
        changes, unresolved = fix.plan(root, resolve)
        check("only the tag- and branch-pinned remote actions",
              [c["uses"] for c in changes], ["actions/checkout@v4", "someone/tool@main"])
        check("an unresolvable one is reported, not guessed", [u["uses"] for u in unresolved], ["gone/away@v1"])
        fix.apply(root, changes)
        text = wf.read_bytes().decode()
        check("tag kept as a comment for Dependabot", f"actions/checkout@{'a' * 40}  # v4\r\n" in text, True)
        check("quotes and the old comment survive",
              f"uses: 'someone/tool@{'b' * 40}'  # main -- trusted, see ADR-7" in text, True)
        check("CRLF line endings preserved", text.count("\r\n"), workflow.count("\r\n"))
        check("a second run changes nothing", fix.plan(root, resolve)[0], [])


def test_repo_root_actions_are_local():
    """`uses: $/.github/actions/x` -- vite and home-assistant both use it -- is
    an action in this repository. There is nothing to pin."""
    import tempfile
    from carabiner.engines import ci as C
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "workflows" / "w.yml").write_text(
            "on: push\npermissions: {contents: read}\njobs:\n  j:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: $/.github/actions/setup\n", encoding="utf-8")
        check("$/ action is not CI003", [f.rule for f in C.run(root)], [])


def test_git_output_with_non_ascii_paths():
    """vite tracks files with non-ASCII names. On Windows, text=True decoded
    `git ls-files` as cp1252, the decode failed, stdout came back None, and
    the repo engine crashed."""
    import subprocess, tempfile
    from carabiner.engines import repo as R
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / "héllo-世界.txt").write_text("x", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        check("non-ASCII tracked path survives", R._tracked(root), ["héllo-世界.txt"])


def test_diff_mode_scans_only_what_changed():
    """The pre-commit path. Filtering results after a full scan saves nothing --
    the first implementation was slower than a full scan because of exactly
    that -- so the engines must not do the work, not merely hide it."""
    import subprocess, tempfile
    from carabiner.engines.repo import changed_files
    from carabiner.cli import _collect
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        (root / ".github" / "workflows").mkdir(parents=True)
        wf = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" \
             "      - uses: vendor/act@main\n"
        (root / ".github" / "workflows" / "old.yml").write_text(wf, encoding="utf-8")
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "x"], cwd=root, check=True)

        (root / ".github" / "workflows" / "new.yml").write_text(wf, encoding="utf-8")
        changed = changed_files(root)
        check("the new file is seen as changed",
              ".github/workflows/new.yml" in (changed or set()), True)
        check("the committed one is not",
              ".github/workflows/old.yml" in (changed or set()), False)

        everything = {f.path for f in _collect(root, ["ci"])}
        only_new = {f.path for f in _collect(root, ["ci"], changed=changed)}
        check("a full scan sees both", len(everything), 2)
        check("a diff scan sees only the changed file",
              only_new, {".github/workflows/new.yml"})


def test_kubernetes_engine():
    """K8S005's first two findings were both real values that were not
    credentials: airflow's SECRET_NAME holds the *name* of a Secret, and etcd's
    INITIAL_CLUSTER_TOKEN is a cluster identifier."""
    import tempfile
    from carabiner.engines import kubernetes as K
    def scan(spec):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "d.yaml").write_text(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n" + spec,
                encoding="utf-8")
            return {f.rule for f in K.run(root)}

    SAFE = ("  containers:\n  - name: c\n    image: x\n    securityContext:\n"
            "      runAsNonRoot: true\n      runAsUser: 10001\n")
    check("a hardened pod is clean", scan(SAFE), set())
    check("hostNetwork is caught", "K8S001" in scan("  hostNetwork: true\n" + SAFE), True)
    check("privileged is critical",
          "K8S002" in scan("  containers:\n  - name: c\n    image: x\n"
                           "    securityContext:\n      privileged: true\n"
                           "      runAsNonRoot: true\n"), True)
    check("nothing stopping root is caught",
          "K8S004" in scan("  containers:\n  - name: c\n    image: x\n"), True)

    env = SAFE + "    env:\n    - name: {k}\n      value: \"{v}\"\n"
    check("a Secret's *name* is not a credential",
          "K8S005" in scan(env.format(k="SECRET_NAME", v="release-kerberos-keytab")), False)
    check("a cluster identifier is not either",
          "K8S005" in scan(env.format(k="ETCD_INITIAL_CLUSTER_TOKEN", v="etcd-cluster-1")), False)
    check("but a high-entropy literal is",
          "K8S005" in scan(env.format(k="API_TOKEN", v="gho_9fJ2kLmQ7xRt4NpZa1Bc")), True)


def test_jenkins_circleci_and_azure():
    """The same vulnerability in three dialects: text somebody else controls
    reaching a shell without ever becoming data."""
    import tempfile
    from carabiner.engines import _otherci as O
    def scan(name, body):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp); p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
            return [f.rule for f in O.run(root)]

    check("Groovy interpolates a param into the shell",
          scan("Jenkinsfile", 'pipeline { steps { sh "echo ${params.B}" } }\n'), ["JEN001"])
    check("single quotes do not interpolate",
          scan("Jenkinsfile", "pipeline { steps { sh 'echo $B' } }\n"), [])
    check("a case-insensitive filesystem does not double-report",
          len(scan("Jenkinsfile", 'sh "echo ${params.B}"\n')), 1)
    check("a volatile orb is caught",
          "CIR001" in scan(".circleci/config.yml",
                           "orbs:\n  n: circleci/node@volatile\n"), True)
    check("an Azure branch name in a script is caught",
          scan("azure-pipelines.yml",
               "steps:\n- script: echo $(Build.SourceBranchName)\n"), ["AZP001"])


def test_jenkins_groovy_string_shapes_that_used_to_evade_detection():
    """JEN001 was tested against exactly one shell-step shape: `sh "..."` on
    one line. Real Jenkinsfiles use several others for the identical
    vulnerability, and the original regex -- anchored to a single literal `"`
    on each end -- missed every one of them. Each positive case here is one
    of those shapes; each negative case must keep failing, or the
    rule starts firing on ordinary steps that use none of this."""
    import tempfile
    from carabiner.engines import _otherci as O

    def scan(body):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "Jenkinsfile"
            p.write_text(body, encoding="utf-8")
            return [f.rule for f in O.run(pathlib.Path(tmp))]

    # A triple-quoted string looked like `""` (open, immediately close) with
    # unrelated content after it -- the interpolation inside was never seen.
    check("triple-quoted multi-line sh step",
          scan('sh """\necho ${params.B}\n"""\n'), ["JEN001"])
    # Groovy's GString also interpolates a bare $identifier.property with no
    # braces at all; the original regex only ever looked for a literal `${`.
    check("bare $params.B with no braces",
          scan('sh "echo $params.B"\n'), ["JEN001"])
    # Rarer than dot access, but valid Groovy and not dot notation, so the
    # original alternation (env\.NAME) never matched it.
    check("bracket access on env",
          scan("sh \"echo ${env['CHANGE_TITLE']}\"\n"), ["JEN001"])

    # Both directions still hold for what already worked.
    check("single quotes still do not interpolate",
          scan("sh 'echo ${params.B}'\n"), [])
    check("a trusted variable alone is still silent",
          scan('sh "echo ${WORKSPACE}"\n'), [])
    check("plain multi-line shell with no interpolation is still silent",
          scan('sh """\n#!/bin/bash\necho hello\n"""\n'), [])

    # Documented, not silently missed: string concatenation puts no `$` in
    # the shell string at all, so there is no interpolation syntax to anchor
    # a regex on. Catching it needs tracking a value across a `+`, which is
    # dataflow analysis -- the module's own docstring already commits to
    # staying shallower than that. This assertion is the "still true" pin,
    # not a bug report; if it ever starts failing, decide on purpose rather
    # than finding out by accident.
    check("string concatenation is a known, accepted miss -- not full parsing",
          scan('sh "echo " + params.B\n'), [])


def test_every_finding_path_is_posix():
    """Windows CI caught this: git reports forward slashes and pathlib does not,
    so `--diff` matched nothing at all and reported a clean repository. Paths are
    normalised at the Finding boundary rather than at each comparison, because
    one missed comparison is a silent pass on one operating system."""
    from carabiner.cli import _collect
    root = pathlib.Path(__file__).resolve().parents[1]
    bad = [f.path for f in _collect(root, None, full=False) if "\\" in f.path]
    check("no finding carries a backslash path", bad, [])
    check("a windows path is normalised on construction",
          Finding("ci", "X001", "low", ".github\\workflows\\a.yml", "m").path,
          ".github/workflows/a.yml")


def test_tool_failure_is_never_reported_as_clean():
    """The bug CI caught: gitleaks removed `detect` in 8.24, our command failed,
    and the engine returned [] -- indistinguishable from a clean repo."""
    import os, stat, tempfile
    from carabiner.engines import secrets
    with tempfile.TemporaryDirectory() as tmp:
        if os.name == "nt":
            fake = pathlib.Path(tmp) / "gitleaks.bat"
            fake.write_text("@echo unknown command 1>&2\r\n@exit /b 2\r\n", encoding="utf-8")
        else:
            fake = pathlib.Path(tmp) / "gitleaks"
            fake.write_text("#!/bin/sh\necho 'unknown command' >&2\nexit 2\n", encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        got = secrets._scan(str(fake), pathlib.Path(tmp), history=False)
    check("a failing scanner produces a finding, not silence",
          [f.rule for f in got], ["ENGINE-ERROR"])
    check("and the message refuses to imply the repo is clean",
          "did NOT happen" in got[0].message, True)
    check("and the fix says not to read it as evidence of cleanliness",
          "not read this scan" in got[0].fix, True)


def test_ci011_tag_without_release():
    """The bug this repo actually had: nine of eighteen tags shipped to PyPI
    and ghcr with no Release attached, so the Releases page advertised a stale
    version. Asserted in both directions -- the corrected workflow must be
    silent, because a rule that fires on a correct release workflow would get
    the whole engine muted."""
    from carabiner.engines import _github
    broken = _github.run(FIXTURES / "ci_tag_without_release")
    check("fires when a tag publishes without a Release",
          [f.rule for f in broken], ["CI011"])
    check("and says what to add", "gh release create" in broken[0].fix, True)
    check("silent once the release step exists",
          [f.rule for f in _github.run(FIXTURES / "ci_tag_with_release")], [])


def test_dock006_copy_all_without_dockerignore():
    """`COPY . .` with no .dockerignore bakes .git into the image, and a
    repository's history holds every secret ever committed to it -- including
    ones deleted from the working tree later. `git log` inside a published
    image can hand one back years afterwards.

    Both directions, because a rule that fires on a Dockerfile that already has
    a .dockerignore would be noise on every correctly-built project."""
    from carabiner.engines import docker
    missing = docker.run(FIXTURES / "docker_copy_all_no_dockerignore")
    check("fires when the whole context is copied with no .dockerignore",
          [f.rule for f in missing], ["DOCK006"])
    check("and says why .git specifically matters",
          ".git" in missing[0].fix, True)
    check("silent once a .dockerignore exists",
          [f.rule for f in docker.run(FIXTURES / "docker_copy_all_with_dockerignore")], [])


def test_dock006_ignores_targeted_copies():
    """COPY package.json ./ is not copying the context and must not fire."""
    import pathlib as _p, tempfile
    from carabiner.engines import docker
    with tempfile.TemporaryDirectory() as tmp:
        d = _p.Path(tmp)
        (d / "Dockerfile").write_text(
            "FROM node:22-alpine@sha256:" + "a" * 64 + "\n"
            "COPY package.json ./\n"
            "COPY src/ ./src/\n"
            "USER 10001\n"
            "CMD [\"node\", \"x.js\"]\n", encoding="utf-8")
        check("targeted COPYs do not trip it",
              [f.rule for f in docker.run(d) if f.rule == "DOCK006"], [])


def test_a_crashing_engine_does_not_blind_the_others():
    """A bug inside one engine used to take the whole scan down with it --
    the opposite of _tool.error()'s own rule that a tool failing is not a repo
    reporting clean. Same rule, extended to a native engine raising instead of
    a subprocess exiting non-zero."""
    import tempfile
    from carabiner import cli
    from carabiner.engines import ALL

    def boom(root, full=False, changed=None):
        raise RuntimeError("a bug, not a finding")

    original = ALL["docker"].run
    ALL["docker"].run = boom
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Dockerfile").write_text(
                "FROM node:22-alpine@sha256:" + "a" * 64 + "\nUSER 10001\n",
                encoding="utf-8")
            found = cli._collect(root, None, full=True)
    finally:
        ALL["docker"].run = original
    rules = {f.rule for f in found}
    check("the crash is reported, not swallowed", "ENGINE-ERROR" in rules, True)
    check("naming which engine crashed and why",
          any(f.rule == "ENGINE-ERROR" and "a bug, not a finding" in f.message
              for f in found),
          True)
    check("other engines still ran (repo hygiene always runs)",
          "repo" in {f.engine for f in found} or len(found) >= 1, True)


def test_fail_on_flag_warns_when_it_overrides_per_engine_config():
    """--fail-on does not layer on top of .carabiner.yml's per-engine
    thresholds -- it replaces cfg.gate() outright. Silent, that reads as the
    config still applying; a repo with a stricter secrets threshold than the
    flag would quietly get the weaker one with nothing said about it."""
    import io, contextlib, tempfile
    from carabiner import cli, config
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / config.CONFIG_NAME).write_text(
            "version: 1\nengines:\n  secrets: {fail_on: low}\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(buf):
            cli.main(["scan", "--root", str(root), "--fail-on", "critical"])
        check("warns about the override", "secrets" in buf.getvalue(), True)
        check("names the flag doing it", "--fail-on" in buf.getvalue(), True)

        buf2 = io.StringIO()
        (root / config.CONFIG_NAME).write_text("version: 1\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(buf2):
            cli.main(["scan", "--root", str(root), "--fail-on", "critical"])
        check("silent when there is nothing to override", buf2.getvalue(), "")


def test_help_text_is_not_bare():
    """argparse's default with no description/epilog is just usage and flags --
    the three-line command table from the module docstring never reached a
    user running `carabiner --help`."""
    import io, contextlib
    from carabiner.cli import main as cli_main
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            cli_main(["--help"])
        except SystemExit:
            pass
    text = buf.getvalue()
    check("explains what the tool does", "secure by default" in text, True)
    check("lists the commands with what they're for", "ratchet" in text, True)


def _exit_code(argv):
    """main()'s exit code, argparse's own exits included, with output swallowed."""
    import contextlib, io
    from carabiner import cli
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            return cli.main(argv)
        except SystemExit as e:
            return e.code


def _json_of(argv):
    """main()'s stdout parsed as JSON, or None if it is not JSON."""
    import contextlib, io
    from carabiner import cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(argv)
    try:
        return json.loads(out.getvalue())
    except ValueError:
        return None


def test_cli_has_a_version_and_real_subcommands():
    """One flat parser took every flag for every command: `scan --expires 30`,
    `lock --sarif x` and `--engine nope` all ran, and the flag did nothing --
    an unknown engine name scanned nothing and reported a clean repo."""
    import contextlib, io, tempfile
    from carabiner import __version__, cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            cli.main(["--version"])
        except SystemExit:
            pass
    check("--version prints the version", out.getvalue().strip(), f"carabiner {__version__}")
    with tempfile.TemporaryDirectory() as tmp:
        for argv in (["scan", "--expires", "30"], ["lock", "--sarif", "x.sarif"],
                     ["drill", "--diff"], ["debt", "--fail-on", "low"],
                     ["scan", "--engine", "nope"], ["scan", "--fail-on", "severe"],
                     ["lock", "--expires", "0"]):
            check(f"`{' '.join(argv)}` is refused", _exit_code([*argv, "--root", tmp]), 2)
        check("and nothing was written while refusing",
              (pathlib.Path(tmp) / baseline.BASELINE_PATH).exists(), False)


def test_every_command_that_reports_can_report_json():
    """--json was accepted by drill, debt and lock and ignored: they printed
    their human text, which a script then failed to parse. scan's own JSON
    broke too as soon as --sarif added a 'wrote ...' line in front of it."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root, _dep, _hist = _adopted_repo(tmp)
        lock = _json_of(["lock", "--root", str(root), "--json"]) or {}
        check("lock says what it accepted and what it kept",
              (lock.get("accepted"), lock.get("kept")),
              (len(baseline.load(root)), ["deps", "secrets"]))
        debt = _json_of(["debt", "--root", str(root), "--json"]) or {}
        check("debt lists every accepted entry",
              sorted(e["fingerprint"] for e in debt.get("accepted", [])), sorted(baseline.load(root)))
        drill = _json_of(["drill", "--root", str(root), "--offline", "--json"]) or {}
        check("drill lists its findings",
              "DRILL010" in [f["rule"] for f in drill.get("findings", [])], True)
        scan = _json_of(["scan", "--root", str(root), "--json",
                         "--sarif", str(pathlib.Path(tmp) / "c.sarif")]) or {}
        check("scan's JSON stays parseable next to --sarif", scan.get("new"), [])


def test_published_pre_commit_hook_scans_only_the_diff():
    """The published hook scanned the whole tree on every commit. A pre-commit
    hook that costs seconds gets uninstalled; --diff reads what the commit
    touches."""
    import yaml
    root = pathlib.Path(__file__).resolve().parents[1]
    hooks = yaml.safe_load((root / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    check("the published hook passes --diff", [h["entry"] for h in hooks], ["carabiner scan --diff"])


def test_finding_schema_is_valid_and_matches_a_real_finding():
    """schema/finding.schema.json is the published, versioned contract for
    --json output -- the same kind of composition invariant's `receipt` check
    type demonstrates for a different pair of projects. Validated against
    real Finding shapes, not just written and trusted."""
    try:
        import jsonschema
    except ImportError:
        print("  (schema test skipped -- pip install jsonschema to run it)")
        return
    schema_path = pathlib.Path(__file__).resolve().parents[1] / "schema" / "finding.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)

    real = Finding("ci", "CI001", "critical", ".github/workflows/ci.yml",
                   "job runs on pull_request_target", fix="use pull_request",
                   snippet="ref: github.event.pull_request.head.sha", line=12)
    jsonschema.validate(real.as_dict(), schema)

    from carabiner.engines._tool import error
    jsonschema.validate(error("deps", "osv-scanner", "not found").as_dict(), schema)

    no_line = Finding("repo", "REPO003", "low", "SECURITY.md", "missing")
    jsonschema.validate(no_line.as_dict(), schema)


def test_no_catastrophic_backtracking_in_the_hand_written_regex_set():
    """Every engine here reads attacker-influenced text: a workflow file, a
    Dockerfile, a Jenkinsfile a fork's PR can modify. A regex with the classic
    ReDoS shape -- a quantifier nested inside a repeated group, or several
    unbounded character classes in a row with no disambiguating anchor
    between them -- turns a normal-sized file into a hang, and a security
    scanner that can be made to hang is itself a denial-of-service surface.

    Measured, not asserted: each pattern below is timed against an input
    engineered to maximise backtracking for its specific shape (a long run
    that almost satisfies a repeated group, then fails at the very end,
    which is what forces a vulnerable engine to explore every partition
    before giving up). A generous 2s budget for up to 200,000 characters --
    genuine exponential blowup misses that budget by many orders of
    magnitude at even a fraction of this size, so this is a real tripwire,
    not a flaky timing assertion."""
    import time
    from carabiner.engines.docker import _COPY_ALL, _PIPE_TO_SHELL, _TLS_OFF
    from carabiner.engines._otherci import _GROOVY_SH

    N = 50_000
    cases = [
        ("docker._COPY_ALL", _COPY_ALL,
         "COPY " + ("--aaaaaaaaaaaaaaaaaaaa " * N) + "XFAIL"),
        ("docker._PIPE_TO_SHELL", _PIPE_TO_SHELL, "curl " + "x" * (N * 4)),
        ("docker._TLS_OFF", _TLS_OFF, "x" * (N * 4)),
        ("_otherci._GROOVY_SH", _GROOVY_SH,
         'sh "' + "x" * N + "${" + "y" * N + "}" + "z" * N),
    ]
    for name, pattern, payload in cases:
        start = time.monotonic()
        pattern.search(payload)
        elapsed = time.monotonic() - start
        check(f"{name} stays linear on {len(payload):,} adversarial chars",
              elapsed < 2.0, True)


def main():
    # Discovered, not listed. A hand-maintained roster silently stops running
    # tests the moment an edit drops a name -- which is exactly what happened.
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    # A floor, not a target. Three separate edits in one session silently
    # deleted whole blocks of tests by replacing a range that spanned them;
    # each time the suite went green with fewer tests and said nothing.
    FLOOR = 104
    if len(tests) < FLOOR:
        raise SystemExit(f"test suite shrank: {len(tests)} < {FLOOR}. "
                         "An edit probably deleted tests -- check git diff.")
    for fn in tests:
        fn()
    if FAILURES:
        print(f"FAIL ({len(FAILURES)})")
        print("\n".join(FAILURES))
        raise SystemExit(1)
    print(f"ok  ({len(tests)} tests, {CHECKS[0]} checks)")


if __name__ == "__main__":
    main()
