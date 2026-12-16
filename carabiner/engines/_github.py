"""GitHub Actions security: workflows and composite actions. Native -- this
is our own code.

Workflows are the most commonly exploited and least commonly scanned part of a
modern repo, and they are plain YAML, so there is no excuse for wrapping
something. Prior art to read before extending this: `zizmor`. If it turns out
strictly better on some check, delete that check and wrap it.
"""

from __future__ import annotations

import functools
import json
import os
import pathlib
import re

import yaml

from .. import drill
from ..finding import Finding, rank

WORKFLOWS = ".github/workflows"

# Who published the action matters more than whether it is pinned. GitHub
# tag-protects its own action repos; a stranger's `@master` can be repointed at
# new code tonight. Treating those two identically produced 1470 findings across
# 60 repositories, 49% of everything the tool reported, and almost none of it
# worth anyone's afternoon.
FIRST_PARTY_OWNERS = {"actions", "github"}

# Classified by shape, not by a list of branch names. A hardcoded list of
# main/master/develop missed `stable`, `nightly`, `cargo-hack` and `wasm-pack`
# in tokio alone -- all branches of the actions they reference, all moving.
_VERSION_TAG = re.compile(r"^v?\d+(\.\d+)*$", re.I)


def _repo_of(uses: str) -> str:
    """`owner/repo` from a `uses:` value, dropping the subdirectory and the ref.

    `github/codeql-action/upload-sarif@sha` lives in `github/codeql-action`;
    the action is the third path segment, not a repository of its own.
    """
    return "/".join(uses.partition("@")[0].split("/")[:2]).lower()


def _own_slug(root: pathlib.Path) -> str | None:
    """`owner/repo` of the repository being scanned, or None if unknowable.

    `$GITHUB_REPOSITORY` first: it is set in every Actions run, which is where
    this check does its work, and it costs nothing. The remote is the fallback
    for a local scan.
    """
    env = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if env.count("/") == 1:
        return env.lower()
    return (drill.origin_slug(root) or "").lower() or None


def _pin_severity(uses: str, ref: str,
                  own: str | None = None) -> tuple[str, str] | None:
    """-> (severity, why), or None when there is nothing to report.

    A moving branch from a third party is the finding worth acting on. A version
    tag is what nearly every project uses and flagging it at any real severity
    buries the branch refs that matter.
    """
    # A repository referencing its own action is not a supply-chain question.
    #
    # Moving that tag needs push access to *this* repository -- the same access
    # that would let someone rewrite the workflow outright, or the action's
    # source, or both. Nothing is trusted here that was not already trusted, so
    # there is no boundary being crossed and nothing to pin against.
    #
    # It is also the universal shape for an action repository: the only honest
    # way to test the tag your users actually consume is to consume it, from a
    # job that exists for exactly that. Reporting it asks the author to pin the
    # job to a commit, which would test a specific commit instead of the thing
    # users get -- the one property that job exists to prove. A check whose fix
    # breaks the thing being checked is a check that gets suppressed, and every
    # suppression spends some of the credit the rest of the rules run on.
    if own and _repo_of(uses) == own:
        return None

    first_party = uses.split("/", 1)[0].lower() in FIRST_PARTY_OWNERS
    versioned = bool(_VERSION_TAG.match(ref))
    if not versioned and not first_party:
        return "medium", ("tracks a moving branch in someone else's repository "
                          "-- what runs here can change tonight without a diff "
                          "on your side")
    if not versioned:
        return "low", "tracks a moving branch rather than a fixed commit"
    return "info", ("a version tag; pin to a SHA for full supply-chain hygiene, "
                    "though the owner would have to move the tag deliberately")


# A pinned action is 40 hex characters. Everything else -- tags, branches,
# `@main`, `@v4` -- is mutable and can be repointed at new code by whoever
# controls the repository.
_SHA = re.compile(r"^[0-9a-f]{40}$")

# Attacker-controlled context values, named explicitly rather than pattern-matched.
#
# The first version matched anything under github.event ending in title/body/ref
# and so on. Across 33 well-known repositories that produced three findings and
# two were wrong: tokio's `pull_request.base.ref` is the *target* branch in the
# maintainer's own repo, and nlohmann/json's `pull_request.user.login` is a
# GitHub username, whose charset cannot carry a shell metacharacter. Only the
# fields an outsider can actually put arbitrary text into belong here.
#
# Sources of free-form text from an anonymous contributor:
_ANON = (
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.comment.body", "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title", "github.event.discussion.body",
    "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.pull_request.head.repo.description",
    "github.event.head_commit.message", "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.pages", "github.head_ref",
    # A workflow_run carries the triggering run's branch and commit, which a
    # fork's pull request chooses.
    "github.event.workflow_run.head_branch", "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_repository.description",
)

_INJECTABLE = re.compile(
    "|".join(re.escape(x) for x in _ANON).replace(r"\.", r"\s*\.\s*"), re.I)

# Only what an expression can emit is interpolated. A context tested by
# startsWith() or compared with == decides a boolean and never reaches the
# command line: spring-boot runs `${{ !startsWith(github.event.head_commit.message,
# 'Next development version') && 'build' || '' }}`, which emits 'build' or
# nothing. Outside ${{ }} nothing is interpolated at all.
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_TESTED = re.compile(r"\b(?:startsWith|endsWith|contains)\s*\([^()]*\)", re.I)
_COMPARED = re.compile(r"[\w.\[\]*'\"-]+\s*(?:==|!=|<=|>=|<|>)\s*[\w.\[\]*'\"-]+")


def _emitted(text: str) -> str:
    """The parts of `text`'s expressions whose value can be interpolated."""
    return " ".join(_COMPARED.sub(" ", _TESTED.sub(" ", e)) for e in _EXPRESSION.findall(text))


# Free-form, but only from someone who can already trigger or call the
# workflow, or call the action -- reported lower than the list above.
# `inputs.x` is today's spelling of `github.event.inputs.x`.
_INPUT = re.compile(r"(?:github\.event\.|(?<![\w.]))inputs\.([A-Za-z0-9_-]+)", re.I)

# GitHub rejects a dispatch whose value is not one of a `choice` input's
# options, and boolean/number/environment inputs cannot carry shell either.
# denoland/deno interpolates a choice of patch|minor|major three times; all
# three were reported.
_CONSTRAINED_INPUTS = {"choice", "boolean", "number", "environment"}


def _input_severity(doc: dict, name: str) -> str | None:
    """How much an interpolated input is worth reporting, or None when its
    type cannot carry text.

    A workflow_dispatch input is typed by whoever runs the workflow, someone
    who can already trigger it: medium. A workflow_call input is whatever the
    calling workflow passes, and matters only if a caller passes text an
    outsider wrote: low, listed but not failing the build. An input declared
    nowhere could come from anywhere, and unknown is not safe: medium.
    """
    raw = doc.get("on", doc.get(True))
    levels = []
    for event, level in (("workflow_dispatch", "medium"), ("workflow_call", "low")):
        trigger = raw.get(event) if isinstance(raw, dict) else None
        inputs = trigger.get("inputs") if isinstance(trigger, dict) else None
        if not isinstance(inputs, dict) or name not in inputs:
            continue
        spec = inputs[name]
        free = not (isinstance(spec, dict)
                    and str(spec.get("type", "")).lower() in _CONSTRAINED_INPUTS)
        levels.append(level if free else None)
    if not levels:
        return "medium"
    found = [lvl for lvl in levels if lvl]
    return max(found, key=rank) if found else None


def action_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Action metadata in this repository: the root action.yml that publishes
    one, and the local actions under .github/actions. A composite action's
    steps run inside every workflow that uses it."""
    found = [p for p in (root / "action.yml", root / "action.yaml") if p.is_file()]
    actions = root / ".github" / "actions"
    return found + (sorted(actions.rglob("action.y*ml")) if actions.is_dir() else [])


def available(root: pathlib.Path) -> bool:
    return (root / WORKFLOWS).is_dir() or bool(action_files(root))


def _triggers(doc: dict) -> set[str]:
    """YAML 1.1 parses a bare `on:` key as the boolean True, so a workflow's
    trigger block lands under `True` rather than `"on"`. Every hand-rolled
    Actions parser gets this wrong once."""
    raw = doc.get("on", doc.get(True))
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return set(raw)
    if isinstance(raw, dict):
        return set(raw)
    return set()


# Events whose run carries code or text an outsider controls. A workflow_run
# is only as trusted as the workflows that can trigger it.
_OUTSIDER_EVENTS = {"pull_request", "pull_request_target", "pull_request_review",
                    "pull_request_review_comment", "issue_comment", "issues",
                    "discussion", "discussion_comment", "fork", "watch"}


def _workflows(root: pathlib.Path):
    """(path, parsed document, or the YAMLError) for every workflow file."""
    for wf in sorted((root / WORKFLOWS).glob("*.y*ml")):
        try:
            yield wf, yaml.safe_load(wf.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError as e:
            yield wf, e


def _jobs(doc) -> dict:
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    return jobs if isinstance(jobs, dict) else {}


def _workflow_triggers(root: pathlib.Path) -> dict[str, set[str]]:
    """{workflow name: its triggers} for every workflow in the repository.
    GitHub names a workflow without `name:` by its path, and two workflows
    can share a name: a workflow_run follows all of them."""
    found: dict[str, set[str]] = {}
    for wf, doc in _workflows(root):
        if isinstance(doc, dict):
            name = str(doc.get("name") or wf.relative_to(root).as_posix())
            found.setdefault(name, set()).update(_triggers(doc))
    return found


# A step that runs carabiner: its Action, its CLI, or its container image.
_RUNS_CARABINER = re.compile(r"/carabiner@|\bcarabiner(?:\.cli|:[\w.-]+)?\s+scan\b", re.I)


def security_jobs(root: pathlib.Path) -> set[str]:
    """Check names of the workflow jobs that run carabiner -- a job's `name:`,
    else its id, which is what GitHub calls its check -- and of the jobs that
    call a local reusable workflow holding one, whose checks GitHub names
    `caller / job`. Read by DRILL014, which proves one of them is required
    rather than merely present."""
    docs = [(wf.relative_to(root).as_posix(), doc) for wf, doc in _workflows(root)]
    runs = {path: {str(job.get("name") or job_id)
                   for job_id, job in _jobs(doc).items()
                   if isinstance(job, dict) and any(
                       _RUNS_CARABINER.search(f"{s.get('uses', '')} {s.get('run', '')}")
                       for s in job.get("steps") or [] if isinstance(s, dict))}
            for path, doc in docs}
    callers = {str(job.get("name") or job_id)
               for _path, doc in docs for job_id, job in _jobs(doc).items()
               if isinstance(job, dict) and str(job.get("uses", "")).startswith(_LOCAL)
               and runs.get(str(job["uses"])[2:].partition("@")[0])}
    return set().union(*runs.values(), callers)


def _untrusted_upstream(doc: dict, upstream: dict[str, set[str]]) -> bool:
    """Can an outsider start any workflow this `workflow_run` follows?

    huggingface/transformers runs three callers on `workflow_run` of a
    schedule-only workflow; treating them as untrusted made three HIGH
    findings out of nothing. An upstream that cannot be found here (another
    file, a typo) stays untrusted: unknown is not safe."""
    raw = doc.get("on", doc.get(True))
    spec = raw.get("workflow_run") if isinstance(raw, dict) else None
    names = spec.get("workflows") if isinstance(spec, dict) else None
    if not names:
        return True
    for name in ([names] if isinstance(names, str) else names):
        triggers = upstream.get(str(name))
        if triggers is None or triggers & _OUTSIDER_EVENTS:
            return True
    return False


def _steps(doc: dict):
    for job_name, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        for step in (job.get("steps") or []):
            if isinstance(step, dict):
                yield job_name, job, step


def _perm_writes(perms) -> list[str]:
    if perms == "write-all":
        return ["write-all"]
    if isinstance(perms, dict):
        return [f"{k}: {v}" for k, v in perms.items() if v == "write"]
    return []


# Things that mean "this workflow shipped an artefact somewhere users install
# from", and things that mean "a GitHub Release was created". Substring matches
# against the flattened step, so both `uses:` actions and `run:` scripts count.
_PUBLISH_MARKERS = (
    "gh-action-pypi-publish", "twine upload", "npm publish", "cargo publish",
    "docker/build-push-action", "docker push", "gem push", "mvn deploy",
)
_RELEASE_MARKERS = (
    "gh release create", "softprops/action-gh-release", "actions/create-release",
    "ncipollo/release-action", "release-please", "goreleaser",
)


def _step_text(step: dict) -> str:
    """Everything in a step that could reference a context, flattened."""
    try:
        return json.dumps(step)
    except (TypeError, ValueError):
        return str(step)


# `./path` and `$/path` both name an action in this repository -- `$/` is
# the repository root, whatever the working directory. Neither can be pinned
# and neither crosses a trust boundary.
_LOCAL = ("./", "$/")


def _untrusted_ref(ref: str) -> bool:
    """A checkout `ref:` that names the contributor's code: a pull request's
    head or merge commit, or a refs/pull/ ref. With no `ref:`, or a branch of
    the base repository like `refs/heads/main`, pull_request_target and
    workflow_run check out trusted code -- fastapi's docs deploy relies on the
    first, discourse's security backports on the second."""
    expressions = " ".join(_EXPRESSION.findall(ref)).lower()
    return "refs/pull/" in ref or "head" in expressions or "merge_commit" in expressions


def _pr_head_checkout(doc: dict, rel: str, risky: bool) -> list[Finding]:
    """CI001 -- the canonical secret-theft path. pull_request_target runs with
    repository secrets AND a write token; checking out the PR head then
    executes the attacker's code with both in scope."""
    if not risky:
        return []
    out = []
    for job_name, job, step in _steps(doc):
        uses = str(step.get("uses", ""))
        ref = str((step.get("with") or {}).get("ref", ""))
        if uses.startswith("actions/checkout") and _untrusted_ref(ref):
            # A job-level `if:` comparing the PR author is a real mitigation --
            # a login is not attacker-settable. Discourse gates exactly this
            # workflow to dependabot. Still reported, because these guards are
            # easy to write wrongly, but not at the severity reserved for an
            # open door.
            guarded = bool(re.search(r"(user\.login|github\.actor)", str(job.get("if", ""))))
            out.append(Finding(
                "ci", "CI001", "high" if guarded else "critical", rel,
                f"job '{job_name}' runs on pull_request_target and checks "
                "out the PR head -- untrusted code runs with your secrets"
                + (" (a job-level `if:` restricts who triggers it, which "
                   "lowers but does not remove the risk)" if guarded else ""),
                fix="use `pull_request`, or split into an untrusted build "
                    "job and a privileged job that never checks out the head",
                snippet=f"ref: {ref}"))
    return out


def _token_scope(doc: dict, rel: str) -> list[Finding]:
    """CI004/CI005 -- token blast radius. With no top-level `permissions:`,
    only the jobs that set none of their own inherit the repository default."""
    if "permissions" not in doc:
        bare = [n for n, job in _jobs(doc).items()
                if isinstance(job, dict) and "permissions" not in job]
        if not bare:
            return []
        return [Finding(
            "ci", "CI004", "medium", rel,
            "no top-level `permissions:`, and job(s) "
            f"{', '.join(repr(n) for n in bare[:5])} set none of their own -- "
            "they inherit the repository default, which on older repos is write-all",
            fix="add `permissions: {contents: read}` at the top level and "
                "widen only the jobs that need it",
            snippet="permissions: <absent>")]
    return [Finding(
        "ci", "CI005", "medium", rel,
        f"top-level write permission granted ({w})",
        fix="move the write scope onto the single job that needs it",
        snippet=f"permissions {w}") for w in _perm_writes(doc["permissions"])]


def _release_without_release(doc: dict, rel: str) -> list[Finding]:
    """CI011 -- a tag that ships artefacts but leaves no Release behind. The
    tag exists, PyPI and the registry get the build, and the repo's Releases
    page still shows the previous version. Anyone evaluating the project reads
    a stale version, and the artefacts ship without the release notes or
    provenance a Release would carry."""
    raw_on = doc.get("on", doc.get(True))
    push = raw_on.get("push") if isinstance(raw_on, dict) else None
    if not (isinstance(push, dict) and push.get("tags")):
        return []
    texts = [_step_text(step).lower() for _job_name, _job, step in _steps(doc)]
    publishes = any(m in t for t in texts for m in _PUBLISH_MARKERS)
    creates_release = any(m in t for t in texts for m in _RELEASE_MARKERS)
    if not publishes or creates_release:
        return []
    return [Finding(
        "ci", "CI011", "low", rel,
        "publishes artefacts on a tag but never creates a GitHub "
        "Release -- the tag ships and the Releases page stays stale",
        fix="add a step that runs `gh release create \"$GITHUB_REF_NAME\" "
            "--generate-notes dist/*` (needs `contents: write` on that "
            "job), and assert it exists afterwards",
        snippet="on.push.tags without a release step")]


def _untrusted_trigger_jobs(doc: dict, rel: str, risky: bool) -> list[Finding]:
    """CI006, CI008, CI010. pull_request_target and workflow_run both run in
    the context of the base repository, with its secrets and a write token,
    while the code being handled belongs to whoever opened the pull request.
    Everything here is only a finding because of that combination."""
    if not risky:
        return []
    out = []
    for job_name, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        steps = [s for s in (job.get("steps") or []) if isinstance(s, dict)]
        blob = " ".join(_step_text(s) for s in steps) + _step_text(
            {k: v for k, v in job.items() if k != "steps"})

        # CI006 -- a real secret in reach of code the attacker supplied.
        secrets_used = set(re.findall(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)", blob))
        secrets_used.discard("GITHUB_TOKEN")
        untrusted = [s for s in steps if "checkout" in str(s.get("uses", ""))
                     and _untrusted_ref(str((s.get("with") or {}).get("ref", "")))]
        if secrets_used and untrusted:
            out.append(Finding(
                "ci", "CI006", "high", rel,
                f"job '{job_name}' runs on an untrusted trigger, checks out "
                f"code, and has repository secrets in scope "
                f"({', '.join(sorted(secrets_used)[:3])}) -- anything the "
                "checked-out code executes can read them",
                fix="split it: an unprivileged job that handles the PR code, "
                    "and a privileged job that never checks it out",
                snippet=", ".join(sorted(secrets_used)[:3])))

        # CI008 -- checkout leaves the token in .git/config unless told not
        # to, and every later step in the job can read it.
        if any(str((st.get("with") or {}).get("persist-credentials", "")).lower() != "false"
               for st in untrusted):
            out.append(Finding(
                "ci", "CI008", "high", rel,
                f"job '{job_name}' checks out on an untrusted trigger "
                "without `persist-credentials: false` -- the token stays "
                "in .git/config and any later step, including one running "
                "the contributor's build scripts, can read it",
                fix="set `persist-credentials: false` on the checkout, or "
                    "do not check out untrusted code in a privileged job",
                snippet="persist-credentials not disabled"))

        # CI010 -- a cache written from an untrusted trigger is a cache the
        # attacker can poison for later privileged runs.
        if any("actions/cache" in str(s.get("uses", "")) for s in steps):
            out.append(Finding(
                "ci", "CI010", "medium", rel,
                f"job '{job_name}' restores and saves a cache on an untrusted "
                "trigger -- a poisoned entry is replayed into later runs",
                fix="use actions/cache/restore with a read-only key here, and "
                    "save the cache only from trusted branches",
                snippet="actions/cache on an untrusted trigger"))
    return out


def _inherited_secrets(doc: dict, rel: str, risky: bool) -> list[Finding]:
    """CI009 -- `secrets: inherit` hands every repository secret to another
    workflow file, including whatever that file grows into later."""
    out = []
    for job_name, job in _jobs(doc).items():
        if not isinstance(job, dict) or str(job.get("secrets", "")).lower() != "inherit":
            continue
        called = str(job.get("uses", ""))
        # Inheriting into your own reusable workflow crosses no trust
        # boundary -- same repository, same secrets, same reviewers. Every one
        # of these in a 60-repo corpus was local, and flagging them would have
        # added 106 findings that mean nothing. The risk is handing every
        # secret to a workflow someone else controls.
        if called.startswith(_LOCAL) or not called:
            continue
        out.append(Finding(
            "ci", "CI009", "high" if risky else "medium", rel,
            f"job '{job_name}' calls `{called}` with `secrets: inherit` -- a "
            "workflow in another repository receives every secret you have, "
            "including ones added long after this line was written",
            fix="pass named secrets explicitly under `secrets:`",
            snippet=called))
    return out


def _sinks(step: dict):
    """(what, text) for each part of a step that runs as code: `run:`, and
    actions/github-script's `script:`, which is JavaScript run with the
    workflow's token."""
    if "run" in step:
        yield "a `run:` block", str(step["run"])
    if str(step.get("uses", "")).startswith("actions/github-script"):
        yield "actions/github-script's `script:`", str((step.get("with") or {}).get("script", ""))


def _injections(steps, rel: str, input_severity) -> list[Finding]:
    """CI002 -- script injection. The PR title becomes shell. `steps` holds
    (where, step) pairs; `input_severity(name)` rates an interpolated input,
    None when it cannot carry text."""
    out = []
    for where, step in steps:
        for what, text in _sinks(step):
            emitted = _emitted(text)
            m = _INJECTABLE.search(emitted)
            if m:
                out.append(Finding(
                    "ci", "CI002", "high", rel,
                    f"{where} interpolates attacker-controlled context directly "
                    f"into {what} -- a crafted PR title or branch name executes "
                    "as code on your runner",
                    fix="pass it through `env:` and reference \"$VAR\" quoted in "
                        "the script; the value is then data, not code",
                    snippet=m.group(0)))
                continue
            rated = [(sev, m) for m in _INPUT.finditer(emitted)
                     if (sev := input_severity(m.group(1)))]
            if rated:
                sev, m = max(rated, key=lambda r: rank(r[0]))
                out.append(Finding(
                    "ci", "CI002", sev, rel,
                    f"{where} interpolates the input '{m.group(1)}' into {what} -- "
                    + ("free-form text, though it takes someone who can already "
                       "trigger the workflow" if sev == "medium" else
                       "it holds whatever the caller passes, and runs as code if a "
                       "caller passes text an outsider wrote, such as a PR title"),
                    fix="pass it through `env:` and reference \"$VAR\" quoted",
                    snippet=m.group(0)))
    return out


def _unpinned(refs, rel: str, own) -> list[Finding]:
    """CI003 -- mutable references to someone else's code. `refs` holds
    (kind, uses) pairs; `own` returns the scanned repository's slug, resolved
    only once something unpinned is found: a repository that pins everything
    should not pay for a subprocess to be told so."""
    out = []
    # One unpinned reference is one decision, however many steps use it:
    # tokio reaches dtolnay/rust-toolchain@stable 34 times in a single
    # workflow, and 34 identical findings is a wall, not a report.
    seen: set[str] = set()
    for kind, uses in refs:
        if not uses or uses in seen or uses.startswith((*_LOCAL, "docker://")):
            continue
        seen.add(uses)
        ref = uses.partition("@")[2]
        if ref and _SHA.match(ref):
            continue
        verdict = _pin_severity(uses, ref, own())
        if verdict is None:
            continue
        sev, why = verdict
        out.append(Finding(
            "ci", "CI003", sev, rel,
            f"{kind} `{uses}` is not pinned to a commit -- {why}",
            fix="pin to a full 40-character commit SHA and let Dependabot bump it",
            snippet=uses))
    return out


def _composite_steps(doc) -> list[dict]:
    runs = doc.get("runs") if isinstance(doc, dict) else None
    if not isinstance(runs, dict) or runs.get("using") != "composite":
        return []
    return [s for s in runs.get("steps") or [] if isinstance(s, dict)]


def _self_hosted(doc: dict, rel: str, risky: bool) -> list[Finding]:
    """CI007 -- anyone's PR executes on your hardware."""
    out = []
    for job_name, job in _jobs(doc).items():
        if not isinstance(job, dict):
            continue
        runs_on = job.get("runs-on")
        flat = runs_on if isinstance(runs_on, str) else " ".join(map(str, runs_on or []))
        if "self-hosted" in flat:
            out.append(Finding(
                "ci", "CI007", "high" if risky else "low", rel,
                f"job '{job_name}' uses a self-hosted runner"
                + (" on an untrusted trigger" if risky else ""),
                fix="use ephemeral runners; a persistent self-hosted runner "
                    "on a public repo executes every stranger's PR",
                snippet=f"runs-on: {flat}"))
    return out


def run(root: pathlib.Path) -> list[Finding]:
    out: list[Finding] = []
    own = functools.cache(lambda: _own_slug(root))
    upstream_triggers = _workflow_triggers(root)
    for wf, doc in _workflows(root):
        rel = wf.relative_to(root).as_posix()
        if isinstance(doc, yaml.YAMLError):
            out.append(Finding("ci", "CI000", "low", rel,
                               "workflow is not parseable YAML",
                               fix="fix the syntax; carabiner skipped this file",
                               # The parser's message without its line and
                               # column, which move with every edit above it.
                               snippet=str(getattr(doc, "problem", None) or doc)[:120]))
            continue
        if not isinstance(doc, dict):
            continue
        triggers = _triggers(doc)
        risky = "pull_request_target" in triggers or (
            "workflow_run" in triggers and _untrusted_upstream(doc, upstream_triggers))
        out += _pr_head_checkout(doc, rel, risky)
        out += _token_scope(doc, rel)
        out += _release_without_release(doc, rel)
        out += _untrusted_trigger_jobs(doc, rel, risky)
        out += _inherited_secrets(doc, rel, risky)
        steps = [(f"job '{name}'", step) for name, _job, step in _steps(doc)]
        out += _injections(steps, rel, functools.partial(_input_severity, doc))
        refs = [("action", str(step.get("uses", ""))) for _where, step in steps]
        refs += [("reusable workflow", str(job.get("uses", "")))
                 for job in _jobs(doc).values() if isinstance(job, dict)]
        out += _unpinned(refs, rel, own)
        out += _self_hosted(doc, rel, risky)
    for path in action_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            action_steps = _composite_steps(yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")))
        except yaml.YAMLError as e:
            out.append(Finding("ci", "CI000", "low", rel, "action metadata is not parseable YAML",
                               fix="fix the syntax; carabiner skipped this file",
                               snippet=str(getattr(e, "problem", None) or e)[:120]))
            continue
        # An action's inputs are whatever its caller passes, a PR title included.
        out += _injections([("the action", step) for step in action_steps], rel,
                           lambda _name: "low")
        out += _unpinned([("action", str(step.get("uses", ""))) for step in action_steps], rel, own)
    return out
