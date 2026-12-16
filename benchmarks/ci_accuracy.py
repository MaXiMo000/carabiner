"""Reproduce the CI-engine accuracy numbers in the README.

Forty well-known repositories, each pinned to one commit, scanned with the
`ci` engine exactly as `carabiner scan --engine ci --info` would:

    python benchmarks/ci_accuracy.py           # summary, then every finding
                                               # that fails a build by default
    python benchmarks/ci_accuracy.py --json    # every finding, per repository

Only CI configuration is fetched -- a blobless, depth-1, sparse checkout of
.github/, action.yml and the other CI files -- so each repository costs a few
megabytes. Needs git and network access; clones live in a temporary directory
that is removed afterwards. Same pins, same carabiner, same numbers.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carabiner.cli import _collect  # noqa: E402
from carabiner.finding import rank  # noqa: E402

# (owner/repo, commit). The default branch's head on 2026-12-16.
REPOS = (
    ("pytest-dev/pytest", "49ea458e0338e9911d2739fb8474aeccf25eab4b"),
    ("psf/black", "6afc958c2591bde57e9ff1c10896e8e2ff5b0dd1"),
    ("astral-sh/ruff", "cbf7dc396e1c36e6d6f4acb0e1bcaeda53844f1a"),
    ("astral-sh/uv", "6e3fabd5a85bd9b977fcc6a13ca1ccd61e37ffcc"),
    ("pallets/click", "656c391b60c93f2cb052967f7e9c66a8d678900d"),
    ("numpy/numpy", "94b15b5dbbc158e9fee83f842f5ff567e060bec8"),
    ("pandas-dev/pandas", "196d77c796b682ec059df340b6ef7f42837c1c44"),
    ("scikit-learn/scikit-learn", "107d174fb2895d58b10e702f5e85eed51208d37d"),
    ("huggingface/transformers", "c44ca5507876f4ae271c8f9cbbed1322bf591f24"),
    ("langchain-ai/langchain", "3ee2575da492966414032360e45f798945f730d2"),
    ("facebook/react", "07249633570611df89145b91d2b668619bf8417d"),
    ("vuejs/core", "ede97e29f65bf635c08136a35b2b36d0eb6eb23e"),
    ("sveltejs/svelte", "9482f471412e147f5bdd5aac781246c88f553cc9"),
    ("vercel/next.js", "2868c3a13eca1a71dd1d5e28848c0a9bf2151509"),
    ("microsoft/vscode", "dcaeb1065f915b4e96eab321ebea0164c039f615"),
    ("microsoft/TypeScript", "816b34561a402533c2fb3d386047be625d538b58"),
    ("denoland/deno", "e619bfc68843e4f0b4333622a979e2e9d47ae4b8"),
    ("oven-sh/bun", "bec752229a794a9afd11559459a2f83ccfc5f995"),
    ("nodejs/node", "55e5edde425a3ca4e484ed2bdd84426689ffb8fe"),
    ("expressjs/express", "43fca52d28a422c8be48fd489cbd4f2d6152bab6"),
    ("tokio-rs/tokio", "c0187b1b035d88c25f42d1fc3e60011791ad8196"),
    ("tokio-rs/axum", "9d65b1027168a447fc23faf8fc59283034967b64"),
    ("BurntSushi/ripgrep", "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f"),
    ("sharkdp/bat", "b6818f5a163832963cb0b9ce928c12c41956333a"),
    ("rust-lang/rust", "2c3183f9cef74f42992e26affac98c07c2e24ac2"),
    ("golang/go", "8b823515adb77988f3555525efe586b7b7ba5ab8"),
    ("junegunn/fzf", "afbcb9450b2d2e644930ea4180ae054557fec324"),
    ("gin-gonic/gin", "c46982bef4e631cd6e8af239a581325625c73dcc"),
    ("prometheus/prometheus", "7d84b5cf4def290de816b8f0eb33213b4094769f"),
    ("traefik/traefik", "80b1f12b3d148de757b62ea04b8e95b052e19f2e"),
    ("kubernetes/kubernetes", "b63bb470f728d1215ebf2aa9c11c91ca3cdcd210"),
    ("hashicorp/terraform", "ff79b3b490ca06ec4acc0003212f46a0e89c9008"),
    ("docker/compose", "2284376796c396c893c3cac71d57b5182f9c39dc"),
    ("rails/rails", "b3fb599f150b9474133c70a746a86b7b6486a886"),
    ("laravel/framework", "3fa59abbd943a7a4746773738417ffdf5bcd3ecd"),
    ("mastodon/mastodon", "ddd10dbbe31f0367b49f2e20f89b6a4a977ca639"),
    ("discourse/discourse", "7b9048f755923e11959448617f1071372d444c97"),
    ("spring-projects/spring-boot", "b1437f7c11c77039771e60700e8d94838510bc8a"),
    ("elastic/elasticsearch", "e435aaad20eee3f4cbea1eef0b9e8753d59eec07"),
    ("apache/airflow", "34d1d5b5b651ce473cabef78d496ab6458ccf2ed"),
)

# Everything the ci engine reads, and nothing else.
SPARSE = ("/.github/", "/action.yml", "/action.yaml", "/.gitlab-ci.yml",
          "/.gitlab-ci.yaml", "/Jenkinsfile", "/jenkinsfile", "/Jenkinsfile.groovy",
          "/.circleci/", "/azure-pipelines.yml", "/azure-pipelines.yaml",
          "/.azure-pipelines.yml")


def fetch(slug: str, sha: str, dest: pathlib.Path) -> None:
    dest.mkdir(parents=True)

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=dest, check=True, capture_output=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})

    git("init", "-q")
    git("remote", "add", "origin", f"https://github.com/{slug}.git")
    git("sparse-checkout", "set", "--no-cone", *SPARSE)
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
    git("checkout", "-q", "FETCH_HEAD")


def scan(slug: str, root: pathlib.Path) -> list[dict]:
    # As in that repository's own CI: its own actions are not third parties.
    os.environ["GITHUB_REPOSITORY"] = slug
    return [f.as_dict() for f in _collect(root, ["ci"])]


def summary(results: dict[str, list[dict]]) -> str:
    gating = {slug: [f for f in found if rank(f["severity"]) >= rank("high")]
              for slug, found in results.items()}
    listed = [sum(rank(f["severity"]) > rank("info") for f in found) for found in results.values()]
    rules = collections.Counter(f["rule"] for found in results.values() for f in found)
    by_severity = collections.Counter(f["severity"] for found in results.values() for f in found)
    lines = [
        f"repositories: {len(results)}",
        f"findings: {sum(by_severity.values())} "
        + "(" + ", ".join(f"{by_severity[s]} {s}" for s in ("critical", "high", "medium", "low", "info")) + ")",
        f"listed by default (low and above), median per repository: {statistics.median(listed):g}",
        f"high or critical: {sum(map(len, gating.values()))} in "
        f"{sum(1 for g in gating.values() if g)} repositories",
        "by rule: " + ", ".join(f"{r} {n}" for r, n in sorted(rules.items())),
        "",
        "Every high or critical finding, and every CI002, for review by hand:",
    ]
    for slug, found in results.items():
        for f in found:
            if rank(f["severity"]) >= rank("high") or f["rule"] == "CI002":
                lines.append(f"  {slug}  {f['severity']:<8} {f['rule']}  {f['path']}  {f['message'][:110]}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="every finding, per repository")
    args = ap.parse_args()
    results: dict[str, list[dict]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for slug, sha in REPOS:
            dest = pathlib.Path(tmp) / slug.replace("/", "__")
            fetch(slug, sha, dest)
            results[slug] = scan(slug, dest)
            print(f"{slug}: {len(results[slug])}", file=sys.stderr)
    print(json.dumps(results, indent=2) if args.json else summary(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
