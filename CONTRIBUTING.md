# Contributing

Bug reports and pull requests are welcome.

## Setup

```bash
git clone https://github.com/MaXiMo000/carabiner
cd carabiner
python -m pip install -e . ruff==0.16.8 pyright==1.1.414 jsonschema "coverage[toml]"
```

## Before opening a pull request

```bash
ruff check .
pyright
coverage run tests/test_carabiner.py && coverage report
```

The suite is a script, not a pytest module: each check records its failure
and the run fails at the end, so run it directly. `jsonschema` enables the
schema test; the gitleaks and osv-scanner tests run when those tools are on
PATH and skip themselves otherwise.

- Keep changes focused: one fix or feature per pull request.
- Add a test that fails without your change.
- A check that could not run must never report as passing. New checks follow the
  same pass / fail / unverified rule as the existing ones.
- Update `README.md` and `CHANGELOG.md` when behaviour changes.

## Reporting a security problem

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
