# Contributing to KrakenSeal

Thanks for taking the time to contribute. This project is a local-first
gatekeeper, so correctness and cross-platform behavior matter more than speed of
merging.

## Prerequisites

- Python 3.10 or newer (3.10 and 3.12 are both tested in CI)
- Git
- Node.js 20 (optional, only needed for the JS syntax adapter checks)

## Local setup

```bash
git clone https://github.com/duck1044/krakenseal.git
cd krakenseal
python -X utf8 -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
python -X utf8 -m pip install --upgrade pip build
```

The package runs straight from the source tree with `PYTHONPATH=src`; an editable
install is optional.

## Running the test suite

```bash
PYTHONPATH=src python3 -X utf8 -m unittest discover -s tests -v
```

CI runs the same suite against a built wheel on Linux, macOS and Windows with
Python 3.10 and 3.12. A change is not mergeable until all six jobs are green.

## What a good pull request contains

- One focused change per pull request, with the reasoning in the description.
- A test that fails before your change and passes after it. Behavior changes
  without a test are not merged.
- No new runtime dependencies unless the pull request explains why the standard
  library cannot do the job.
- Cross-platform paths only: use `pathlib` and `tempfile`, never hardcoded
  `/tmp`, `/proc` or `C:\` paths.
- English identifiers, comments and commit messages. User-facing strings stay in
  the existing templates so they can be translated.

## Code layout rules

- Branding and identifiers live only in `src/krakenseal/brand.py`. Never hardcode
  the product name, state directory, env prefix or CLI command elsewhere.
- Security checks belong in the enforcement layer, not in the UI. The Gate UI may
  display state; it must never be the thing that decides whether an action is
  allowed.
- Every guard needs an adversarial test that attempts to bypass it.

## Commit messages

Short imperative subject line, for example `Fix macOS Gate UI bind on slow DNS`.
Add a body when the reason is not obvious from the diff.

## Reporting bugs and requesting features

Use the issue templates. Security issues must not be opened as public issues;
see [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the MIT
License in this repository.
