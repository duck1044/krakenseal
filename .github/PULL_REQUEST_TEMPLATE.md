## What this changes

<!-- One or two sentences. -->

## Why

<!-- The problem it solves, or the bug it fixes. Link the issue if there is one. -->

## How it was verified

- [ ] `PYTHONPATH=src python3 -X utf8 -m unittest discover -s tests -v` passes locally
- [ ] New or changed behavior has a test that fails without this change
- [ ] Tested on: <!-- Windows / macOS / Linux, and the Python version -->

## Checklist

- [ ] No new runtime dependencies
- [ ] Paths are cross-platform (`pathlib`, `tempfile`), no hardcoded `/tmp` or `C:\`
- [ ] Branding strings still come only from `src/krakenseal/brand.py`
- [ ] This change does not weaken an approval, nonce or hook guard
- [ ] README or docs updated if user-facing behavior changed
