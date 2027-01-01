# OhItsVuln

![version](https://img.shields.io/badge/version-0.11.1-blue)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-lightgrey)

Offensive security automation framework. Requires Python 3.11+ (stdlib-only runtime; `pip install` uses setuptools as the build backend).

## Layout

`src/ohitsvuln/` holds the framework. Workflows are sequential stages: `recon`, `scan`, `exploit`, `post`.

## Install

```bash
pip install -e .
```

Or run without install:

```bash
PYTHONPATH=src python3 -m ohitsvuln --help
```

## Usage

```bash
ohitsvuln modules
ohitsvuln run http://127.0.0.1:8080                       # all modules
ohitsvuln run http://127.0.0.1:8080 --module recon.http_headers
ohitsvuln run http://127.0.0.1:8080 --format json         # raw findings
ohitsvuln run http://127.0.0.1:8080 --workers 8           # parallel modules
```

Workers default to 3; override with `--workers N` or `OHITSVULN_WORKERS=N` in `.env`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `OHITSVULN_WORKERS` | 3 | parallel module workers (clamped 1-64) |
| `-v` / `--verbose` | off | execution trace on stderr (`start`, `queue`, `done`, `finish`) |

## Tests

```bash
pytest
```

## Versioning

`VERSION` holds the current semantic version. Every change bumps it, updates `CHANGELOG.md`, and is committed. Tags mark releases (`vX.Y.Z`).

- `feat` -> minor bump
- `fix` / `chore` / `docs` -> patch bump
- breaking change -> major bump (and `BREAKING CHANGE:` in the commit body)

## Authorization

Use only against systems you own or have written permission to test. The tool enforces no scope allow-list; authorization is entirely your responsibility.
