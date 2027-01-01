# Changelog

All notable changes to OhItsVuln are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/); versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]
## [0.11.2] - 2027-01-01
### Fixed
- SEC-01: redirect hops no longer trust hostname equality. `check_redirect()` re-resolves each hop and range-checks every resolved address; a `target_local` flag decides relaxed (local-scan target) vs strict (public target) policy. `fetch()` pins the inspected IP via custom `HTTPConnection`/`HTTPSConnection` handlers (`make_opener`), closing the check/connect TOCTOU while HTTPS keeps `server_hostname` for SNI/cert validation.
- SEC-02: `recon.passive_dns` `_rapiddns()` applies the domain-boundary rule (`_is_subdomain`) to every captured RapidDNS row; names that are not subdomains of the parent host are dropped instead of fabricated.
- SEC-04: `recon.http_methods` `_trace_echoes()` compares the request line and the exact header name/value pairs the probe really sends (passed from `run()`), not generic header-name markers.
- TEST-01: `test_fetch_cross_host_redirect_two_hosts` redirects to a genuinely different hostname (`localhost`); `test_fetch_blocks_cross_host_redirect_to_private` proves the strict-hop block via `check_redirect` on a public target; `test_fetch_stops_at_max_redirects` reflects the relaxed local-target hop policy.
### Changed
- `check_url()` returns the resolved address set so callers can pin the connection without a second resolve (TOCTOU-free handoff into `fetch()`).
## [0.11.1] - 2027-01-01
### Fixed
- README: badge `runtime-deps-none` rendered "404: badge not found" (dash in label); replaced with `dependencies-none` (verified via shields.io aria-label).
### Changed
- README layout tidied: badge block separated from description; new `Configuration` section (workers, verbose) replaces duplicated prose.
## [0.11.0] - 2027-01-01
### Added
- SEC-01: `check_redirect()` in `core/http.py` policy-checks every redirect hop and re-resolves the hop hostname against its applicable range policy (same-host relaxed, cross-host strict), so DNS rebinding between check and connect is caught by address inspection, not hostname equality.
- SEC-05: `_resolve()` bounds `getaddrinfo` with a per-call `RESOLVE_TIMEOUT` (5s) via daemon thread + join, so a slow resolver cannot stall a worker past the HTTP timeout.
### Changed
- SEC-02: `recon.passive_dns` validates subdomain names with domain-boundary rule (`name == host or name.endswith("." + host)`), lowercased and trailing-dot-stripped - `notexample.com` no longer passes for `example.com`.
- SEC-04: `recon.http_methods` TRACE echo detection compares the response against the actual request line and sent headers (`user-agent:`, `host:`, `connection:`, `accept:`, `x-http-method-override`) instead of any body substring.
- SEC-03: `test_fetch_follows_public_redirect` uses two local HTTP servers (no internet/DNS dependency) and asserts the cross-host hop response body.
## [0.10.8] - 2027-01-01
### Added
- MIT `LICENSE` file and `license = "MIT"` in pyproject.
### Changed
- README: Python requirement aligned with pyproject (`>=3.11`, was misstated as 3.14); dependency badge clarified as runtime-only (build needs setuptools).
## [0.10.7] - 2027-01-01
### Changed
- `default_workers()` now routes through `clamp_workers()`: env `OHITSVULN_WORKERS` values (e.g. 99999) are clamped to `MAX_WORKERS`, same source as CLI/engine.
## [0.10.6] - 2027-01-01
### Added
- CORE-03: worker count clamped to `MAX_WORKERS` (64) in `Engine.run` and via `clamp_workers()` in config; absurd `--workers` values no longer spawn unbounded threads.
### Changed
- `recon.subdomains`: per-call DNS timeout via daemon thread + `thread.join(timeout)` replaces process-global `socket.setdefaulttimeout()`, which could affect modules running in parallel workers.
## [0.10.5] - 2027-01-01
### Changed
- CORE-02: unknown `--module` names produce an informative CLI error on stderr (`unknown module: 'x' (available: ...)`) with exit code 2 instead of a raw KeyError traceback.
- CORE-01 hardening: `Engine._run_module` passes each module a shallow copy of `ctx.options` via `dataclasses.replace`, so per-module mutations cannot race across workers.
## [0.10.4] - 2027-01-01
### Added
- Concurrency contract for shared `RunContext`: modules treat it as read-only during parallel worker execution; per-module state belongs on the module instance. Documented on `RunContext` and `Engine`.
## [0.10.3] - 2027-01-01
### Fixed
- `recon.http_methods`: TRACE echo detection checks for reflected request-line/headers (`trace /`, `trace http`, `host:`, `user-agent:`, `x-http-method-override`) instead of any non-empty body - a generic 200 response is no longer flagged as XST risk.
## [0.10.2] - 2027-01-01
### Changed
- `recon.http_headers`: per-header risk-based severity (CSP/XFO MEDIUM, HSTS/X-Content-Type-Options/Referrer-Policy LOW on HTTPS); HSTS-only headers missing on plain HTTP downgraded to INFO; HEAD failure falls back to GET on 405/501.
- `recon.http_methods`: findings now distinguish supported/allowed/risky per method; TRACE gets LOW severity only when the response echoes the request (XST), otherwise INFO; risky methods (TRACE/PUT/DELETE/PATCH) flagged with their risk profile.
## [0.10.1] - 2027-01-01
### Changed
- `recon.passive_dns`: findings reframed from "possible origin ip" (conclusive) to "potential origin exposure" with confidence (low = single subdomain, high = corroborated by multiple subdomains) and evidence naming the source subdomains; non-Cloudflare IPs are presented as leads, not proof of origin.
## [0.10.0] - 2027-01-01
### Added
- `core/http.py`: shared HTTP transport for all recon modules - bounded manual redirects (default 5 hops, cross-host allowed), address policy (loopback/private/link-local/CGNAT/cloud-metadata ranges blocked on redirect hops; relaxed for the user-entered target), response body cap via `read_body` (1 MiB), consistent per-request timeout.
### Changed
- `recon.http_headers`, `recon.http_methods`, `recon.paths`, `recon.robots`, `recon.tech_fingerprint`, `recon.well_known` now use the shared transport instead of direct `urllib.request.urlopen()`.
## [0.9.0] - 2027-01-01

### Added
- `-v` / `--verbose` (before or after the subcommand): logs module queue, per-module completion with finding count and elapsed time, and total duration to stderr; replaces the progress bar.

## [0.8.2] - 2026-12-30

### Changed
- Reverted grouped `--format simple`; output is one line per finding again.

## [0.8.1] - 2026-12-30

### Changed
- `--format simple`: findings are grouped one line per module (`Paths Recon: admin -> 403, login -> 403`) instead of one line per finding.

## [0.8.0] - 2026-12-30

### Added
- `.env` support via `ohitsvuln.config.load_dotenv`; `OHITSVULN_WORKERS` sets the default `--workers` value.
- Default worker count is now 3 (CLI flag still overrides).

## [0.7.0] - 2026-12-30

### Added
- `recon.passive_dns`: queries HackerTarget, subdomain.center and RapidDNS for known subdomains, resolves them in parallel, and flags addresses outside Cloudflare's published ranges as possible origin IPs (MEDIUM).

## [0.6.0] - 2026-12-30

### Added
- `--workers N` (default 4): modules run in a thread pool; findings are emitted in module order after all workers finish.

## [0.5.0] - 2026-12-30

### Added
- ASCII banner printed on startup; progress bar on stderr during module runs.
- `--format simple` (new default): one line per finding, e.g. `DNS Recon: resolved: 127.0.0.1`.

## [0.4.0] - 2026-12-30

### Added
- `run` without `--module` runs every registered module (auto mode).

## [0.3.9] - 2026-12-30

### Removed
- `--scope` / `--authorized` flags and `Scope`/`ScopeViolation` primitives. Authorization is documented as a README warning; the tool enforces no allow-list, matching common offsec tools.

## [0.3.8] - 2026-12-30

### Fixed
- `--scope` is required again: omitting it exits 2 instead of defaulting to the target host. `--authorized` stays removed.

## [0.3.7] - 2026-12-30

### Changed
- Ignore local `WATCHDOG.yml` in `.gitignore`.
- `run` no longer requires `--authorized`; `--scope` alone gates the run and defaults to the target host when omitted. `--authorized` flag removed.

## [0.3.6] - 2026-12-30

### Changed
- CLI command usage is lowercase `ohitsvuln` again; brand display (`OhItsVuln --version`, docs) unchanged.

## [0.3.5] - 2026-12-30

### Changed
- Distribution name `OhItsVuln`, CLI script key `OhItsVuln`; README usage uses `OhItsVuln`.

## [0.3.4] - 2026-12-30

### Changed
- Brand name corrected to `OhItsVuln` (CLI prog, --version, README, pyproject description, docstrings).

## [0.3.3] - 2026-12-30

### Changed
- README: added status badges (version, Python, semver, dependencies).

## [0.3.2] - 2026-12-30

### Fixed
- Track `tests/fixtures/*.pem` so the local TLS test server can load its self-signed cert/key (previously ignored by `*.pem`).

## [0.3.1] - 2026-12-30

### Fixed
- `recon.tls` now verifies the certificate first, falls back to unverified handshake on `SSLCertVerificationError`, reports cipher, SHA-256 fingerprint, and decoded cert fields (subject/issuer/notAfter/SAN) via stdlib DER decode; flags unverified certificates as LOW.

## [0.3.0] - 2026-12-30

### Added
- Recon phase completion: `recon.tech_fingerprint`, `recon.http_methods`, `recon.well_known`, `recon.paths`, `recon.tls`, `recon.subdomains`.

## [0.2.0] - 2026-12-30

### Added
- Recon phase modules: `recon.dns`, `recon.tcp_ports`, `recon.robots`.
- Ired.team reference notes in module docstrings.

## [0.1.0] - 2026-12-30

### Added
- Project scaffold: `src/ohitsvuln` package layout, `tests/`, `docs/`, `pyproject.toml`, `.gitignore`.
- Repository conventions (`README.md`, `docs/ARCHITECTURE.md`).
