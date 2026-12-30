# Architecture

## Data flow

```
target + options -> Scope check -> Module.run(ctx) -> Findings -> Engine -> Report
```

## Layers

| Path | Role |
| --- | --- |
| `src/ohitsvuln/core/` | Framework primitives: module contract, registry, scope, run context, engine. |
| `src/ohitsvuln/modules/<stage>/` | Built-in modules grouped by stage: `recon`, `scan`, `exploit`, `post`. |
| `src/ohitsvuln/reporting/` | Serializes findings (JSON, Markdown). |
| `src/ohitsvuln/cli.py` | Entry point: `modules`, `run`. |
| `tests/` | Unit and integration tests. |

## Contracts

- `Module`: declares `name`, `stage`, `description`, `options`; implements `run(ctx) -> list[Finding]`.
- `Finding`: `module`, `target`, `severity`, `title`, `evidence`, `data`.
- `Scope`: every module receives a `RunContext`; `ctx.authorize(host)` raises when the host is outside scope.
- `Engine`: resolves modules from the registry, runs them in order, captures exceptions as `error` findings, never crashes mid-run.
