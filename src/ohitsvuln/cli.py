from __future__ import annotations

import argparse

from ohitsvuln import __version__
from ohitsvuln.core.context import RunContext
from ohitsvuln.core.engine import Engine
from ohitsvuln.core.registry import REGISTRY
from ohitsvuln.reporting import to_json, to_markdown

BUILTINS = [
    "ohitsvuln.modules.recon.http_headers",
    "ohitsvuln.modules.recon.dns",
    "ohitsvuln.modules.recon.tcp_ports",
    "ohitsvuln.modules.recon.robots",
    "ohitsvuln.modules.recon.tech_fingerprint",
    "ohitsvuln.modules.recon.http_methods",
    "ohitsvuln.modules.recon.well_known",
    "ohitsvuln.modules.recon.paths",
    "ohitsvuln.modules.recon.tls",
    "ohitsvuln.modules.recon.subdomains",
]


def _load_builtins() -> None:
    import importlib

    for path in BUILTINS:
        importlib.import_module(path)


def _cmd_modules(_args: argparse.Namespace) -> int:
    for module in REGISTRY.all():
        print(f"{module.name:<32} {module.stage:<8} {module.description}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    ctx = RunContext(target=args.target)
    if args.module:
        modules = [REGISTRY.get(args.module)]
    else:
        modules = REGISTRY.all()
    result = Engine().run(modules, ctx)
    output = to_json(result) if args.format == "json" else to_markdown(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
    else:
        print(output, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    _load_builtins()
    parser = argparse.ArgumentParser(prog="ohitsvuln", description="OhItsVuln framework")
    parser.add_argument("--version", action="version", version=f"OhItsVuln {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("modules", help="list registered modules").set_defaults(func=_cmd_modules)

    run = sub.add_parser("run", help="run a module against a target")
    run.add_argument("target", help="target URL or host")
    run.add_argument("--module", help="module to run (omit to run all modules)")
    run.add_argument("--format", choices=["json", "markdown"], default="json")
    run.add_argument("--output", help="write report to file")
    run.set_defaults(func=_cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)
