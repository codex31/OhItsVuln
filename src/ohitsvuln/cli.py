from __future__ import annotations
import argparse
import sys
from ohitsvuln import __version__
from ohitsvuln.banner import print_banner
from ohitsvuln.config import default_workers, load_dotenv
from ohitsvuln.core.context import RunContext
from ohitsvuln.core.engine import Engine
from ohitsvuln.core.registry import REGISTRY
from ohitsvuln.reporting import to_json, to_markdown, to_simple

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
    "ohitsvuln.modules.recon.passive_dns",
]


def _load_builtins() -> None:
    import importlib

    for path in BUILTINS:
        importlib.import_module(path)


def _cmd_modules(_args: argparse.Namespace) -> int:
    for module in REGISTRY.all():
        print(f"{module.name:<32} {module.stage:<8} {module.description}")
    return 0


def _progress(done: int, total: int, module) -> None:
    width = 30
    filled = int(width * done / max(total, 1))
    bar = "#" * filled + "-" * (width - filled)
    print(f"\r[{bar}] {done}/{total} {module.name:<32}", end="", file=sys.stderr, flush=True)
    if done >= total:
        print(file=sys.stderr)


def _verbose(message: str) -> None:
    print(f"[*] {message}", file=sys.stderr, flush=True)


def _cmd_run(args: argparse.Namespace) -> int:
    ctx = RunContext(target=args.target)
    if args.module:
        try:
            modules = [REGISTRY.get(args.module)]
        except KeyError as exc:
            print(f"error: {exc.args[0]}", file=sys.stderr)
            return 2
    else:
        modules = REGISTRY.all()
    verbose = getattr(args, "verbose", False)
    result = Engine().run(
        modules,
        ctx,
        progress=None if verbose else _progress,
        workers=args.workers,
        log=_verbose if verbose else None,
    )
    if args.format == "json":
        output = to_json(result)
    elif args.format == "markdown":
        output = to_markdown(result)
    else:
        output = to_simple(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
    else:
        print(output, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    _load_builtins()
    print_banner()
    verbose = argparse.ArgumentParser(add_help=False)
    verbose.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="show what runs behind the scenes"
    )
    parser = argparse.ArgumentParser(prog="ohitsvuln", description="OhItsVuln framework", parents=[verbose])
    parser.add_argument("--version", action="version", version=f"OhItsVuln {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("modules", help="list registered modules", parents=[verbose]).set_defaults(func=_cmd_modules)

    run = sub.add_parser("run", help="run a module against a target", parents=[verbose])
    run.add_argument("target", help="target URL or host")
    run.add_argument("--module", help="module to run (omit to run all modules)")
    run.add_argument("--format", choices=["simple", "json", "markdown"], default="simple")
    run.add_argument(
        "--workers",
        type=int,
        default=default_workers(),
        help="parallel module workers (default: OHITSVULN_WORKERS or 3)",
    )
    run.add_argument("--output", help="write report to file")
    run.set_defaults(func=_cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)
