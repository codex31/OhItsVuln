from __future__ import annotations

import sys

_ART = r"""
 ██████╗ ██╗  ██╗    ██╗████████╗███████╗    ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗
██╔═══██╗██║  ██║    ██║╚══██╔══╝██╔════╝    ██║   ██║██║   ██║██║     ████╗  ██║
██║   ██║███████║    ██║   ██║   ███████╗    ██║   ██║██║   ██║██║     ██╔██╗ ██║
██║   ██║██╔══██║    ██║   ██║   ╚════██║    ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║
╚██████╔╝██║  ██║    ██║   ██║   ███████║     ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║
 ╚═════╝ ╚═╝  ╚═╝    ╚═╝   ╚═╝   ╚══════╝      ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝
"""


def print_banner(stream=None) -> None:
    """Print the ASCII banner. Defaults to stderr so JSON output stays clean."""
    out = stream if stream is not None else sys.stderr
    print(_ART, file=out)
