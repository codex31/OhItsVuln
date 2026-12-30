from __future__ import annotations

from ohitsvuln.cli import main


def test_modules_lists_builtin(capsys):
    assert main(["modules"]) == 0
    assert "recon.http_headers" in capsys.readouterr().out
