from __future__ import annotations

from ohitsvuln.cli import main


def test_run_requires_authorized_flag(capsys):
    code = main(["run", "https://example.com", "--module", "recon.http_headers"])
    assert code == 2
    assert "--scope example.com" in capsys.readouterr().err


def test_run_rejects_out_of_scope_host(capsys):
    code = main(
        [
            "run",
            "https://example.com",
            "--module",
            "recon.http_headers",
            "--scope",
            "allowed.example",
            "--authorized",
        ]
    )
    assert code == 2
    assert "Scope violation" in capsys.readouterr().err


def test_modules_lists_builtin(capsys):
    assert main(["modules"]) == 0
    assert "recon.http_headers" in capsys.readouterr().out
