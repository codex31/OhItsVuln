from __future__ import annotations

from ohitsvuln.cli import main


def test_modules_lists_builtin(capsys):
    assert main(["modules"]) == 0
    assert "recon.http_headers" in capsys.readouterr().out


def test_run_unknown_module_is_informative_error(capsys):
    code = main(["run", "http://127.0.0.1:9", "--module", "recon.nothing"])
    assert code == 2
    captured = capsys.readouterr()
    assert "unknown module: 'recon.nothing'" in captured.err


def test_run_without_module_runs_all(monkeypatch):
    import ohitsvuln.cli as cli
    from ohitsvuln.core.module import Module

    seen = []

    class Probe(Module):
        name = "test.probe"
        stage = "recon"
        description = "probe"

        def run(self, ctx):
            seen.append(ctx.target)
            return []

    monkeypatch.setattr(cli.REGISTRY, "all", lambda: [Probe()])
    code = cli.main(["run", "http://127.0.0.1:9"])
    assert code == 0
    assert seen == ["http://127.0.0.1:9"]


def test_verbose_logs_to_stderr_only(monkeypatch, capsys):
    import ohitsvuln.cli as cli
    from ohitsvuln.core.module import Module

    class Probe(Module):
        name = "test.probe"
        stage = "recon"
        description = "probe"

        def run(self, ctx):
            return []

    monkeypatch.setattr(cli.REGISTRY, "all", lambda: [Probe()])
    assert cli.main(["run", "http://127.0.0.1:9", "-v", "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert "[*] start: 1 modules, workers=" in captured.err
    assert "[*] done: test.probe" in captured.err
    assert "[*] finish:" in captured.err
    assert "[*]" not in captured.out
