from ohitsvuln.cli import _load_builtins
from ohitsvuln.config import DEFAULT_WORKERS, MAX_WORKERS, clamp_workers, default_workers


def test_clamp_workers_bounds_and_lower_bound():
    assert clamp_workers(1000) == MAX_WORKERS
    assert clamp_workers(8) == 8
    assert clamp_workers(0) == 1
    assert clamp_workers(-5) == 1

_load_builtins()


def test_default_workers_reads_env(monkeypatch):
    monkeypatch.delenv("OHITSVULN_WORKERS", raising=False)
    assert default_workers() == DEFAULT_WORKERS == 3
    monkeypatch.setenv("OHITSVULN_WORKERS", "8")
    assert default_workers() == 8
    monkeypatch.setenv("OHITSVULN_WORKERS", "nope")
    assert default_workers() == 3
    # absurd env values are clamped through clamp_workers
    monkeypatch.setenv("OHITSVULN_WORKERS", "99999")
    assert default_workers() == MAX_WORKERS
    monkeypatch.setenv("OHITSVULN_WORKERS", "0")
    assert default_workers() == 1


def test_load_dotenv_sets_only_missing(monkeypatch, tmp_path):
    from ohitsvuln.config import load_dotenv

    dotenv = tmp_path / ".env"
    dotenv.write_text('OHITSVULN_WORKERS=5\n# comment\nOHITSVULN_SCOPE="yes"\n')
    monkeypatch.delenv("OHITSVULN_WORKERS", raising=False)
    monkeypatch.delenv("OHITSVULN_SCOPE", raising=False)
    load_dotenv(dotenv)
    assert default_workers() == 5
    monkeypatch.setenv("OHITSVULN_WORKERS", "7")
    load_dotenv(dotenv)
    assert default_workers() == 7
