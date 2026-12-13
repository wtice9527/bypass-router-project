import runpy
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from routerctl import cli

ROOT = Path(__file__).parents[1]


def test_safe_generation(tmp_path):
    target = tmp_path / "output"
    args = (str(ROOT / "config.example.json"), str(target))
    target.mkdir()
    custom = target / "local.txt"
    custom.write_text("keep")
    with pytest.raises(ValueError):
        cli.generate(*args)
    assert custom.read_text() == "keep"
    custom.unlink()
    cli.generate(*args)
    cli.generate(*args)
    config = target / "effective-config.json"
    config.write_text("local edit")
    with pytest.raises(ValueError):
        cli.generate(*args)
    assert config.read_text() == "local edit"


@pytest.mark.parametrize("flag", ["--url", "--token"])
def test_sensitive_failures(flag, monkeypatch):
    cmd = ["example", flag, "private-marker"]
    monkeypatch.setattr(subprocess, "run", Mock(return_value=subprocess.CompletedProcess(cmd, 1, cmd[-1])))
    with pytest.raises(RuntimeError) as error:
        cli.run(cmd)
    assert cmd[-1] not in str(error.value)
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=subprocess.TimeoutExpired(cmd, 1)))
    with pytest.raises(RuntimeError) as error:
        cli.run(cmd)
    assert cmd[-1] not in str(error.value)


def test_watchdog_timeout(monkeypatch):
    watchdog = runpy.run_path(str(ROOT / "assets/scripts/bypass-router-watchdog.py"))
    timeout = subprocess.TimeoutExpired(["probe"], 1, output=b"partial")
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=timeout))
    result = watchdog["run"](["probe"])
    assert result.returncode == 124
    assert result.stdout == "partial timeout"


def test_subscription_lock_and_failed_activation(tmp_path, monkeypatch):
    io = runpy.run_path(str(ROOT / "assets/scripts/subscription_io.py"))
    with io["subscription_lock"](tmp_path):
        with pytest.raises(RuntimeError, match="正在更新"):
            with io["subscription_lock"](tmp_path):
                pytest.fail("concurrent write")
    reload_mock = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(subprocess, "run", reload_mock)
    files = [tmp_path / name for name in ("main.yaml", "provider-url", "state")]
    files[0].write_bytes(b"original")
    files[1].write_bytes(b"old")
    with io["subscription_lock"](tmp_path), pytest.raises(RuntimeError, match="failed"):
        with io["activation"](tmp_path / "backups", *files):
            for path in files:
                io["atomic"](path, b"new")
            raise RuntimeError("failed")
    assert files[0].read_bytes() == b"original"
    assert files[1].read_bytes() == b"old"
    assert not files[2].exists()
    reload_mock.assert_called_once()
