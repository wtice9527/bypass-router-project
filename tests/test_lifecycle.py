import json
from pathlib import Path

from routerctl.cli import apply, rollback, status, uninstall, stop_managed_services

ROOT = Path(__file__).parents[1]


def make_secrets(tmp_path):
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({
        "subscription_url": "https://example.com/subscription",
        "web_admin_password": "Example-Only-Password-2026!",
    }))
    return path


def test_isolated_install_upgrade_rollback_uninstall(tmp_path, capsys):
    prefix = tmp_path / "rootfs"
    secrets = make_secrets(tmp_path)
    config = str(ROOT / "config.example.json")

    apply(config, str(secrets), str(prefix), True, "install")
    manifest = prefix / "var/lib/bypass-router-project/manifest.json"
    assert manifest.exists()
    data = json.loads(manifest.read_text())
    assert data["version"] == (ROOT / "VERSION").read_text().strip()
    assert (prefix / "etc/bypass-router/mihomo/config.yaml").exists()
    assert (prefix / "var/lib/mihomo/providers/main.yaml").read_text() == "proxies: []\n"
    assert (prefix / "var/lib/adguardhome").is_dir()
    assert (prefix / "var/log/bypass-router").is_dir()
    assert not (prefix / "etc/bypass-router/mihomo/providers/main.yaml").exists()
    assert (prefix / "opt/bypass-router-web/app.py").exists()
    assert (prefix / "etc/bypass-router/mihomo/secrets/provider-url").stat().st_mode & 0o777 == 0o600

    apply(config, str(secrets), str(prefix), True, "upgrade")
    status(str(prefix))
    assert '"drift": []' in capsys.readouterr().out

    web = prefix / "opt/bypass-router-web/app.py"
    web.write_text("broken")
    status(str(prefix))
    assert "opt/bypass-router-web/app.py" in capsys.readouterr().out

    rollback(str(prefix), None, True)
    assert web.read_text() != "broken"

    uninstall(str(prefix), True)
    assert not manifest.exists()
    assert not (prefix / "etc/bypass-router/mihomo/config.yaml").exists()


def test_generated_or_installed_files_do_not_contain_plain_password(tmp_path):
    prefix = tmp_path / "rootfs"
    secrets = make_secrets(tmp_path)
    cleartext = "Example-Only-" + "Password-2026!"
    apply(str(ROOT / "config.example.json"), str(secrets), str(prefix), True, "install")
    for path in prefix.rglob("*"):
        if path.is_file():
            try:
                assert cleartext not in path.read_text()
            except UnicodeDecodeError:
                pass


def test_release_makefile_excludes_local_secret_files():
    makefile = (ROOT / "Makefile").read_text()
    for value in ("./config.json", "./secrets.json", "./.env", "./.env.*"):
        assert value in makefile


def test_installed_web_unit_loads_rendered_lan_access_scope(tmp_path):
    prefix = tmp_path / "rootfs"
    secrets = make_secrets(tmp_path)
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "router_ipv4": "192.168.88.2",
        "lan_cidr": "192.168.88.0/24",
        "upstream_gateway": "192.168.88.1",
        "enable_tailscale_access": False,
    }))
    apply(str(config_path), str(secrets), str(prefix), True, "install")
    web_env = (prefix / "etc/bypass-router-web/web.env").read_text()
    unit = (prefix / "etc/systemd/system/bypass-router-web.service").read_text()
    assert "BYPASS_ROUTER_LAN_CIDR=192.168.88.0/24" in web_env
    assert "BYPASS_ROUTER_ALLOW_TAILSCALE=false" in web_env
    assert "EnvironmentFile=-/etc/bypass-router-web/web.env" in unit


def test_failure_cleanup_stops_units_before_file_restore(monkeypatch):
    calls = []
    monkeypatch.setattr("routerctl.cli.run", lambda cmd, check=True, timeout=120: calls.append(cmd))
    stop_managed_services(Path("/"))
    assert ["systemctl", "stop", "bypass-router-tproxy.service"] in calls
    assert ["systemctl", "stop", "bypass-router-input-guard.service"] in calls
    assert ["systemctl", "stop", "bypass-router-watchdog.timer"] in calls


def test_restore_units_reports_failed_runtime_even_if_restart_succeeds(monkeypatch):
    from subprocess import CompletedProcess
    import pytest
    from routerctl import cli

    calls = []

    def run(args, check=True, timeout=120):
        calls.append(args)
        if args == ["systemctl", "is-active", "--quiet", "mihomo.service"]:
            raise RuntimeError("inactive")
        return CompletedProcess(args, 0 if check else 3)

    monkeypatch.setattr(cli, "run", run)
    with pytest.raises(RuntimeError, match="服务状态恢复失败.*mihomo.service"):
        cli.restore_units({"bypass-router-watchdog.timer": "enabled"}, True)
    assert ["systemctl", "restart", "bypass-router-watchdog.timer"] in calls
    assert ["systemctl", "restart", "bypass-router-provider-update.timer"] not in calls


def test_invalid_backup_preserves_installation(tmp_path):
    import pytest

    prefix = tmp_path / "root"
    args = (str(ROOT / "config.example.json"), str(make_secrets(tmp_path)), str(prefix), True)
    apply(*args, "install")
    apply(*args, "upgrade")
    manifest = prefix / "var/lib/bypass-router-project/manifest.json"
    backup = Path(json.loads(manifest.read_text())["backup"])
    web = prefix / "opt/bypass-router-web/app.py"
    web.write_text("local changes")

    def snapshot():
        return {p: p.read_bytes() for p in prefix.rglob("*") if p.is_file()}

    def rejected(path=None):
        before = snapshot()
        with pytest.raises(SystemExit, match="回滚失败"):
            rollback(str(prefix), path, True)
        assert snapshot() == before

    rejected(str(tmp_path / "absent"))
    saved = backup / "rootfs/opt/bypass-router-web/app.py"
    saved.write_text("corrupt")
    rejected()
    saved.unlink()
    rejected()
    index = backup / "files.json"
    index.write_text("[]")
    rejected()
    index.unlink()
    rejected()
    backup.rename(tmp_path / "unavailable")
    rejected()


def test_first_install_rollback_removes_manifest(tmp_path, capsys):
    prefix = tmp_path / "root"
    apply(str(ROOT / "config.example.json"), str(make_secrets(tmp_path)), str(prefix), True, "install")
    rollback(str(prefix), None, True)
    capsys.readouterr()
    status(str(prefix))
    assert json.loads(capsys.readouterr().out) == {"installed": False}
    assert not (prefix / "opt/bypass-router-web/app.py").exists()


def test_custom_ports_reach_runtime_scripts(tmp_path):
    from routerctl.cli import generate

    config = tmp_path / "config.json"
    config.write_text(json.dumps(dict(mihomo_controller_port=19090, mihomo_mixed_port=17890,
                                      mihomo_redir_port=17892, mihomo_tproxy_port=17893, mosdns_port=15335)))
    root = tmp_path / "root"
    generate(str(config), str(root))
    scripts = root / "usr/local/sbin"
    for script in scripts.iterdir():
        source = script.read_text()
        if "python" in source.splitlines()[0]:
            compile(source, str(script), "exec")
            assert "127.0.0.1:17890" in source
            assert "{{" not in source
    for name in ("subscription_io.py", "mihomo-set-preferred"):
        assert "127.0.0.1:19090/" in (scripts / name).read_text()
    watchdog = (scripts / "bypass-router-watchdog").read_text()
    assert all(port in watchdog for port in ("17892", "17893", "15335"))
    env = (root / "etc/bypass-router-web/web.env").read_text()
    assert "MIHOMO_MIXED_PORT=17890" in env
    assert "MOSDNS_PORT=15335" in env


def test_legacy_backup_restores_preexisting_files(tmp_path):
    prefix = tmp_path / "root"
    web = prefix / "opt/bypass-router-web/app.py"
    web.parent.mkdir(parents=True)
    web.write_text("original")
    args = (str(ROOT / "config.example.json"), str(make_secrets(tmp_path)), str(prefix), True)
    apply(*args, "install")
    manifest = prefix / "var/lib/bypass-router-project/manifest.json"
    initial = manifest.read_bytes()
    apply(*args, "upgrade")
    web.write_text("changed")

    for expected in (initial, None):
        backup = Path(json.loads(manifest.read_text())["backup"])
        index = backup / "files.json"
        index.write_text(json.dumps(list(json.loads(index.read_text())["sha256"])))
        rollback(str(prefix), None, True)
        if expected is not None:
            assert manifest.read_bytes() == expected
            assert web.read_bytes() == (ROOT / "assets/web/app.py").read_bytes()
        else:
            assert not manifest.exists()
            assert web.read_text() == "original"


def test_upgrade_preserves_dynamic_files_and_checks_permissions(tmp_path, capsys):
    from routerctl.cli import PROVIDER, PROVIDER_URL

    prefix = tmp_path / "root"
    args = (str(ROOT / "config.example.json"), str(make_secrets(tmp_path)), str(prefix), True)
    apply(*args, "install")
    provider = prefix / PROVIDER
    url = prefix / PROVIDER_URL
    provider.write_text("proxies: [demo]")
    url.write_text("https://example.org/changed")
    password = prefix / "etc/bypass-router-web/password.hash"
    password.write_text("updated")
    capsys.readouterr()
    status(str(prefix))
    assert json.loads(capsys.readouterr().out)["drift"] == []
    apply(*args, "upgrade")
    assert provider.read_text() == "proxies: [demo]"
    assert url.read_text() == "https://example.org/changed"
    assert password.read_text() == "updated"
    provider.chmod(0o644)
    url.unlink()
    capsys.readouterr()
    status(str(prefix))
    assert set(json.loads(capsys.readouterr().out)["drift"]) == {str(PROVIDER), str(PROVIDER_URL)}
