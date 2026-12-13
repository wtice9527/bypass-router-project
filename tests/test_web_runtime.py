import json
import runpy
import importlib.util
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).parents[1]


@pytest.fixture
def web(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_text("test-only")
    monkeypatch.setenv("BYPASS_ROUTER_SECRET_FILE", str(key))
    monkeypatch.setenv("BYPASS_ROUTER_AUTH_GENERATION_FILE", str(tmp_path / "generation"))
    monkeypatch.setenv("MIHOMO_MIXED_PORT", "17890")
    spec = importlib.util.spec_from_file_location("console", ROOT / "assets/web/app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("endpoint", ["select", "best"])
@pytest.mark.parametrize("restore_code,actual,expected", [
    (500, "old", False), (204, "new", False), (204, "old", True),
])
def test_selection_requires_confirmed_restore(web, monkeypatch, endpoint, restore_code, actual, expected):
    node = dict(name="new", history=[dict(delay=10)])
    group = dict(name="group", now="old", selectable=True, nodes=[node])
    web.mihomo_groups = lambda: dict(groups=[group])
    web.google_ok = lambda: (False, "000")
    web.audit = Mock()
    monkeypatch.setattr(web.time, "sleep", lambda _: None)
    responses = [(204, {}), (200, dict(proxies=[node]))] if endpoint == "best" else []
    web.json_http = Mock(side_effect=responses + [(204, {}), (restore_code, {}), (200, dict(now=actual))])
    client = web.app.test_client()
    with client.session_transaction() as session:
        session.update(authenticated=True, auth_generation=web.auth_generation(), csrf="test")
    response = client.post("/api/mihomo/" + endpoint, json=dict(group="group", node="new"),
                           headers={"X-CSRF-Token": "test"})
    assert response.status_code == 502
    assert response.json["rolled_back"] is expected
    assert web.audit.call_args.args[2]["rolled_back"] is expected


def test_provider_timer_and_proxy_port(web):
    def run(command, timeout):
        if command[0] == "curl":
            assert command[command.index("-x") + 1] == "http://127.0.0.1:17890"
            return 0, "204"
        assert (ROOT / "templates/systemd" / (command[2] + ".tmpl")).is_file()
        assert "provider-update.timer" in command[2]
        return 0, "ActiveState=active\nUnitFileState=enabled"

    web.run = run
    web.json_http = Mock(return_value=(200, {}))
    assert web.provider_status()["timer_active"]
    assert web.google_ok()[0]


def test_status_concurrent_polling_and_expiry(web):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    start = Barrier(4)
    web.collect_status = Mock(side_effect=[{"sample": 1}, {"sample": 2}])

    def poll():
        with web.app.test_client() as client:
            with client.session_transaction() as session:
                session.update(authenticated=True, auth_generation=web.auth_generation())
            start.wait(timeout=5)
            return client.get("/api/status").json

    with ThreadPoolExecutor(max_workers=4) as pool:
        requests = [pool.submit(poll) for _ in range(4)]
        assert [req.result() for req in requests] == [{"sample": 1}] * 4
    web.collect_status.assert_called_once()
    with web.app.test_client() as client:
        assert client.get("/api/status").status_code == 401
        web._status_expires = 0
        with client.session_transaction() as session:
            session.update(authenticated=True, auth_generation=web.auth_generation())
        assert client.get("/api/status").json == {"sample": 2}


@pytest.fixture
def console_client(web, tmp_path):
    web.AUDIT_LOG = tmp_path / "audit.log"
    client = web.app.test_client()
    with client.session_transaction() as session:
        session.update(authenticated=True, auth_generation=web.auth_generation(), csrf="test")
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "test"
    return client


def test_settings_require_auth_and_csrf(web, console_client):
    assert web.app.test_client().get("/api/console").status_code == 401
    response = console_client.post("/api/console", json={"action": "backup"}, headers={"X-CSRF-Token": "wrong"})
    assert response.status_code == 403
    assert not web.SETTINGS_DIR.exists()


def test_settings_snapshot_and_export(web, console_client):
    def save(action, **kwargs):
        return console_client.post("/api/console", json=dict(action=action, **kwargs)).status_code

    original = console_client.get("/api/console").json
    network = original["network"]
    assert save("network", values=dict(network, web_port=network["ssh_port"])) == 400
    assert save("network", values=dict(network, upstream_gateway="10.0.0.1")) == 400
    assert save("network", values=dict(network, web_port=18443)) == 200
    watch = original["watchdog"]
    assert save("watchdog", values=dict(watch, watchdog_failure_threshold=True)) == 400
    assert save("watchdog", values=dict(watch, watchdog_failure_threshold=7)) == 200
    watchdog = runpy.run_path(str(ROOT / "assets/scripts/bypass-router-watchdog.py"))
    assert watchdog["load_thresholds"](web.SETTINGS_DIR / "settings.json")[0] == 7
    assert save("backup") == 200
    snapshot = console_client.get("/api/console").json["backups"][0]
    assert save("network", values=network) == 200
    assert save("restore", id=snapshot) == 200
    assert console_client.get("/api/console").json["active"] == network
    exported = console_client.get("/api/console?export=1").json
    assert exported["web_port"] == 18443
    assert not {"subscription_url", "web_admin_password"}.intersection(exported)
    path = web.SETTINGS_DIR / (snapshot + ".json")
    path.write_text(path.read_text().replace("18443", "19443"))
    assert save("restore", id=snapshot) == 400
    assert console_client.get("/api/console?export=1").json == exported


@pytest.mark.parametrize("rc,output,expected", [
    (1, "timeout", None),
    (0, "status: SERVFAIL,", None),
    (0, "status: NOERROR,", []),
    (0, ";; status: NOERROR,\nexample.test. 10 IN A 192.0.2.1", ["192.0.2.1"]),
])
def test_dns_results(web, rc, output, expected):
    web.run = Mock(return_value=(rc, output))
    assert web.dig("example.test") == expected


def test_update_reports_partial_failure(web, console_client, tmp_path):
    web.UPDATE_REPORT = tmp_path / "result.json"
    results = [dict(name="a", ok=True, proxy_count=10), dict(name="b", ok=False)]

    def update(command, timeout):
        assert command == ["systemctl", "start", "bypass-router-provider-update.service"]
        web.UPDATE_REPORT.write_text(json.dumps(dict(results=results)))
        return 1, ""

    web.run = update
    assert console_client.post("/api/mihomo/refresh").json == dict(ok=False, results=results)
    web.run = Mock(return_value=(0, ""))
    assert console_client.post("/api/mihomo/refresh").status_code == 502


def test_logs_filter_and_traffic_summary(web, console_client):
    web.run = Mock(return_value=(0, "ok"))
    assert console_client.get("/api/logs?unit=invalid").status_code == 400
    assert console_client.get("/api/logs?unit=mihomo&level=err").status_code == 200
    assert web.run.call_args.args[0][-4:] == ["-u", "mihomo", "-p", "err"]
    web.json_http = Mock(return_value=(200, dict(uploadTotal=2, downloadTotal=3, connections=[{}])))
    assert console_client.get("/api/mihomo/connections?summary=1").json == dict(count=1, upload_total=2, download_total=3)
