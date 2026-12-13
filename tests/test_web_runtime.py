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
