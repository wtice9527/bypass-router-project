import base64
from pathlib import Path
from typing import Any
from uuid import uuid4


ROOT = Path(__file__).parents[1]
REGISTRY = ROOT / "assets/scripts/mihomo-subscription-registry"


def load_registry(monkeypatch):
    monkeypatch.syspath_prepend(str(REGISTRY.parent))
    source = REGISTRY.read_text()
    namespace: dict[str, Any] = {"__name__": "subscription_registry_test"}
    exec(compile(source.split("ap=argparse.ArgumentParser()", 1)[0], str(REGISTRY), "exec"), namespace)
    return namespace


def test_activation_accepts_google_204(monkeypatch):
    registry = load_registry(monkeypatch)

    class Result:
        returncode = 0
        stdout = "204"

    monkeypatch.setattr(registry["subprocess"], "run", lambda *args, **kwargs: Result())
    assert registry["google_verified"]() is True


def test_activation_rejects_transport_failure_even_with_status_text(monkeypatch):
    registry = load_registry(monkeypatch)

    class Result:
        returncode = 28
        stdout = "204"

    monkeypatch.setattr(registry["subprocess"], "run", lambda *args, **kwargs: Result())
    assert registry["google_verified"]() is False


def test_normalize_converts_base64_vless_reality_uri_to_mihomo_provider(monkeypatch):
    registry = load_registry(monkeypatch)
    node_uuid = str(uuid4())
    uri = (
        f"vless://{node_uuid}@edge.example.com:443"
        "?encryption=none&security=reality&sni=cdn.example.com&fp=chrome"
        "&pbk=PUBLICKEY&sid=abcd&flow=xtls-rprx-vision&type=tcp#Example%20Node"
    )
    raw = base64.b64encode(uri.encode())

    normalized, names = registry["normalize"](raw)

    assert names == ["Example Node"]
    proxy = registry["yaml"].safe_load(normalized)["proxies"][0]
    assert proxy["type"] == "vless"
    assert proxy["server"] == "edge.example.com"
    assert proxy["port"] == 443
    assert proxy["uuid"] == node_uuid
    assert proxy["tls"] is True
    assert proxy["reality-opts"] == {"public-key": "PUBLICKEY", "short-id": "abcd"}


def test_normalize_rejects_base64_payload_without_supported_uri(monkeypatch):
    registry = load_registry(monkeypatch)
    raw = base64.b64encode(b"ss://not-supported")

    try:
        registry["normalize"](raw)
    except ValueError as exc:
        assert "有效节点" in str(exc)
    else:
        raise AssertionError("unsupported URI unexpectedly accepted")


def test_web_preserves_registry_error_without_generic_masking():
    app = (ROOT / "assets/web/app.py").read_text()
    assert 'except Exception:data={"ok":False,"error":"订阅管理操作失败"}' in app
    assert 'return jsonify(data),(200 if rc==0 else 502)' in app


def test_httpupgrade_preserves_transport_options(monkeypatch):
    r=load_registry(monkeypatch)
    p=r['vless_proxy'](f'vless://{uuid4()}@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fproxy#test')
    assert p['network']=='ws'
    assert p['ws-opts']=={'v2ray-http-upgrade':True,'path':'/proxy','headers':{'Host':'cdn.example.com'}}


def test_update_all_reports_failure_and_preserves_active(monkeypatch,tmp_path):
    from types import SimpleNamespace
    r=load_registry(monkeypatch)
    r['DATA']=tmp_path/'cache'
    r['PROVIDER']=tmp_path/'main.yaml'
    es=[{'id':'bad','enabled':True,'active':True,'name':'bad'},{'id':'good','name':'good','enabled':True,'active':False}]
    saved=[]
    r['load']=lambda:es
    r['save']=lambda x:saved.append(x)
    def download(e):
        if e['id']=='bad':raise RuntimeError('download failed')
        e['proxy_count']=2
    r['download']=download
    r['activate']=lambda *args: (_ for _ in ()).throw(AssertionError('must not reload stale active data'))
    result=r['main'](SimpleNamespace(cmd='update-all'))
    assert result['ok'] is False
    assert [x['ok'] for x in result['results']]==[False,True]
    assert saved and es[0]['last_error']=='订阅下载或解析失败'
    assert 'download failed' not in str(result)


def test_update_all_restores_verified_cache_and_provider(monkeypatch,tmp_path):
    from types import SimpleNamespace
    r=load_registry(monkeypatch)
    es=[{'id':'active','name':'active','enabled':True,'active':True,'proxy_count':1,
         'updated_at':'last verified','url':'https://example.com/sub','host':'example.com'}]
    r['load']=lambda:es
    saved=[]
    r['save']=lambda x:saved.append(x)
    for name in ('DATA','PROVIDER','BACKUPS','LEGACY','STATE','PREFERRED'):
        r[name]=tmp_path/name
    r['DATA'].mkdir()
    cache=r['DATA']/'active.yaml'
    old=b'proxies:\n- {name: old, type: vless}\n'
    new=b'proxies:\n- {name: new, type: vless}\n- {name: extra, type: vless}\n'
    cache.write_bytes(old)
    r['PROVIDER'].write_bytes(old)
    r['LEGACY'].write_bytes(b'previous url')
    r['STATE'].write_bytes(b'previous state')
    r['fetch']=lambda url:new
    reloads=[]
    reload=lambda:reloads.append(r['parse'](r['PROVIDER'].read_bytes())) or True
    r['reload_provider']=reload
    monkeypatch.setitem(r['activation'].__wrapped__.__globals__,'reload_provider',reload)
    monkeypatch.setattr(r['time'],'sleep',lambda _:None)
    r['google_verified']=lambda:False
    result=r['main'](SimpleNamespace(cmd='update-all'))
    assert result['ok'] is False
    assert reloads==[['new','extra'],['old']]
    assert cache.read_bytes()==r['PROVIDER'].read_bytes()==old
    assert r['LEGACY'].read_bytes()==b'previous url'
    assert r['STATE'].read_bytes()==b'previous state'
    assert saved and es[0]['last_error']=='订阅启用验证失败，已尝试回滚'
    assert es[0]['proxy_count']==1 and es[0]['updated_at']=='last verified'


def test_fetch_without_provider_uses_direct(monkeypatch,tmp_path):
    r=load_registry(monkeypatch)
    r['PROVIDER']=tmp_path/'missing.yaml'
    r['safe_url']=lambda url:None
    handlers=[]
    class Response:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def read(self,*args):return b'payload'
    class Opener:
        def open(self,*args,**kwargs):return Response()
    monkeypatch.setattr(r['urllib'].request,'ProxyHandler',lambda proxy:handlers.append(proxy))
    monkeypatch.setattr(r['urllib'].request,'build_opener',lambda *args:Opener())
    assert r['fetch']('https://example.com/sub')==b'payload'
    assert handlers==[{}]
