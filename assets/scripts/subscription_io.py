"""Shared by the installed subscription commands and preferred-node editor."""
import fcntl
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


def public_error(error):
    # Parser and network exceptions may contain raw URLs or YAML fragments.
    if type(error) in (ValueError, RuntimeError) and str(error).startswith((
        "订阅", "节点", "存在无效", "无效确认", "预检", "只允许", "不能删除",
        "Mihomo", "Google", "名称不能为空",
    )):
        return str(error)
    return "订阅操作失败，请检查网络和订阅格式"


@contextmanager
def subscription_lock(directory=Path("/var/lib/mihomo")):
    with (directory / ".subscription.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("订阅正在更新，请稍后重试") from None
        yield


def atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


class RollbackError(RuntimeError):
    pass


@contextmanager
def activation(backup_root, provider, url, state):
    backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=backup_root))
    paths = (provider, url, state)
    for path in paths:
        if path.exists():
            atomic(backup / path.name, path.read_bytes())
    try:
        yield backup.name
    except Exception:
        for path in paths:
            saved = backup / path.name
            if saved.exists():
                atomic(path, saved.read_bytes())
            else:
                path.unlink(missing_ok=True)
        try:
            reload_provider()
        except Exception:
            raise RollbackError('Mihomo回滚加载失败') from None
        raise


def reload_provider():
    result = subprocess.run(["curl", "-fsS", "-X", "PUT",
                             "http://127.0.0.1:{{MIHOMO_CONTROLLER_PORT}}/providers/proxies/main"],
                            timeout=15, capture_output=True)
    if result.returncode:
        raise RuntimeError("Mihomo 加载节点失败，请检查当前运行状态")
