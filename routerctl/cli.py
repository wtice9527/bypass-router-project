from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from werkzeug.security import generate_password_hash

from .config import load, load_secrets, public, render, render_tree

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_STATE = Path("/var/lib/bypass-router-project")
MANIFEST = RUNTIME_STATE / "manifest.json"
BACKUPS = RUNTIME_STATE / "backups"
PROVIDER = Path("var/lib/mihomo/providers/main.yaml")
PROVIDER_URL = Path("etc/bypass-router/mihomo/secrets/provider-url")
DYNAMIC_FILES = {PROVIDER, PROVIDER_URL, Path("etc/bypass-router-web/password.hash"),
                 Path("etc/bypass-router-web/auth-generation")}
UNITS = [
    "mihomo.service", "mosdns.service", "adguardhome.service",
    "bypass-router-input-guard.service", "bypass-router-tproxy.service",
    "bypass-router-web.service", "bypass-router-watchdog.timer",
    "bypass-router-provider-update.timer",
]


def run(cmd: list[str], check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    sensitive = any(arg.split("=", 1)[0] in {"--url", "--token", "--password"} for arg in cmd)
    try:
        result = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"命令超时：{cmd[0]}") from None
    if check and result.returncode:
        detail = cmd[0] if sensitive else " ".join(cmd) + "\n" + result.stdout[-2000:]
        raise RuntimeError(f"命令失败 ({result.returncode}): {detail}")
    return result


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_file(src: Path, dst: Path, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if mode is not None:
        os.chmod(dst, mode)


def prepare_stage(config_path: str, secrets_path: str | None, require_secrets: bool) -> tuple[dict, dict, tempfile.TemporaryDirectory, Path]:
    config = load(config_path)
    secrets = load_secrets(secrets_path, required=require_secrets)
    td = tempfile.TemporaryDirectory(prefix="bypass-router-stage-")
    stage = Path(td.name)
    render_tree(ROOT / "templates", stage / "rendered", config)

    provider = stage / "rootfs/var/lib/mihomo/providers/main.yaml"
    provider.parent.mkdir(parents=True, exist_ok=True)
    provider.write_text("proxies: []\n")
    os.chmod(provider, 0o600)

    for directory in (
        stage / "rootfs/var/lib/mihomo/subscriptions",
        stage / "rootfs/var/lib/mihomo/subscription-candidates",
        stage / "rootfs/var/lib/mihomo/subscription-backups",
        stage / "rootfs/var/lib/mihomo/rule-backups",
        stage / "rootfs/var/lib/mihomo/preferred-backups",
        stage / "rootfs/var/lib/adguardhome",
        stage / "rootfs/var/log/bypass-router",
        stage / "rootfs/var/lib/bypass-router-watchdog",
        stage / "rootfs/run/bypass-router-web",
        stage / "rootfs/run/bypass-router-watchdog",
    ):
        directory.mkdir(parents=True, exist_ok=True)

    web = stage / "rootfs/opt/bypass-router-web"
    shutil.copytree(ROOT / "assets/web", web, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    copy_file(ROOT / "routerctl/config.py", web / "router_config.py", 0o600)
    (web / "deployment.json").write_text(json.dumps(public(config)))
    (web / "deployment.json").chmod(0o600)
    scripts = stage / "rootfs/usr/local/sbin"
    scripts.mkdir(parents=True, exist_ok=True)
    for src in (ROOT / "assets/scripts").iterdir():
        if src.is_file():
            name = "bypass-router-watchdog" if src.name == "bypass-router-watchdog.py" else src.name
            dst = scripts / name
            dst.write_text(render(src.read_text(), config))
            dst.chmod(0o700)

    for src in (ROOT / "assets/mosdns-geodata").glob("*.txt"):
        copy_file(src, stage / "rendered/mosdns/geodata" / src.name, 0o644)

    if secrets:
        secret_dir = stage / "rootfs/etc/bypass-router/mihomo/secrets"
        secret_dir.mkdir(parents=True, exist_ok=True)
        (secret_dir / "provider-url").write_text(secrets["subscription_url"].strip() + "\n")
        os.chmod(secret_dir / "provider-url", 0o600)
        auth_dir = stage / "rootfs/etc/bypass-router-web"
        auth_dir.mkdir(parents=True, exist_ok=True)
        (auth_dir / "password.hash").write_text(generate_password_hash(secrets["web_admin_password"], method="scrypt") + "\n")
        (auth_dir / "secret-key").write_text(os.urandom(32).hex() + "\n")
        (auth_dir / "auth-generation").write_text(str(int(time.time())) + "\n")
        for p in auth_dir.iterdir():
            os.chmod(p, 0o600)
    return config, secrets, td, stage


def stage_mapping(stage: Path) -> list[tuple[Path, Path, int]]:
    mapping: list[tuple[Path, Path, int]] = []
    sections = {
        "mihomo": Path("etc/bypass-router/mihomo"),
        "mosdns": Path("etc/bypass-router/mosdns"),
        "adguardhome": Path("etc/bypass-router/adguardhome"),
        "nftables": Path("etc/bypass-router/nftables"),
        "scripts": Path("etc/bypass-router/scripts"),
        "web": Path("etc/bypass-router-web"),
        "sysctl": Path("etc/sysctl.d"),
    }
    for section, target in sections.items():
        src_root = stage / "rendered" / section
        if not src_root.exists():
            continue
        for src in src_root.rglob("*"):
            if src.is_file():
                mode = 0o700 if section == "scripts" else (0o600 if section == "web" else 0o644)
                mapping.append((src, target / src.relative_to(src_root), mode))
    systemd = stage / "rendered/systemd"
    for src in systemd.glob("*"):
        if src.is_file():
            mapping.append((src, Path("etc/systemd/system") / src.name, 0o644))
    rootfs = stage / "rootfs"
    if rootfs.exists():
        for src in rootfs.rglob("*"):
            if src.is_file():
                rel = src.relative_to(rootfs)
                mode = src.stat().st_mode & 0o777
                mapping.append((src, rel, mode))
    return mapping


def stage_directories(stage: Path) -> list[tuple[Path, int]]:
    rootfs = stage / "rootfs"
    if not rootfs.exists():
        return []
    result = []
    for src in rootfs.rglob("*"):
        if src.is_dir() and not any(src.iterdir()):
            result.append((src.relative_to(rootfs), 0o700 if str(src.relative_to(rootfs)).startswith(("var/lib", "run")) else 0o755))
    return result


def validate_stage(config_path: str, secrets_path: str | None = None) -> None:
    config, _, td, stage = prepare_stage(config_path, secrets_path, False)
    try:
        rendered = stage / "rendered"
        for nft in (rendered / "nftables").glob("*.nft"):
            run(["nft", "-c", "-f", str(nft)])
        mihomo = shutil.which("mihomo") or "/usr/local/bin/mihomo"
        if Path(mihomo).exists():
            validation_data = stage / "validation-mihomo"
            validation_data.mkdir(parents=True, exist_ok=True)
            providers = validation_data / "providers"
            providers.mkdir(parents=True, exist_ok=True)
            (providers / "main.yaml").write_text("proxies: []\n")
            run([mihomo, "-t", "-d", str(validation_data), "-f", str(rendered / "mihomo/config.yaml")])
        mosdns = shutil.which("mosdns") or "/usr/local/bin/mosdns"
        if Path(mosdns).exists():
            run([mosdns, "check", "-c", str(rendered / "mosdns/config.yaml")], check=False)
        for py in [stage / "rootfs/opt/bypass-router-web/app.py", *stage.glob("rootfs/usr/local/sbin/*")]:
            if py.is_file() and py.read_bytes().startswith(b"#!") and (b"python" in py.read_bytes()[:100] or py.suffix == ".py"):
                run([sys.executable, "-m", "py_compile", str(py)])
        node = shutil.which("node")
        if node:
            for script in sorted((stage / "rootfs/opt/bypass-router-web/static").glob("*.js")):
                run([node, "--check", str(script)])
        print("配置和项目静态校验通过")
    finally:
        td.cleanup()


OUTPUT_INDEX = ".routerctl-output.json"


def output_inventory(root: Path) -> dict:
    inventory = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"输出目录含特殊文件：{path}")
        if path != root / OUTPUT_INDEX:
            inventory[str(path.relative_to(root))] = None if path.is_dir() else sha256(path)
    return inventory


def generate(config_path: str, out: str) -> None:
    target = Path(os.path.abspath(out))
    if target.is_symlink() or Path.cwd().is_relative_to(target.resolve()):
        raise ValueError("不能覆盖符号链接、当前目录或其父目录")
    target.parent.mkdir(parents=True, exist_ok=True)
    config, _, td, stage = prepare_stage(config_path, None, False)
    with td, tempfile.TemporaryDirectory(dir=target.parent) as scratch:
        fresh = Path(scratch) / "rootfs"
        for src, rel, mode in stage_mapping(stage):
            copy_file(src, fresh / rel, mode)
        (fresh / "effective-config.json").write_text(json.dumps(public(config), ensure_ascii=False, indent=2) + "\n")
        (fresh / OUTPUT_INDEX).write_text(json.dumps(output_inventory(fresh)))
        previous = Path(scratch) / "previous"
        if target.exists():
            index = target / OUTPUT_INDEX
            if any(target.iterdir()) and (
                index.is_symlink() or not index.is_file()
                or output_inventory(target) != json.loads(index.read_text())
            ):
                raise ValueError("输出目录未受管理或内容有变更，请指定空目录")
            target.rename(previous)
        try:
            fresh.rename(target)
        except OSError:
            if previous.exists():
                previous.rename(target)
            raise
    print(f"已生成脱敏 rootfs：{target}")


def prefix_path(prefix: Path, rel: Path) -> Path:
    return prefix / rel


def backup_existing(prefix: Path, rels: list[Path], version: str) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = prefix_path(prefix, BACKUPS.relative_to("/")) / f"{stamp}-{version}"
    serial = 1
    while backup.exists():
        backup = prefix_path(prefix, BACKUPS.relative_to("/")) / f"{stamp}-{version}-{serial}"
        serial += 1
    backup.mkdir(parents=True, exist_ok=False)
    manifest_rel = MANIFEST.relative_to("/")
    if prefix_path(prefix, manifest_rel).exists():
        rels = list(rels) + [manifest_rel]
    checksums = {}
    for rel in sorted(set(rels)):
        src = prefix_path(prefix, rel)
        if not src.exists() or not src.is_file():
            continue
        dst = backup / "rootfs" / rel
        copy_file(src, dst, src.stat().st_mode & 0o777)
        checksums[str(rel)] = sha256(dst)
    meta = {"sha256": checksums, "installed": str(manifest_rel) in checksums}
    (backup / "files.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    if prefix == Path("/"):
        states = {u: run(["systemctl", "is-enabled", u], False).stdout.strip() for u in UNITS}
        (backup / "units.json").write_text(json.dumps(states, ensure_ascii=False, indent=2) + "\n")
        active = {u: run(["systemctl", "is-active", u], False).stdout.strip() == "active" for u in UNITS}
        (backup / "active-units.json").write_text(json.dumps(active) + "\n")
    return backup


def remove_files(prefix: Path, rels: list[Path]) -> None:
    for rel in rels:
        prefix_path(prefix, rel).unlink(missing_ok=True)


def stop_managed_services(prefix: Path) -> None:
    if prefix != Path("/"):
        return
    for unit in (
        "bypass-router-watchdog.timer", "bypass-router-provider-update.timer",
        "bypass-router-tproxy.service", "bypass-router-input-guard.service",
        "bypass-router-web.service", "adguardhome.service", "mosdns.service", "mihomo.service",
    ):
        run(["systemctl", "stop", unit], False)


def write_manifest(prefix: Path, version: str, entries: list[dict], backup: Path | None) -> None:
    path = prefix_path(prefix, MANIFEST.relative_to("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "version": version,
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "backup": str(backup) if backup else None,
        "files": entries,
    }, ensure_ascii=False, indent=2) + "\n")


def current_manifest(prefix: Path) -> dict:
    path = prefix_path(prefix, MANIFEST.relative_to("/"))
    return json.loads(path.read_text()) if path.exists() else {}


def apply(config_path: str, secrets_path: str, prefix: str, yes: bool, action: str) -> None:
    if not yes:
        raise SystemExit(f"{action} 会写入目标系统，请增加 --yes")
    target_prefix = Path(prefix).resolve()
    if target_prefix == Path("/"):
        if not shutil.which("dig"):
            raise RuntimeError("缺少 dig，请安装 bind9-dnsutils")
        if run(["/usr/bin/python3", "-c", "import yaml"], check=False).returncode:
            raise RuntimeError("系统 Python 缺少 PyYAML，请安装 python3-yaml")
    config, _, td, stage = prepare_stage(config_path, secrets_path, True)
    version = (ROOT / "VERSION").read_text().strip()
    mapping = stage_mapping(stage)
    directories = stage_directories(stage)
    old = current_manifest(target_prefix)
    old_rels = [Path(x["path"]) for x in old.get("files", [])]
    preserve = set()
    if action == "upgrade":
        for rel in DYNAMIC_FILES:
            path = target_prefix / rel
            if path.is_symlink():
                raise ValueError(f"运行文件不能为符号链接：{rel}")
            if path.is_file() and path.stat().st_size:
                preserve.add(rel)
    new_rels = {rel for _, rel, _ in mapping}
    backup = backup_existing(target_prefix, old_rels + list(new_rels), old.get("version", "unmanaged"))
    installed: list[dict] = []
    try:
        for rel, mode in directories:
            directory = prefix_path(target_prefix, rel)
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, mode)
        for src, rel, mode in mapping:
            dst = prefix_path(target_prefix, rel)
            if rel in preserve:
                dst.chmod(mode)
            else:
                copy_file(src, dst, mode)
            installed.append({"path": str(rel), "sha256": sha256(dst), "mode": oct(mode)})
        remove_files(target_prefix, [rel for rel in old_rels if rel not in new_rels])
        if target_prefix == Path("/"):
            venv = Path("/opt/bypass-router-web/venv")
            if not venv.exists():
                run([sys.executable, "-m", "venv", str(venv)])
            run([str(venv / "bin/pip"), "install", "-r", "/opt/bypass-router-web/requirements.txt"], timeout=300)
            run(["systemctl", "daemon-reload"])
            run(["sysctl", "--system"])
            for unit in UNITS:
                run(["systemctl", "enable", unit], False)
            for unit in ["mihomo", "mosdns", "adguardhome", "bypass-router-input-guard", "bypass-router-tproxy", "bypass-router-web"]:
                run(["systemctl", "restart", unit])
            run(["systemctl", "start", "bypass-router-watchdog.timer", "bypass-router-provider-update.timer"], False)
            if PROVIDER not in preserve:
                subscription = (target_prefix / PROVIDER_URL).read_text().strip()
                preview = run(["/usr/local/sbin/mihomo-subscription-manage", "preview", "--url", subscription])
                token = json.loads(preview.stdout).get("token")
                if not token:
                    raise RuntimeError("订阅预检未返回确认令牌")
                run(["/usr/local/sbin/mihomo-subscription-manage", "apply", "--token", token], timeout=120)
        write_manifest(target_prefix, version, installed, backup)
        print(f"{action}完成；版本 {version}；备份 {backup}")
    except Exception:
        stop_managed_services(target_prefix)
        restore_backup(target_prefix, backup, installed)
        raise
    finally:
        td.cleanup()


def restore_units(states: dict, installed: bool, active: dict | None = None) -> None:
    run(["systemctl", "daemon-reload"])
    failures = []

    def check(*args):
        try:
            run(["systemctl", *args], timeout=45)
        except (RuntimeError, OSError):
            failures.append(" ".join(args))

    for unit in UNITS:
        state = states.get(unit)
        if state == "enabled":
            check("enable", unit)
        elif state == "enabled-runtime":
            check("enable", "--runtime", unit)
        elif state == "disabled":
            check("disable", unit)
        # Older backups only record enablement, not live state.
        should_run = (active[unit] if active is not None else
                      installed and (not unit.endswith(".timer") or state in {"enabled", "enabled-runtime"}))
        if should_run:
            check("restart", unit)
            check("is-active", "--quiet", unit)
        elif run(["systemctl", "is-active", "--quiet", unit], False, timeout=45).returncode == 0:
            check("stop", unit)
    if failures:
        raise RuntimeError("备份文件已恢复，但服务状态恢复失败：" + ", ".join(failures))


def restore_backup(prefix: Path, backup: Path, partial: list[dict] | None = None) -> None:
    index = backup / "files.json"
    rootfs = backup / "rootfs"
    manifest = MANIFEST.relative_to("/")
    if not index.is_file():
        raise ValueError(f"备份缺少文件清单：{backup}")
    meta = json.loads(index.read_text())
    if isinstance(meta, list):  # Legacy backups have no content hashes.
        names = meta
        checksums = None
    elif isinstance(meta, dict) and isinstance(meta.get("sha256"), dict):
        checksums = meta["sha256"]
        names = list(checksums)
        if meta.get("installed") is not (str(manifest) in names):
            raise ValueError("备份安装状态与文件清单不一致")
    else:
        raise ValueError("备份清单格式错误")

    if not all(isinstance(name, str) for name in names):
        raise ValueError("备份文件名格式错误")
    backed = set(names)
    if len(backed) != len(names) or rootfs.is_symlink():
        raise ValueError("备份目录或清单无效")
    if str(manifest) not in backed and not re.fullmatch(
        r"\d{8}-\d{6}-unmanaged(?:-\d+)?", backup.name
    ):
        raise ValueError("备份缺少安装 manifest")
    actual = set()
    for src in rootfs.rglob("*"):
        if src.is_symlink():
            raise ValueError("备份包含符号链接")
        if src.is_file():
            actual.add(str(src.relative_to(rootfs)))
    if actual != backed:
        raise ValueError("备份文件与清单不一致")
    for name in names:
        digest = sha256(rootfs / name)
        if checksums is not None and digest != checksums[name]:
            raise ValueError(f"备份文件校验失败：{name}")
    if str(manifest) in backed:
        previous = json.loads((rootfs / manifest).read_text())
        if not isinstance(previous, dict) or not isinstance(previous.get("files"), list):
            raise ValueError("备份 manifest 无效")
    states = active = None
    if prefix == Path("/"):
        states = json.loads((backup / "units.json").read_text())
        if not isinstance(states, dict) or not all(isinstance(v, str) for v in states.values()):
            raise ValueError("备份服务状态无效")
        active_file = backup / "active-units.json"
        if active_file.exists():
            active = json.loads(active_file.read_text())
            if not isinstance(active, dict) or set(active) != set(UNITS) or not all(type(v) is bool for v in active.values()):
                raise ValueError("备份服务运行状态无效")

    current = current_manifest(prefix)
    managed = current.get("files", []) + (partial or [])
    for entry in managed:
        rel = Path(entry["path"])
        if rel.is_absolute() or ".." in rel.parts or not rel.parts:
            raise ValueError("安装 manifest 包含无效路径")
    for name in names:
        src = rootfs / name
        copy_file(src, prefix / name, src.stat().st_mode & 0o777)
    for entry in managed:
        if entry["path"] not in backed:
            (prefix / entry["path"]).unlink(missing_ok=True)
    if str(manifest) not in backed:
        (prefix / manifest).unlink(missing_ok=True)
    if states is not None:
        restore_units(states, str(manifest) in backed, active)


def rollback(prefix: str, backup: str | None, yes: bool) -> None:
    if not yes:
        raise SystemExit("回滚会覆盖已安装文件，请增加 --yes")
    target = Path(prefix).resolve()
    if backup:
        selected = Path(backup)
    else:
        manifest_backup = current_manifest(target).get("backup")
        if manifest_backup:
            selected = Path(manifest_backup)
        else:
            candidates = sorted(prefix_path(target, BACKUPS.relative_to("/")).glob("*"), key=lambda p: p.stat().st_mtime)
            if not candidates:
                raise SystemExit("没有可用备份")
            selected = candidates[-1]
    try:
        restore_backup(target, selected)
    except (ValueError, OSError, RuntimeError) as exc:
        raise SystemExit(f"回滚失败：{exc}") from exc
    print("已从备份恢复：", selected)


def uninstall(prefix: str, yes: bool) -> None:
    if not yes:
        raise SystemExit("卸载会删除项目管理的文件，请增加 --yes")
    target = Path(prefix).resolve()
    manifest = current_manifest(target)
    if not manifest:
        raise SystemExit("未找到安装 manifest")
    backup = backup_existing(target, [Path(x["path"]) for x in manifest.get("files", [])], manifest.get("version", "unknown"))
    if target == Path("/"):
        for unit in reversed(UNITS):
            run(["systemctl", "disable", "--now", unit], False)
    for entry in manifest.get("files", []):
        prefix_path(target, Path(entry["path"])).unlink(missing_ok=True)
    prefix_path(target, MANIFEST.relative_to("/")).unlink(missing_ok=True)
    print("卸载完成；恢复点：", backup)


def status(prefix: str) -> None:
    target = Path(prefix).resolve()
    manifest = current_manifest(target)
    if not manifest:
        print(json.dumps({"installed": False}, ensure_ascii=False))
        return
    drift = []
    for entry in manifest.get("files", []):
        path = prefix_path(target, Path(entry["path"]))
        if (not path.is_file() or path.is_symlink()
                or oct(path.stat().st_mode & 0o777) != entry["mode"]
                or (Path(entry["path"]) not in DYNAMIC_FILES and sha256(path) != entry["sha256"])):
            drift.append(entry["path"])
    data = {"installed": True, "version": manifest.get("version"), "drift": drift}
    if target == Path("/"):
        data["services"] = {u: run(["systemctl", "is-active", u], False).stdout.strip() for u in UNITS}
    print(json.dumps(data, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(prog="routerctl")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "generate"):
        p = sub.add_parser(name)
        p.add_argument("-c", "--config", default="config.json")
        if name == "validate":
            p.add_argument("-s", "--secrets")
        else:
            p.add_argument("-o", "--output", default="build/rootfs")
    p = sub.add_parser("wizard")
    p.add_argument("-c", "--config", default="config.json")
    p.add_argument("-s", "--secrets", default="secrets.json")
    p.add_argument("--install", action="store_true")
    p.add_argument("--bootstrap", action="store_true", help="安装缺失的系统依赖和核心二进制")
    p.add_argument("--prefix", default="/")
    p.add_argument("--yes", action="store_true")
    for name in ("install", "upgrade"):
        p = sub.add_parser(name)
        p.add_argument("-c", "--config", default="config.json")
        p.add_argument("-s", "--secrets", required=True)
        p.add_argument("--prefix", default="/")
        p.add_argument("--yes", action="store_true")
    p = sub.add_parser("rollback")
    p.add_argument("--prefix", default="/")
    p.add_argument("--backup")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("uninstall")
    p.add_argument("--prefix", default="/")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("status")
    p.add_argument("--prefix", default="/")
    args = parser.parse_args()
    if args.cmd == "validate":
        validate_stage(args.config, args.secrets)
    elif args.cmd == "generate":
        generate(args.config, args.output)
    elif args.cmd in {"install", "upgrade"}:
        apply(args.config, args.secrets, args.prefix, args.yes, args.cmd)
    elif args.cmd == "rollback":
        rollback(args.prefix, args.backup, args.yes)
    elif args.cmd == "uninstall":
        uninstall(args.prefix, args.yes)
    elif args.cmd == "status":
        status(args.prefix)
    elif args.cmd == "wizard":
        from .wizard import run_wizard
        run_wizard(args.config, args.secrets, args.install, args.yes, args.prefix, args.bootstrap)


if __name__ == "__main__":
    main()
