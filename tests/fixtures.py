"""
测试夹具：一次性 HOME 沙箱
CLI 子进程测试统一把 HOME 指向临时目录并在其中构造可复现的工具残留，
既保证测试绝不触碰真实 ~/.Trash 与真实工具数据，也让结果不依赖运行机器装了什么软件。
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import plistlib

import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = [sys.executable, "-m", "sea_otter.cli"]
DAY = 86400

# 仅保留系统目录：ps/mdfind/pgrep 仍可用，但 Homebrew / npm / 版本管理器里的 CLI 不会让
# 规则的 PATH 探测命中，保证夹具的“已卸载”状态与运行机器无关
HERMETIC_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

FILE_SUFFIXES = (".json", ".sqlite", ".db", ".plist", ".info", ".pub", ".lock", ".gguf")

SECRET_JSON = '{"access_token": "tok_fixture_abcdef123456", "api_key": "sk-fixture-abcdefghijklmnop"}\n'


def write(path, content=b""):
    """写文件并自动创建父目录 (content 为 bytes 或 str)"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(content, bytes) else "w"
    with open(path, mode) as f:
        f.write(content)
    return path


def age_tree(path, days):
    """把 path 自身及其全部子孙的 mtime/atime 设为 days 天前，模拟长期未使用的残留"""
    ts = time.time() - days * DAY
    for root, dirs, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(root, name), (ts, ts))
        for name in dirs:
            os.utime(os.path.join(root, name), (ts, ts))
    os.utime(path, (ts, ts))


def make_read_only_parent(path):
    """让目录不可写 (r-x)，使其中条目无法被重命名移走 (用于模拟移动失败)"""
    read_only = stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    os.chmod(path, read_only)


def restore_writable(path):
    os.chmod(path, stat.S_IRWXU)


def load_builtin_rules():
    rules = []
    for rf in sorted(os.listdir(os.path.join(REPO_ROOT, "rules"))):
        if rf.endswith(".yaml"):
            with open(os.path.join(REPO_ROOT, "rules", rf), "r", encoding="utf-8") as f:
                rules.append(yaml.safe_load(f))
    return rules


def materialize_rule(rule, home, age_days=30):
    """
    按规则声明在沙箱 HOME 内创建对应的残留文件。只处理 ~/ 相对路径，绝不触碰家目录之外的位置；
    含通配符的路径去掉通配符后落地 (Cherry*Studio -> CherryStudio)。
    """
    created = []
    for cat, items in rule.get("targets", {}).items():
        if not isinstance(items, list):
            continue
        entries = list(items)
        for item in items:
            entries.extend(item.get("sub_targets", []) if isinstance(item, dict) else [])
        for entry in entries:
            raw = entry.get("path", "") if isinstance(entry, dict) else ""
            if not raw.startswith("~/") or not raw[2:].strip():
                continue
            rel = raw[2:].replace("*", "")
            full = os.path.join(home, rel)
            if rel.lower().endswith(FILE_SUFFIXES):
                if cat == "credentials" and rel.lower().endswith(".json"):
                    write(full, SECRET_JSON)
                elif rel.lower().endswith(".gguf"):
                    write(full, b"GGUF\x00\x00\x00\x03fixture_weights")
                else:
                    write(full, b"fixture")
            else:
                write(os.path.join(full, "fixture.bin"), b"\x00" * 512)
            created.append(full)
    if age_days:
        # 按家目录一级目录去重后整体做旧，模拟“软件卸载后长期未动”的残留
        tops = {os.path.join(home, os.path.relpath(p, home).split(os.sep)[0]) for p in created}
        for top in tops:
            age_tree(top, age_days)
    return created


DEFAULT_TOOLS = (
    "codex", "claude-code", "bolt", "windsurf", "trae", "cursor", "zed", "warp",
    "ollama", "hermes", "lm-studio", "cherry-studio", "workbuddy", "gemini-antigravity",
)


def build_fake_home(tool_ids=None, age_days=30):
    """
    构造一个可复现的沙箱 HOME：
      • 按 tool_ids 物化对应内置规则的残留 (默认一组 CLI/GUI 工具) 并整体做旧
      • 追加各专项模式所需的特征：幽灵目录、骨架空目录、停用测试通道、本地模型、
        含 Info.plist 的孤儿目录、明文凭据文件
    返回 (temp_root, home)。调用方负责 shutil.rmtree(temp_root)。
    """
    temp_root = tempfile.mkdtemp(prefix="sea_otter_home_")
    home = os.path.join(temp_root, "home")
    app_support = os.path.join(home, "Library", "Application Support")
    os.makedirs(app_support)

    tool_ids = DEFAULT_TOOLS if tool_ids is None else tool_ids
    wanted = set(tool_ids)
    for rule in load_builtin_rules():
        if rule.get("id") in wanted:
            materialize_rule(rule, home, age_days=age_days)

    # 根目录幽灵与骨架空目录 (RootOrphanScanner 按名称模式判定，不做旧也能命中 L1)
    write(os.path.join(app_support, "(null)", "junk.dat"), b"bug")
    write(os.path.join(app_support, "default.store"), b"coredata")
    os.makedirs(os.path.join(app_support, "EmptySkeletonApp", "a", "b"))
    age_tree(os.path.join(app_support, "(null)"), age_days)
    age_tree(os.path.join(app_support, "default.store"), age_days)

    # 多通道：Chrome 正式版近期活跃，Canary 超过 90 天未启动
    chrome_stable = os.path.join(app_support, "Google", "Chrome")
    write(os.path.join(chrome_stable, "Local State"), "{}")
    canary = os.path.join(app_support, "Google", "Chrome Canary")
    write(os.path.join(canary, "Default", "Preferences"), "{}")
    age_tree(canary, 120)

    # 本地端侧模型权重
    write(os.path.join(home, ".lmstudio", "models", "fixture-model.gguf"), b"GGUF\x00\x00\x00\x03fixture_weights")
    age_tree(os.path.join(home, ".lmstudio", "models"), age_days)

    # 含 Info.plist、对应应用未安装的孤儿目录 -> AssociationEngine Tier 1
    ghost_app = os.path.join(app_support, "com.example.ghostapp")
    write(os.path.join(ghost_app, "data.bin"), b"orphan")
    with open(os.path.join(ghost_app, "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "com.example.ghostapp", "CFBundleName": "Ghost App"}, f)
    age_tree(ghost_app, age_days)

    # 明文凭据 (供 --secrets 审计)
    write(os.path.join(home, ".codex", "auth.json"), SECRET_JSON)
    age_tree(os.path.join(home, ".codex", "auth.json"), age_days)

    os.makedirs(os.path.join(home, ".config", "sea-otter", "rules"))
    return temp_root, home


def write_user_rule(home, filename, rule_text):
    return write(os.path.join(home, ".config", "sea-otter", "rules", filename), rule_text)


def run_cli(home, *args, stdin=subprocess.DEVNULL, timeout=120, extra_env=None):
    """在沙箱 HOME 中执行 sea-otter CLI 子进程，返回 CompletedProcess (text 模式)"""
    env = {
        "HOME": home,
        "PATH": HERMETIC_PATH,
        "PYTHONPATH": REPO_ROOT + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""),
        "NO_COLOR": "1",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run([*CLI, *args], env=env, stdin=stdin, capture_output=True, text=True, timeout=timeout)


def cleanup(temp_root):
    """删除沙箱；对测试中故意设为只读的目录先恢复权限"""
    for root, dirs, _files in os.walk(temp_root):
        for d in dirs:
            p = os.path.join(root, d)
            try:
                if not os.access(p, os.W_OK):
                    restore_writable(p)
            except OSError:
                pass
    shutil.rmtree(temp_root, ignore_errors=True)
