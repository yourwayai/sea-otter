"""
安全防线与保护策略模块 (Safety Guard)
确保不会误删系统关键目录、用户工作区或 Git 仓库。
"""

import os
import re
import glob
import fnmatch
from collections import deque
from typing import Tuple, List, Optional

from enum import Enum

class RiskLevel(str, Enum):
    """
    四级安全防护矩阵定义 (Four-Tier Safety Risk Matrix)
    """
    L1_SAFE = "L1_SAFE"          # 极低风险 (Zero-Impact Junk): 空锁、散落图片、(null) 目录，默认勾选归档
    L2_ORPHAN = "L2_ORPHAN"      # 明确已卸载 (Orphaned Apps): 软件已删除的孤儿配置，默认勾选隔离
    L3_IN_USE = "L3_IN_USE"      # 在用软件减负 (Bloatware/Cache): 正在使用的软件模型/缓存，默认不勾选，提示确认
    L4_DANGER = "L4_DANGER"      # 绝对系统红线 (Protected System): 系统原生关键库、工程资产，硬编码阻断

# 风险级别中文语义与说明
RISK_LEVEL_LABELS = {
    RiskLevel.L1_SAFE: "极低风险 (Zero-Impact Junk)",
    RiskLevel.L2_ORPHAN: "明确已卸载 (Orphaned Apps)",
    RiskLevel.L3_IN_USE: "在用软件减负 (Bloatware/Cache)",
    RiskLevel.L4_DANGER: "绝对系统红线 (Protected System)",
}

# 系统核心保护目录（绝对路径）
PROTECTED_SYSTEM_PATHS = {
    "/",
    "/System",
    "/Library",
    "/usr",
    "/usr/bin",
    "/usr/local",
    "/usr/local/bin",
    "/opt",
    "/Applications",
    "/bin",
    "/sbin",
    "/private",
    "/etc",
    "/var",
}

# 系统红线库 (System Redline Vault): 绝对禁止触碰的原生关键服务与权限数据库
SYSTEM_REDLINE_BASENAMES = {
    "com.apple.TCC",             # 隐私与权限核心数据库 (麦克风/摄像头/完全磁盘访问)
    "AddressBook",               # 系统联系人数据库
    "CallHistoryDB",             # 通话记录数据库
    "CloudDocs",                 # iCloud 云盘元数据与同步层
    "Keychain",                  # 系统钥匙串 (兼容旧命名)
    "Keychains",                 # 系统钥匙串真实目录 (~/Library/Keychains/login.keychain-db)
    "com.apple.sharedfilelist",  # 系统共享与快速访问列表
    "Safari",                    # 原生浏览器关键偏好
    "Mail",                      # 原生邮件库
    "Photos",                    # 原生相册元数据
}

# 用户 ~/Library 直属的原生用户数据存储。名称较通用 (Messages/Accounts/Cookies...)，
# 因此仅在 ~/Library/<名称> 这一层匹配，避免误伤第三方容器内的同名业务目录。
USER_LIBRARY_REDLINE_BASENAMES = {
    "Keychains",
    "Mobile Documents",          # iCloud 云盘实际文件 (com~apple~CloudDocs)
    "Messages",                  # iMessage 信息与附件
    "Calendars",
    "Reminders",
    "Accounts",                  # 系统 Internet 账户与令牌
    "Cookies",
    "Metadata",                  # Spotlight 元数据索引
    "Suggestions",
}

# 开发者核心资产 (家目录隐藏目录)：SSH/GPG 密钥、云凭证、K8s 配置等。
# 无论规则如何声明，目标等于该目录或位于其内部时一律阻断。
PROTECTED_HOME_TREES = {
    ".ssh",
    ".gnupg",
    ".pgp",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    os.path.join(".config", "sea-otter"),  # sea-otter 自身的用户规则目录
}

# 仅阻断“目标恰好是该路径”的家目录文件/目录 (其子目录仍可由规则按需声明)
PROTECTED_HOME_ENTRIES = {
    ".netrc",
    ".config",
    ".local",
    ".zshrc", ".zshenv", ".zprofile", ".zlogin",
    ".bashrc", ".bash_profile", ".bash_login", ".profile",
    ".gitconfig",
    ".hgrc",
}

# 近期写入守卫窗口 (天)：目标所属软件在窗口内仍有文件写入，却未在已知安装位置探测到软件时，
# 不得判定为“明确已卸载”(L2)，至少按 L3 处理且不默认勾选。
RECENT_WRITE_WINDOW_DAYS = 7

# 用户主目录核心保护目录
def get_protected_user_roots() -> List[str]:
    home = os.path.expanduser("~")
    return [
        home,
        os.path.join(home, "Desktop"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Downloads"),
        os.path.join(home, "Pictures"),
        os.path.join(home, "Music"),
        os.path.join(home, "Movies"),
        os.path.join(home, "Applications"),
        os.path.join(home, "Library"),
    ]

def normalize_path(path: str) -> str:
    """展开并标准化路径"""
    return os.path.abspath(os.path.expanduser(path))

def is_protected_home_asset(path: str) -> Tuple[bool, str]:
    """
    检查路径是否落在开发者核心资产内 (SSH/GPG 密钥、云凭证、shell 配置、sea-otter 自身规则目录等)。
    这类资产与“软件是否已卸载”无关，任何规则都不得将其声明为清理目标。
    返回: (is_protected: bool, reason: str)
    """
    normalized = normalize_path(path)
    home = os.path.expanduser("~")
    if normalized != home and not normalized.startswith(home + os.sep):
        return False, ""

    rel = normalized[len(home) + 1:] if normalized != home else ""
    if not rel:
        return False, ""
    for tree in PROTECTED_HOME_TREES:
        tree_norm = normalize_path(os.path.join(home, tree))
        if normalized == tree_norm or normalized.startswith(tree_norm + os.sep):
            return True, f"命中开发者核心资产保护目录: ~/{tree}"
    if rel in PROTECTED_HOME_ENTRIES:
        return True, f"命中开发者核心资产保护路径: ~/{rel}"
    return False, ""

WORKSPACE_INDICATORS = {".git", ".svn", ".hg", ".obsidian"}

# 嵌套工程资产探测边界：最多向下探查 WORKSPACE_SCAN_MAX_DEPTH 层目录，
# 单次最多访问 WORKSPACE_SCAN_MAX_DIRS 个目录，避免超大目录树拖慢扫描。
WORKSPACE_SCAN_MAX_DEPTH = 3
WORKSPACE_SCAN_MAX_DIRS = 2000
WORKSPACE_SCAN_SKIP_DIRS = {"node_modules", "__pycache__"}

def contains_workspace_or_repo(path: str) -> Tuple[bool, str]:
    """检查指定路径自身或其内部（含嵌套子目录，限定深度）是否是 Git/SVN/Obsidian 等工作区资产"""
    normalized = normalize_path(path)
    if not os.path.exists(normalized):
        return False, ""
    
    # 路径本身就是版本控制或笔记库标识
    base = os.path.basename(normalized)
    if base in WORKSPACE_INDICATORS:
        return True, base
        
    if not os.path.isdir(normalized):
        return False, ""

    # 广度优先向下探测嵌套工程资产（跳过符号链接，不跟随以避免越界与环路）
    queue = deque([(normalized, 0)])
    visited_dirs = 0
    while queue and visited_dirs < WORKSPACE_SCAN_MAX_DIRS:
        current, depth = queue.popleft()
        visited_dirs += 1
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.name in WORKSPACE_INDICATORS:
                        return True, entry.name
                    if depth + 1 > WORKSPACE_SCAN_MAX_DEPTH:
                        continue
                    if entry.name in WORKSPACE_SCAN_SKIP_DIRS:
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            queue.append((entry.path, depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    return False, ""

# 系统红线服务在 ~/Library 下可能出现的宿主目录，用于限定红线匹配范围，
# 避免把普通应用自建的同名子目录（如 .../SomeApp/Mail）误判为 Apple 原生服务。
LIBRARY_REDLINE_CONTAINERS = {
    "Application Support",
    "Containers",
    "Group Containers",
    "Caches",
    "Preferences",
    "Saved Application State",
    "HTTPStorages",
    "WebKit",
}

# Library 下可能存放 com.apple.* 原生系统配置/容器/缓存的宿主目录
APPLE_NATIVE_CONTAINER_DIRS = {
    "Application Support",
    "Containers",
    "Group Containers",
    "Preferences",
    "Caches",
}

def is_system_redline_path(path: str) -> Tuple[bool, str]:
    """
    检查路径是否命中了 macOS 系统红线服务或核心系统组件 (L4 硬编码保护)
    仅在 macOS Library 关键目录层级内匹配红线服务名，避免误伤普通应用内的同名子目录。
    """
    normalized = normalize_path(path)
    base = os.path.basename(normalized)
    parts = [p for p in normalized.split(os.sep) if p]

    # 1. 在 Library 关键目录层级内匹配红线服务名：
    #    形如 <...>/Library/<红线服务> 或 <...>/Library/<宿主目录>/<红线服务>[/...]
    for idx, part in enumerate(parts):
        if part != "Library" or idx + 1 >= len(parts):
            continue
        direct_child = parts[idx + 1]
        if direct_child in SYSTEM_REDLINE_BASENAMES:
            return True, f"命中绝对系统红线服务: {direct_child}"
        if direct_child in LIBRARY_REDLINE_CONTAINERS and idx + 2 < len(parts):
            service = parts[idx + 2]
            if service in SYSTEM_REDLINE_BASENAMES:
                return True, f"命中绝对系统红线子路径: {service}"

    # 2. 拦截 Library 关键容器下的 com.apple.* 原生系统级配置/容器/缓存
    for idx, part in enumerate(parts):
        if part != "Library" or idx + 2 >= len(parts):
            continue
        container = parts[idx + 1]
        if container not in APPLE_NATIVE_CONTAINER_DIRS:
            continue
        child = parts[idx + 2]
        if child.startswith("com.apple."):
            return True, f"命中 Apple 系统原生服务配置: {child}"
        if container == "Group Containers" and child.startswith("group.com.apple."):
            return True, f"命中 Apple 系统原生服务配置: {child}"

    # 3. 兜底拦截任意层级 com.apple.* 位于 Application Support 内
    if base.startswith("com.apple.") and "Application Support" in parts:
        return True, f"命中 Apple 系统原生服务配置: {base}"

    # 4. 用户 ~/Library 直属的原生用户数据存储 (Keychains / Mobile Documents / Messages ...)
    user_library = os.path.join(os.path.expanduser("~"), "Library")
    if normalized.startswith(user_library + os.sep):
        direct_child = normalized[len(user_library) + 1:].split(os.sep)[0]
        if direct_child in USER_LIBRARY_REDLINE_BASENAMES:
            return True, f"命中绝对系统红线服务: {direct_child}"

    return False, ""

def validate_target_safety(target_path: str, rule_safety: Optional[dict] = None) -> Tuple[bool, str]:
    """
    全面校验目标路径清理的安全性 (严格实施零误伤防线)
    返回: (is_safe: bool, reason: str)
    """
    normalized = normalize_path(target_path)

    # 1. 系统核心路径防线
    if normalized in PROTECTED_SYSTEM_PATHS:
        return False, f"拒绝清理系统核心根路径: {normalized}"

    # 2. 用户家目录及其一级核心系统目录保护
    protected_user_roots = get_protected_user_roots()
    if normalized in protected_user_roots:
        return False, f"拒绝清理受保护的用户根目录: {normalized}"

    # 3. 根路径层级过浅保护（如 /Users/xxx、/Volumes/External 卷根本身）
    parts = [p for p in normalized.split(os.sep) if p]
    if len(parts) <= 2:
        return False, f"路径层级过浅，存在全盘删除风险: {normalized}"

    # 4. 系统红线库 (System Redline Vault) 强阻断
    is_redline, redline_reason = is_system_redline_path(normalized)
    if is_redline:
        return False, f"触发系统红线硬白名单保护: {redline_reason}"

    # 4b. 开发者核心资产 (SSH 密钥 / 云凭证 / shell 配置) 绝对阻断
    is_home_asset, home_asset_reason = is_protected_home_asset(normalized)
    if is_home_asset:
        return False, f"触发开发者核心资产硬白名单保护: {home_asset_reason}"

    # 5. 规则特定的排除路径 (exclude_paths)
    if rule_safety:
        exclude_paths = rule_safety.get("exclude_paths", [])
        for ex in exclude_paths:
            ex_norm = normalize_path(ex)
            # 如果目标路径与排除路径完全匹配，或者目标路径在排除路径内部，或者目标路径是排除路径的父目录
            if normalized == ex_norm or normalized.startswith(ex_norm + os.sep) or ex_norm.startswith(normalized + os.sep):
                return False, f"命中了规则中配置的严格排除路径: {ex}"
            if "*" in ex_norm:
                if fnmatch.fnmatch(normalized, ex_norm):
                    return False, f"命中了规则中配置的严格排除路径: {ex}"
                # 如果排除路径包含通配符，且磁盘上存在的匹配文件位于当前目标目录内部，则阻断父目录整体删除
                for matched_ex in glob.glob(ex_norm):
                    if matched_ex == normalized or matched_ex.startswith(normalized + os.sep):
                        return False, f"命中了规则中配置的严格排除路径 (内部包含受保护文件): {ex}"

    # 6. 代码工程与工作区“强制免疫”（.git / .svn / .obsidian）
    protect_git = True
    protect_workspaces = True
    if rule_safety is not None:
        protect_git = rule_safety.get("protect_git_repos", True)
        protect_workspaces = rule_safety.get("protect_workspaces", True)

    if protect_git or protect_workspaces:
        has_ws, ind_name = contains_workspace_or_repo(normalized)
        if has_ws:
            return False, f"检测到工作区/工程资产 ({ind_name})，强制免疫阻断清理: {normalized}"

    return True, "安全校验通过"

def format_recent_write_age(recent_write_days: float) -> str:
    """把“距最近一次写入的天数”格式化为便于终端阅读的相对时间"""
    hours = recent_write_days * 24
    if hours < 1:
        return "1 小时内"
    if hours < 24:
        return f"约 {int(hours)} 小时前"
    return f"约 {int(recent_write_days)} 天前"

def assess_risk_level(
    target_path: str,
    software_status: str,
    rule_safety: Optional[dict] = None,
    is_model_weight: bool = False,
    contains_secrets: bool = False,
    category: str = "",
    declared_risk_level: Optional[str] = None,
    recent_write_days: Optional[float] = None,
) -> Tuple[RiskLevel, bool, str]:
    """
    四级安全防护矩阵综合仲裁器 (Four-Tier Safety Risk Arbiter)
    返回: (risk_level: RiskLevel, is_safe: bool, reason: str)

    矩阵定义:
      • L1 (极低风险): 空锁、散落图片、(null) 目录、纯日志/下载缓存，默认勾选归档
      • L2 (明确已卸载): 软件已删除的孤儿配置/历史数据，默认勾选隔离
      • L3 (在用软件减负): 正在使用的软件模型/缓存/工作区，默认不勾选，提示确认
      • L4 (绝对系统红线): 系统原生关键库、工作区Git工程、正在运行的进程，硬编码阻断

    recent_write_days: 目标所属软件最近一次文件写入距今天数 (可选)。提供时启用近期写入守卫：
    软件未在已知安装位置被探测到，但窗口内仍有写入，说明安装渠道超出规则探测范围
    (版本管理器 / 内嵌于其它 App / 应用改名)，此时绝不下发 L1/L2 默认勾选。
    """
    normalized = normalize_path(target_path)
    base_name = os.path.basename(normalized)

    # 1. 优先校验绝对红线 (L4 绝对系统红线)
    is_safe, safety_reason = validate_target_safety(normalized, rule_safety=rule_safety)
    if not is_safe:
        return RiskLevel.L4_DANGER, False, safety_reason

    # 2. 进程活跃锁定：运行中的软件归为 L4 阻断
    if software_status == "running":
        return RiskLevel.L4_DANGER, False, "软件正在运行中，安全防线强制锁定保护"

    # 2b. 近期写入守卫 (Recent-Write Guard)：未探测到安装却仍有写入 -> 疑似在用，至少 L3
    if (
        recent_write_days is not None
        and recent_write_days < RECENT_WRITE_WINDOW_DAYS
        and software_status != "installed"
    ):
        return (
            RiskLevel.L3_IN_USE,
            True,
            f"未在已知位置探测到软件，但近 {RECENT_WRITE_WINDOW_DAYS} 天内有写入记录 "
            f"({format_recent_write_age(recent_write_days)})，疑似仍在使用 (需确认)",
        )

    # 3. 显式指定的规则风险等级校验（如果规则显式指定了且不是 L4）
    if declared_risk_level:
        try:
            matched_level = RiskLevel(declared_risk_level)
            if matched_level == RiskLevel.L4_DANGER:
                return RiskLevel.L4_DANGER, False, "规则声明为 L4 绝对红线"
            # 规则指定 L1/L2/L3 时：如果是已安装在用软件，安全降级至最少 L3
            if software_status == "installed" and matched_level in [RiskLevel.L1_SAFE, RiskLevel.L2_ORPHAN]:
                return RiskLevel.L3_IN_USE, True, "软件处于已安装在用状态，执行在用软件减负 (需明确确认)"
            return matched_level, True, RISK_LEVEL_LABELS[matched_level]
        except ValueError:
            pass

    # 4. L1 判定：极低风险项 (Bug 幽灵目录、历史散落单文件、死锁标记、骨架空目录)
    is_ghost_pattern = (
        bool(re.match(r"^(\(null\)|undefined|null|none|\s+)$", base_name, re.IGNORECASE))
        or base_name.startswith(".ACCC_Lock")
        or base_name.startswith(".ADCS_Lock")
        or base_name.startswith("2052-TM")
        or base_name.startswith("default.store")
        or category in ["ghost", "skeleton", "locks", "temp_images"]
    )
    if is_ghost_pattern:
        return RiskLevel.L1_SAFE, True, "极低风险冗余 (代码Bug/散落锁/引导图/骨架空目录，默认勾选)"

    # 5. L3 判定：在用软件减负 (端侧大模型、包含密钥凭证、或宿主软件仍在安装使用)
    if software_status == "installed":
        reason = "软件正在使用中，属于在用软件减负 (需用户确认)"
        if is_model_weight:
            reason = "端侧大模型/权重文件，属于在用软件减负 (需用户确认)"
        elif contains_secrets:
            reason = "包含敏感认证凭证 (Token/Key)，需显式授权确认"
        return RiskLevel.L3_IN_USE, True, reason

    if is_model_weight:
        return RiskLevel.L3_IN_USE, True, "本地模型权重文件 (需用户确认)"

    # 6. L2 判定：明确已卸载的孤儿配置 (Orphaned Apps)
    if software_status == "orphaned":
        if contains_secrets:
            return RiskLevel.L2_ORPHAN, True, "明确已卸载软件的孤儿残留 (⚠️ 含敏感凭据，需备份或 --include-secrets 授权)"
        return RiskLevel.L2_ORPHAN, True, "明确已卸载软件的历史孤儿残留 (默认勾选隔离)"

    if contains_secrets:
        return RiskLevel.L3_IN_USE, True, "包含敏感认证凭证 (Token/Key，需显式授权确认)"

    # 默认兜底：无法确认软件安装状态时保守按 L3 处理，绝不默认勾选
    return RiskLevel.L3_IN_USE, True, "无法确认软件安装状态，按在用软件保守处理 (需确认)"

