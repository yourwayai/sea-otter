"""
根目录散落与幽灵探测引擎 (RootOrphanScanner)
直击存储根节点，捕获 (null) 幽灵目录、历史解包单图、CoreData 违规库、死锁标记与骨架空目录。
"""

import os
import re
from typing import List, Optional, Tuple

from sea_otter.safety import (
    RiskLevel,
    WORKSPACE_INDICATORS,
    assess_risk_level,
    is_system_redline_path,
    normalize_path,
    validate_target_safety,
)
from sea_otter.scanner.common import compute_path_size_and_count
from sea_otter.scanner.models import TargetMatch, ToolScanReport


class RootOrphanScanner:
    """
    跨平台代码 Bug 与根目录散落探测引擎 (RootOrphanScanner)
    专门探测 ~/Library/Application Support/ 等存储根目录直属节点的：
      1. 异常空指针/Bug 命名目录或文件: ^(\\(null\\)|undefined|null|none|\\s+)$
      2. 根目录散落的历史解包单文件 (如 2052-TM1000*.png, default.store)
      3. 过期隐藏死锁标记 (如 .ACCC_Lock, .ADCS_Lock)
      4. 大小 < 64KB 且递归子孙项全空的骨架空目录 (Skeleton Dirs)
    """

    DEFAULT_ROOTS = ["~/Library/Application Support"]
    SKELETON_MAX_BYTES = 64 * 1024  # 64 KB
    IGNORED_ROOT_ENTRIES = {".DS_Store", ".localized", ".Trash", ".Spotlight-V100", ".fseventsd"}

    # macOS 系统原生目录白名单，避免将其空目录误判为可清理骨架空目录
    MACOS_SYSTEM_APP_SUPPORT_DIRS = {
        "Animoji",
        "App Store",
        "AskPermission",
        "CallHistoryTransactions",
        "Console",
        "CoreParsec",
        "CrashReporter",
        "DifferentialPrivacy",
        "DiskImages",
        "Dock",
        "FaceTime",
        "FileProvider",
        "Knowledge",
        "MobileSync",
        "Motion",
        "Music",
        "Podcasts",
        "Preview",
        "Quick Look",
        "SyncedPreferences",
        "SyncServices",
        "System Preferences",
        "TV",
        "TrustedPeersHelper",
        "accountsd",
        "familycircled",
        "homeenergyd",
        "icdd",
        "iCloud",
        "locationaccessstored",
        "syncdefaultsd",
        "transparencyd",
        "videosubscriptionsd",
    }

    ABNORMAL_NAME_REGEX = re.compile(r"^(\(null\)|undefined|null|none|\s+)$", re.IGNORECASE)

    DEAD_LOCK_PATTERNS: List[Tuple[re.Pattern, str]] = [
        (re.compile(r"^\.(ACCC|ADCS)_Lock.*$", re.IGNORECASE), "Adobe 历史零字节隐藏死锁标记"),
        (re.compile(r"^\..+_Lock$", re.IGNORECASE), "根目录过期隐藏死锁标记"),
        (re.compile(r"^.*\.(lock|lck)$", re.IGNORECASE), "根目录残留锁文件"),
    ]

    SCATTERED_FILE_PATTERNS: List[Tuple[re.Pattern, str, str]] = [
        (
            re.compile(r"^2052-TM\d+.*\.(png|jpg|jpeg|bmp|gif|ico)$", re.IGNORECASE),
            "历史跨平台安装包解包残留的引导图片",
            "temp_images",
        ),
        (
            re.compile(r"^2052-TM.*$", re.IGNORECASE),
            "历史跨平台安装包解包残留单文件",
            "temp_images",
        ),
        (
            re.compile(r"^default\.store(-shm|-wal)?$", re.IGNORECASE),
            "CoreData 根目录违规落盘数据库残留",
            "ghost",
        ),
    ]

    def __init__(self, roots: Optional[List[str]] = None):
        self.roots = roots if roots is not None else list(self.DEFAULT_ROOTS)

    @staticmethod
    def _compute_entry_size_and_count(path: str) -> Tuple[int, int]:
        """计算条目体积与文件数（委托至共享 os.scandir 高速统计工具）"""
        return compute_path_size_and_count(path)

    @classmethod
    def inspect_skeleton_dir(cls, dirpath: str) -> Tuple[bool, int, int]:
        """
        检测目录是否为骨架空目录 (Skeleton Dir)：
        大小 < 64KB 且递归子孙项中不含任何真实业务文件（仅允许空子目录或 Finder .DS_Store）。
        返回: (is_skeleton, total_size_bytes, file_count)
        """
        if not os.path.isdir(dirpath) or os.path.islink(dirpath):
            return False, 0, 0
        if os.path.basename(os.path.normpath(dirpath)) in WORKSPACE_INDICATORS:
            return False, 0, 0

        total_size = 0
        total_files = 0
        stack = [dirpath]

        try:
            while stack:
                current = stack.pop()

                with os.scandir(current) as it:
                    for entry in it:
                        # 单次遍历过程中直接识别工作区标识，避免对每个子目录重复触发 contains_workspace_or_repo
                        if entry.name in WORKSPACE_INDICATORS:
                            return False, 0, 0
                        if entry.is_symlink():
                            return False, 0, 0
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            try:
                                st_size = entry.stat(follow_symlinks=False).st_size
                            except OSError:
                                return False, 0, 0
                            total_size += st_size
                            total_files += 1
                            if entry.name != ".DS_Store":
                                return False, 0, 0
                            if total_size >= cls.SKELETON_MAX_BYTES:
                                return False, 0, 0
        except OSError:
            return False, 0, 0

        if total_size < cls.SKELETON_MAX_BYTES:
            return True, total_size, total_files
        return False, 0, 0

    def _build_l1_match(
        self,
        entry_path: str,
        category: str,
        description: str,
        size_bytes: int,
        file_count: int,
        ghost_type: str,
    ) -> Optional[TargetMatch]:
        """通过四级安全矩阵校验并构造 L1 TargetMatch"""
        risk_lvl, is_safe, reason = assess_risk_level(
            target_path=entry_path,
            software_status="orphaned",
            category=category,
        )
        if not is_safe or risk_lvl == RiskLevel.L4_DANGER:
            return None

        return TargetMatch(
            category=category,
            raw_path=entry_path,
            resolved_path=entry_path,
            description=description,
            size_bytes=size_bytes,
            file_count=file_count,
            contains_secrets=False,
            is_model_weight=False,
            default_selected=True,
            is_safe=is_safe,
            safety_reason=reason,
            risk_level=risk_lvl.value if isinstance(risk_lvl, RiskLevel) else str(risk_lvl),
            prunable=False,
            regenerable=False,
            ghost_type=ghost_type,
            tool_id="root-orphans",
            tool_name="根目录散落与幽灵残留 (Root Orphans)",
        )

    def _classify_root_entry(self, entry: os.DirEntry) -> Optional[TargetMatch]:
        """对根目录下的单个直属条目进行 Bug/散落/死锁/骨架空目录分类探测"""
        name = entry.name
        path = entry.path

        if name in self.IGNORED_ROOT_ENTRIES:
            return None

        # 绝对系统红线与工作区前置过滤
        is_redline, _ = is_system_redline_path(path)
        if is_redline:
            return None
        is_safe, _ = validate_target_safety(path)
        if not is_safe:
            return None

        # 1. 异常 Bug 命名目录或文件: ^(\(null\)|undefined|null|none|\s+)$
        if self.ABNORMAL_NAME_REGEX.match(name):
            size, count = self._compute_entry_size_and_count(path)
            kind = "目录" if entry.is_dir(follow_symlinks=False) else "文件"
            return self._build_l1_match(
                entry_path=path,
                category="ghost",
                description=f"跨平台代码空指针/异常命名 Bug 产生的幽灵{kind} ({repr(name)})",
                size_bytes=size,
                file_count=count,
                ghost_type="bug_name",
            )

        # 2. 过期隐藏死锁标记 (支持文件或空锁目录/套接字)
        for pat, desc in self.DEAD_LOCK_PATTERNS:
            if pat.match(name):
                size, count = self._compute_entry_size_and_count(path)
                return self._build_l1_match(
                    entry_path=path,
                    category="locks",
                    description=f"{desc} ({name})",
                    size_bytes=size,
                    file_count=count,
                    ghost_type="dead_lock",
                )

        # 3. 根目录散落的历史解包单文件与违规落盘库
        if entry.is_file(follow_symlinks=False) or entry.is_symlink():
            for pat, desc, cat in self.SCATTERED_FILE_PATTERNS:
                if pat.match(name):
                    size, count = self._compute_entry_size_and_count(path)
                    return self._build_l1_match(
                        entry_path=path,
                        category=cat,
                        description=f"{desc} ({name})",
                        size_bytes=size,
                        file_count=count,
                        ghost_type="scattered_file",
                    )

        # 4. 骨架空目录探测 (大小 < 64KB 且子孙项全空)
        if entry.is_dir(follow_symlinks=False):
            if name in self.MACOS_SYSTEM_APP_SUPPORT_DIRS or name.startswith(".") or name.startswith("com.apple."):
                return None
            is_skeleton, sk_size, sk_count = self.inspect_skeleton_dir(path)
            if is_skeleton:
                return self._build_l1_match(
                    entry_path=path,
                    category="skeleton",
                    description=f"骨架空目录 (< 64KB 且子孙项全空，如历史空预设目录 {name})",
                    size_bytes=sk_size,
                    file_count=sk_count,
                    ghost_type="skeleton_dir",
                )

        return None

    def scan(self) -> ToolScanReport:
        """执行存储根目录散落与幽灵残留扫描"""
        targets: List[TargetMatch] = []
        scanned_roots: List[str] = []
        seen_paths = set()

        for raw_root in self.roots:
            root_path = normalize_path(raw_root)
            if not os.path.isdir(root_path):
                continue
            scanned_roots.append(f"根目录扫描: {raw_root}")
            try:
                with os.scandir(root_path) as it:
                    entries = sorted(it, key=lambda e: e.name)
                for entry in entries:
                    if entry.path in seen_paths:
                        continue
                    match = self._classify_root_entry(entry)
                    if match:
                        seen_paths.add(entry.path)
                        targets.append(match)
            except OSError:
                continue

        total_size = sum(t.size_bytes for t in targets)
        safe_size = sum(t.size_bytes for t in targets if t.is_safe)

        return ToolScanReport(
            tool_id="root-orphans",
            name="根目录散落与幽灵残留 (Root Orphans)",
            category="runtime",
            vendor="Cross-Platform / OS Root Bugs",
            homepage="",
            status="orphaned" if targets else "clean",
            detection_matches=scanned_roots,
            targets=targets,
            total_size_bytes=total_size,
            safe_size_bytes=safe_size,
            model_weight_size_bytes=0,
        )
