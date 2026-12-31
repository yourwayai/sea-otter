"""
多通道发布孤岛交叉检测引擎 (ChannelRedundancyScanner)
关联 Chrome / Edge / VS Code 家族矩阵，识别正式版活跃而测试通道长期停用的孤岛。
"""

import os
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from sea_otter.safety import RiskLevel, assess_risk_level, normalize_path
from sea_otter.scanner.common import compute_path_size_and_count, process_name_matches
from sea_otter.scanner.models import TargetMatch, ToolScanReport


class ChannelRedundancyScanner:
    """
    浏览器与 IDE 多通道发布孤岛检测引擎 (ChannelRedundancyScanner)
    1. 自动关联产品家族通道矩阵（Edge / Edge Canary / Dev / Beta; Chrome / Beta / Canary / Dev; VS Code / Insiders）
    2. 活跃度交叉仲裁 (Channel Cross-Check)：
       当正式版 (Stable) 处于近期活跃使用状态，而测试通道超过 90 天未启动时，
       将其标记为停用测试通道孤岛，提示用户一键安全清理。
    """

    DEFAULT_STALE_DAYS = 90
    DEFAULT_STABLE_ACTIVE_DAYS = 30

    # 内置产品家族通道矩阵（支持与 YAML 规则中的 channels 声明自动合并）
    DEFAULT_FAMILIES: List[Dict[str, Any]] = [
        {
            "id": "google-chrome",
            "name": "Google Chrome",
            "category": "browser",
            "vendor": "Google",
            "stable_data_path": "~/Library/Application Support/Google/Chrome",
            "stable_app_paths": ["/Applications/Google Chrome.app"],
            "stable_process_names": ["Google Chrome"],
            "related_channels": [
                {
                    "id": "chrome-canary",
                    "name": "Google Chrome Canary",
                    "channel": "canary",
                    "data_path": "~/Library/Application Support/Google/Chrome Canary",
                    "cache_path": "~/Library/Caches/Google/Chrome Canary",
                    "app_path": "/Applications/Google Chrome Canary.app",
                    "process_name": "Google Chrome Canary",
                },
                {
                    "id": "chrome-beta",
                    "name": "Google Chrome Beta",
                    "channel": "beta",
                    "data_path": "~/Library/Application Support/Google/Chrome Beta",
                    "cache_path": "~/Library/Caches/Google/Chrome Beta",
                    "app_path": "/Applications/Google Chrome Beta.app",
                    "process_name": "Google Chrome Beta",
                },
                {
                    "id": "chrome-dev",
                    "name": "Google Chrome Dev",
                    "channel": "dev",
                    "data_path": "~/Library/Application Support/Google/Chrome Dev",
                    "cache_path": "~/Library/Caches/Google/Chrome Dev",
                    "app_path": "/Applications/Google Chrome Dev.app",
                    "process_name": "Google Chrome Dev",
                },
            ],
        },
        {
            "id": "microsoft-edge",
            "name": "Microsoft Edge",
            "category": "browser",
            "vendor": "Microsoft",
            "stable_data_path": "~/Library/Application Support/Microsoft Edge",
            "stable_app_paths": ["/Applications/Microsoft Edge.app"],
            "stable_process_names": ["Microsoft Edge"],
            "related_channels": [
                {
                    "id": "edge-canary",
                    "name": "Microsoft Edge Canary",
                    "channel": "canary",
                    "data_path": "~/Library/Application Support/Microsoft Edge Canary",
                    "cache_path": "~/Library/Caches/Microsoft Edge Canary",
                    "app_path": "/Applications/Microsoft Edge Canary.app",
                    "process_name": "Microsoft Edge Canary",
                },
                {
                    "id": "edge-dev",
                    "name": "Microsoft Edge Dev",
                    "channel": "dev",
                    "data_path": "~/Library/Application Support/Microsoft Edge Dev",
                    "cache_path": "~/Library/Caches/Microsoft Edge Dev",
                    "app_path": "/Applications/Microsoft Edge Dev.app",
                    "process_name": "Microsoft Edge Dev",
                },
                {
                    "id": "edge-beta",
                    "name": "Microsoft Edge Beta",
                    "channel": "beta",
                    "data_path": "~/Library/Application Support/Microsoft Edge Beta",
                    "cache_path": "~/Library/Caches/Microsoft Edge Beta",
                    "app_path": "/Applications/Microsoft Edge Beta.app",
                    "process_name": "Microsoft Edge Beta",
                },
            ],
        },
        {
            "id": "vscode",
            "name": "Visual Studio Code",
            "category": "ide",
            "vendor": "Microsoft",
            "stable_data_path": "~/Library/Application Support/Code",
            "stable_app_paths": ["/Applications/Visual Studio Code.app"],
            "stable_process_names": ["Code Helper", "Visual Studio Code"],
            "related_channels": [
                {
                    "id": "vscode-insiders",
                    "name": "Visual Studio Code - Insiders",
                    "channel": "insiders",
                    "data_path": "~/Library/Application Support/Code - Insiders",
                    "cache_path": "~/Library/Caches/com.microsoft.VSCodeInsiders",
                    "app_path": "/Applications/Visual Studio Code - Insiders.app",
                    "process_name": "Visual Studio Code - Insiders",
                },
            ],
        },
    ]

    ACTIVITY_PROBE_FILES = (
        "Local State",
        "Last Version",
        "Preferences",
        "SingletonLock",
        "Default/Preferences",
        "Default/History",
        "User/globalStorage/storage.json",
    )

    def __init__(
        self,
        rules: Optional[List[Dict[str, Any]]] = None,
        stale_days: int = DEFAULT_STALE_DAYS,
        stable_active_days: int = DEFAULT_STABLE_ACTIVE_DAYS,
        use_builtin_defaults: Optional[bool] = None,
        now: Optional[float] = None,
        process_snapshot: Optional[List[str]] = None,
    ):
        self.rules = rules
        self.stale_days = stale_days
        self.stable_active_days = stable_active_days
        self.use_builtin_defaults = (rules is None) if use_builtin_defaults is None else use_builtin_defaults
        self.now = now
        self._process_snapshot = process_snapshot

    @staticmethod
    def _infer_stable_data_path(rule: Dict[str, Any]) -> Optional[str]:
        """从规则的 lock_files / exclude_paths / targets 中推导主通道数据目录"""
        if rule.get("channels", {}).get("stable_data_path"):
            return rule["channels"]["stable_data_path"]

        lock_files = rule.get("protection", {}).get("lock_files", [])
        for lf in lock_files:
            if lf:
                return os.path.dirname(lf)

        exclude_paths = rule.get("safety", {}).get("exclude_paths", [])
        for ex in exclude_paths:
            if ex and not ex.endswith("*"):
                return os.path.dirname(ex)

        for cat in ("data_and_history", "caches"):
            items = rule.get("targets", {}).get(cat, [])
            if items and isinstance(items, list) and items[0].get("path"):
                return items[0]["path"]
        return None

    @staticmethod
    def _infer_cache_path(data_path: str) -> Optional[str]:
        """由 ~/Library/Application Support/... 推导对应的 ~/Library/Caches/... 路径"""
        if not data_path:
            return None
        norm = normalize_path(data_path)
        marker = f"{os.sep}Library{os.sep}Application Support{os.sep}"
        if marker in norm:
            return norm.replace(marker, f"{os.sep}Library{os.sep}Caches{os.sep}", 1)
        return None

    def _build_families(self) -> List[Dict[str, Any]]:
        """合并内置家族矩阵与 YAML 规则中的 channels 矩阵"""
        family_map: Dict[str, Dict[str, Any]] = {}
        if self.use_builtin_defaults:
            for fam in self.DEFAULT_FAMILIES:
                copied = dict(fam)
                copied["related_channels"] = [dict(rc) for rc in fam.get("related_channels", [])]
                family_map[fam["id"]] = copied

        for rule in (self.rules or []):
            ch_cfg = rule.get("channels")
            if not isinstance(ch_cfg, dict):
                continue
            rid = rule.get("id", "unknown")
            rel_list = ch_cfg.get("related_channels", [])
            if not isinstance(rel_list, list) or not rel_list:
                continue

            existing = family_map.get(rid)
            inferred_stable_data = self._infer_stable_data_path(rule)
            if existing is None:
                existing = {
                    "id": rid,
                    "name": rule.get("name", rid),
                    "category": rule.get("category", "browser"),
                    "vendor": rule.get("vendor", ""),
                    "stable_data_path": inferred_stable_data or "",
                    "stable_app_paths": list(rule.get("detection", {}).get("app_paths", [])),
                    "stable_process_names": list(rule.get("protection", {}).get("process_names", [])),
                    "related_channels": [],
                }
                family_map[rid] = existing
            else:
                if inferred_stable_data and not existing.get("stable_data_path"):
                    existing["stable_data_path"] = inferred_stable_data
                if rule.get("detection", {}).get("app_paths"):
                    existing["stable_app_paths"] = list(rule["detection"]["app_paths"])
                if rule.get("protection", {}).get("process_names"):
                    existing["stable_process_names"] = list(rule["protection"]["process_names"])

            by_rel_id = {rc.get("id"): rc for rc in existing["related_channels"] if rc.get("id")}
            for rc in rel_list:
                if not isinstance(rc, dict) or not rc.get("id"):
                    continue
                rc_id = rc["id"]
                if rc_id in by_rel_id:
                    for k, v in rc.items():
                        if v:
                            by_rel_id[rc_id][k] = v
                else:
                    new_rc = dict(rc)
                    if "cache_path" not in new_rc and new_rc.get("data_path"):
                        inferred_cache = self._infer_cache_path(new_rc["data_path"])
                        if inferred_cache:
                            new_rc["cache_path"] = inferred_cache
                    existing["related_channels"].append(new_rc)
                    by_rel_id[rc_id] = new_rc

        return list(family_map.values())

    @classmethod
    def get_last_activity_ts(cls, path: str) -> Optional[float]:
        """获取通道数据目录的最近活跃修改时间戳 (mtime)"""
        norm = normalize_path(path)
        if not os.path.exists(norm):
            return None

        latest_ts = 0.0
        try:
            latest_ts = max(latest_ts, os.lstat(norm).st_mtime)
        except OSError:
            return None

        if os.path.isdir(norm):
            for probe in cls.ACTIVITY_PROBE_FILES:
                probe_path = os.path.join(norm, probe)
                if os.path.lexists(probe_path):
                    try:
                        latest_ts = max(latest_ts, os.lstat(probe_path).st_mtime)
                    except OSError:
                        pass
            try:
                with os.scandir(norm) as it:
                    for entry in it:
                        try:
                            latest_ts = max(latest_ts, entry.stat(follow_symlinks=False).st_mtime)
                        except OSError:
                            pass
            except OSError:
                pass

        return latest_ts if latest_ts > 0 else None

    @staticmethod
    def _compute_path_size_and_count(path: str) -> Tuple[int, int]:
        """计算路径体积与文件数（委托至共享 os.scandir 高速统计工具）"""
        return compute_path_size_and_count(path)

    @staticmethod
    def _is_channel_running(
        data_path: str,
        process_name: Optional[str] = None,
        process_snapshot: Optional[List[str]] = None,
    ) -> bool:
        """检测指定通道是否处于活跃运行状态"""
        if data_path and os.path.isdir(data_path):
            for lock_name in ("SingletonLock", "SingletonSocket"):
                if os.path.lexists(os.path.join(data_path, lock_name)):
                    return True
        if process_name:
            if process_snapshot is not None:
                return any(process_name_matches(process_name, line) for line in process_snapshot)
            try:
                res = subprocess.run(["pgrep", "-fl", process_name], capture_output=True, text=True, timeout=2)
                if res.returncode == 0 and res.stdout.strip():
                    return any(
                        process_name_matches(process_name, line)
                        for line in res.stdout.splitlines()
                    )
            except Exception:
                pass
        return False

    def _is_stable_active(self, family: Dict[str, Any], now_ts: float) -> Tuple[bool, Optional[int]]:
        """判定产品家族主通道 (Stable) 是否正在高频/近期活跃使用（结合锁文件、进程名与数据活跃度）"""
        app_paths = family.get("stable_app_paths", [])
        data_path = family.get("stable_data_path", "")
        stable_process_names = family.get("stable_process_names", []) or []

        app_exists = any(os.path.exists(normalize_path(p)) for p in app_paths if p)
        data_exists = bool(data_path and os.path.exists(normalize_path(data_path)))
        if not app_exists and not data_exists:
            return False, None

        data_norm = normalize_path(data_path) if data_exists else ""
        if data_exists and self._is_channel_running(data_norm):
            return True, 0
        for pname in stable_process_names:
            if pname and self._is_channel_running(data_norm, pname, self._process_snapshot):
                return True, 0

        last_ts = self.get_last_activity_ts(data_path) if data_exists else None
        if last_ts is None:
            return False, None

        inactive_days = max(0, int((now_ts - last_ts) // 86400))
        return (inactive_days <= self.stable_active_days), inactive_days

    def scan(self) -> ToolScanReport:
        """执行全家族多通道发布孤岛交叉检测"""
        now_ts = self.now if self.now is not None else time.time()
        families = self._build_families()
        targets: List[TargetMatch] = []
        detection_matches: List[str] = []
        seen_paths = set()

        for fam in families:
            stable_id = fam["id"]
            stable_name = fam["name"]
            stable_active, stable_days = self._is_stable_active(fam, now_ts)
            if not stable_active:
                continue

            detection_matches.append(f"主通道活跃: {stable_name} ({stable_days or 0} 天内使用)")

            for rc in fam.get("related_channels", []):
                rel_name = rc.get("name", rc.get("id", "Unknown Channel"))
                rel_channel = rc.get("channel", "preview")
                rel_data_raw = rc.get("data_path", "")
                if not rel_data_raw:
                    continue

                rel_data_path = normalize_path(rel_data_raw)
                if not os.path.exists(rel_data_path):
                    continue

                rel_proc = rc.get("process_name") or rel_name
                is_running = self._is_channel_running(rel_data_path, rel_proc, self._process_snapshot)
                if is_running:
                    continue

                last_ts = self.get_last_activity_ts(rel_data_path)
                if last_ts is None:
                    continue

                inactive_days = max(0, int((now_ts - last_ts) // 86400))
                if inactive_days < self.stale_days:
                    continue

                rel_app_path = rc.get("app_path")
                app_installed = bool(rel_app_path and os.path.exists(normalize_path(rel_app_path)))
                sw_status = "installed" if app_installed else "orphaned"

                candidate_paths: List[Tuple[str, str, str]] = [
                    (
                        rel_data_path,
                        "data_and_history",
                        f"停用测试通道孤岛 ({rel_name} 已超过 {inactive_days} 天未启动，主通道 {stable_name} 活跃使用中)",
                    )
                ]
                rel_cache_raw = rc.get("cache_path") or self._infer_cache_path(rel_data_raw)
                if rel_cache_raw:
                    rel_cache_path = normalize_path(rel_cache_raw)
                    if os.path.exists(rel_cache_path):
                        cache_ts = self.get_last_activity_ts(rel_cache_path)
                        cache_days = max(0, int((now_ts - cache_ts) // 86400)) if cache_ts else inactive_days
                        if cache_days >= self.stale_days:
                            candidate_paths.append((
                                rel_cache_path,
                                "caches",
                                f"停用测试通道缓存 ({rel_name} 已超过 {inactive_days} 天未启动)",
                            ))

                for path, cat, desc in candidate_paths:
                    if path in seen_paths:
                        continue
                    size_bytes, file_count = self._compute_path_size_and_count(path)
                    risk_lvl, is_safe, reason = assess_risk_level(
                        target_path=path,
                        software_status=sw_status,
                        category=cat,
                    )
                    if risk_lvl == RiskLevel.L4_DANGER:
                        default_selected = False
                        is_safe = False
                    elif risk_lvl == RiskLevel.L3_IN_USE:
                        default_selected = False
                    else:
                        default_selected = is_safe

                    targets.append(TargetMatch(
                        category=cat,
                        raw_path=path,
                        resolved_path=path,
                        description=desc,
                        size_bytes=size_bytes,
                        file_count=file_count,
                        contains_secrets=False,
                        is_model_weight=False,
                        default_selected=default_selected,
                        is_safe=is_safe,
                        safety_reason=reason,
                        risk_level=risk_lvl.value if isinstance(risk_lvl, RiskLevel) else str(risk_lvl),
                        prunable=True,
                        regenerable=True,
                        channel_name=rel_channel,
                        inactive_days=inactive_days,
                        stable_channel_id=stable_id,
                        tool_id=stable_id,
                        tool_name=rel_name,
                    ))
                    seen_paths.add(path)

        total_size = sum(t.size_bytes for t in targets)
        safe_size = sum(t.size_bytes for t in targets if t.is_safe)

        return ToolScanReport(
            tool_id="channel-redundancy",
            name="多通道发布孤岛 (Channel Redundancy)",
            category="browser",
            vendor="Browser & IDE Release Channels",
            homepage="",
            status="orphaned" if targets else "clean",
            detection_matches=detection_matches,
            targets=targets,
            total_size_bytes=total_size,
            safe_size_bytes=safe_size,
            model_weight_size_bytes=0,
        )
