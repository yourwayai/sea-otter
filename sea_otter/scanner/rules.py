"""
规则驱动扫描引擎 (RuleScanner)
解析 YAML 规则库，判定软件安装 / 运行状态，递归计算文件空间并接入各级专项扫描器。
"""

import os
import re
import sys
import glob
import time
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from sea_otter.safety import RiskLevel, assess_risk_level, normalize_path
from sea_otter.scanner.common import (
    PathStats,
    compute_path_stats,
    extract_process_identifiers,
    sanitize_bundle_id_for_spotlight,
)
from sea_otter.scanner.models import TargetMatch, ToolScanReport
from sea_otter.scanner.ai_models import AIModelScanner
from sea_otter.scanner.secrets import SecretAuditResult, SecretLeakAuditor
from sea_otter.scanner.orphans import RootOrphanScanner
from sea_otter.scanner.channels import ChannelRedundancyScanner
from sea_otter.scanner.associations import AssociationEngine
from sea_otter.validator import validate_rule_schema_v12

# 不来自 YAML 规则、但同样可作为 scan/clean 过滤 ID 的内置专项扫描器
BUILTIN_TOOL_IDS = ("root-orphans", "channel-redundancy", "orphan-associations")


class RuleScanner:
    def __init__(self, rules_dir: Optional[str] = None):
        self.rules_dirs = []
        if rules_dir:
            self.rules_dirs.append(rules_dir)
        else:
            # 1. 环境变量自定义规则目录
            env_dir = os.environ.get("SEA_OTTER_RULES_DIR")
            if env_dir and os.path.isdir(env_dir):
                self.rules_dirs.append(env_dir)

            # 2. 包内置规则目录 (pip 安装后): sea_otter/rules
            scanner_dir = os.path.dirname(os.path.abspath(__file__))
            pkg_root = os.path.dirname(scanner_dir)
            pkg_rules = os.path.join(pkg_root, "rules")
            if os.path.isdir(pkg_rules):
                self.rules_dirs.append(pkg_rules)

            # 3. 源码开发仓库根目录 rules/
            repo_root = os.path.dirname(pkg_root)
            repo_rules = os.path.join(repo_root, "rules")
            if os.path.isdir(repo_rules) and repo_rules not in self.rules_dirs:
                self.rules_dirs.append(repo_rules)

            # 4. 用户家目录自定义规则 (~/.config/sea-otter/rules)
            user_rules = os.path.expanduser("~/.config/sea-otter/rules")
            if os.path.isdir(user_rules) and user_rules not in self.rules_dirs:
                self.rules_dirs.append(user_rules)

        self._state_lock = threading.RLock()
        self._pool_local = threading.local()
        self._process_snapshot: Optional[List[str]] = None
        self._installed_bundle_ids: Optional[Set[str]] = None
        self._spotlight_cache: Dict[str, bool] = {}
        self._warned_errors: Set[Tuple[str, str]] = set()
        self.load_errors: List[Tuple[str, str]] = []

    def _get_process_snapshot(self, refresh: bool = False) -> List[str]:
        """单次采集系统活跃进程快照 (`ps -eo pid=,command=`)，避免并发/重复 fork pgrep"""
        with self._state_lock:
            if not refresh and self._process_snapshot is not None:
                return self._process_snapshot
        procs: List[str] = []
        try:
            res = subprocess.run(["ps", "-eo", "pid=,command="], capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                procs = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        except Exception:
            procs = []
        with self._state_lock:
            self._process_snapshot = procs
        return procs

    def _get_installed_bundle_ids(self, refresh: bool = False) -> Set[str]:
        """复用 AssociationEngine 构建本地 .app Bundle ID 索引，减少 mdfind 调用"""
        with self._state_lock:
            if not refresh and self._installed_bundle_ids is not None:
                return self._installed_bundle_ids
        bundle_idx, _ = AssociationEngine(rules=[]).build_installed_apps_index()
        bid_set = set(bundle_idx.keys())
        with self._state_lock:
            self._installed_bundle_ids = bid_set
        return bid_set

    def _get_path_stats(
        self,
        path: str,
        known_subdir_stats: Optional[Dict[str, PathStats]] = None,
        parallel: bool = True,
    ) -> PathStats:
        """计算单个文件或目录的大小、文件总数与最新写入时间（基于多级 os.scandir 并发遍历与已统计子目录缓存复用）"""
        return compute_path_stats(path, parallel=parallel, known_subdir_stats=known_subdir_stats)

    @staticmethod
    def _recent_write_days(newest_mtime: float, now_ts: Optional[float] = None) -> Optional[float]:
        """把工具最新写入时间换算为距今天数；无任何内容文件时返回 None (不启用近期写入守卫)"""
        if newest_mtime <= 0:
            return None
        return ((now_ts if now_ts is not None else time.time()) - newest_mtime) / 86400

    def _check_bundle_id_installed(self, bundle_id: str) -> bool:
        """检查 macOS 上是否存在该 Bundle ID 的应用（优先本地 .app 索引，必要时查询 Spotlight 并缓存）"""
        low = bundle_id.lower()
        installed_bids = self._get_installed_bundle_ids()
        if low in installed_bids:
            return True

        with self._state_lock:
            if low in self._spotlight_cache:
                return self._spotlight_cache[low]

        found = False
        safe_bid = sanitize_bundle_id_for_spotlight(bundle_id)
        if safe_bid:
            try:
                cmd = ["mdfind", f"kMDItemCFBundleIdentifier == '{safe_bid}'"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
                if res.returncode == 0 and res.stdout.strip():
                    found = True
            except Exception:
                found = False

        with self._state_lock:
            self._spotlight_cache[low] = found
        return found

    def load_rules(self, filter_ids: Optional[List[str]] = None, strict: bool = True) -> List[Dict[str, Any]]:
        """
        加载所有或指定 ID 的 YAML 规则，支持多目录合并与 ID 去重。

        strict=True (默认) 时对每条规则执行 Rule Schema 校验，校验失败的规则不会进入扫描/清理：
        一条写错路径的规则足以让 clean 去动不该动的目录，因此解析通过不等于可以执行。
        `rules validate` 以 strict=False 加载，以便把失败项如实报出来。
        """
        rule_map = {}
        self.load_errors = []
        for r_dir in self.rules_dirs:
            if not os.path.isdir(r_dir):
                continue
            rule_files = sorted(glob.glob(os.path.join(r_dir, "*.yaml")))
            for rf in rule_files:
                try:
                    with open(rf, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if data and isinstance(data, dict):
                        rule_id = data.get("id")
                        if not rule_id:
                            continue
                        if filter_ids and rule_id not in filter_ids:
                            continue
                        if strict:
                            is_valid, errors = validate_rule_schema_v12(data)
                            if not is_valid:
                                msg = "; ".join(errors[:3])
                                self.load_errors.append((rf, msg))
                                self._warn_once(rf, f"规则文件 {rf} 未通过 Schema 校验，已拒绝加载: {msg}")
                                continue
                        # 后面的规则目录覆盖前面的同名规则
                        rule_map[rule_id] = data
                except Exception as e:
                    self.load_errors.append((rf, str(e)))
                    self._warn_once(rf, f"读取规则文件 {rf} 失败: {e}")
        return list(rule_map.values())

    def _warn_once(self, key: str, message: str) -> None:
        """同一条规则问题在一次进程内只向 stderr 告警一次 (load_rules 会被多个步骤重复调用)"""
        if (key, message) not in self._warned_errors:
            self._warned_errors.add((key, message))
            print(f"警告: {message}", file=sys.stderr)

    def known_tool_ids(self) -> Set[str]:
        """全部可用于 scan/clean 过滤的 ID：规则 ID 加上三个内置专项扫描器 ID"""
        return {r.get("id") for r in self.load_rules() if r.get("id")} | set(BUILTIN_TOOL_IDS)

    def detect_software_installed(self, rule: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """判定软件是否当前已安装，并返回命中凭证"""
        matches = []
        det = rule.get("detection", {})
        
        # 1. 检查 app_paths
        for app_path in det.get("app_paths", []):
            expanded = normalize_path(app_path)
            if os.path.exists(expanded):
                matches.append(f"App 存在: {app_path}")
                return True, matches

        # 2. 检查 cli_binaries：先看规则声明的固定路径，再按可执行文件名在当前 PATH 中查找，
        #    覆盖 Homebrew / npm 全局 / nvm、mise、asdf 等版本管理器等非固定路径的安装渠道
        for cli in det.get("cli_binaries", []):
            expanded = normalize_path(cli)
            if os.path.exists(expanded):
                matches.append(f"CLI 二进制存在: {cli}")
                return True, matches
            exe_name = os.path.basename(expanded.rstrip(os.sep))
            if exe_name and not any(ch in exe_name for ch in "*?[") and shutil.which(exe_name):
                matches.append(f"CLI 在 PATH 中可用: {exe_name}")
                return True, matches

        # 3. 检查 app_bundle_id (通过 Spotlight 元数据快速判定)
        for bid in det.get("app_bundle_id", []):
            if self._check_bundle_id_installed(bid):
                matches.append(f"Bundle ID 已注册: {bid}")
                return True, matches

        return False, []

    def _check_running_processes(self, process_names: List[str]) -> List[str]:
        """检查系统进程表中是否存在指定的活跃进程 (基于进程快照快速比对)"""
        if not process_names:
            return []
        snapshot = self._get_process_snapshot()
        if not snapshot:
            return []

        matched = []
        parsed_snapshot = [(line, extract_process_identifiers(line)) for line in snapshot]
        for pname in process_names:
            if not pname:
                continue
            p_low = pname.strip().lower()
            hits = 0
            for raw_line, ids in parsed_snapshot:
                if p_low in ids:
                    matched.append(raw_line)
                    hits += 1
                    if hits >= 2:
                        break
        return matched

    def _check_active_locks(self, lock_files: List[str]) -> List[str]:
        """检查是否存在活跃的单例运行锁文件或套接字"""
        matched = []
        for lf in lock_files:
            exp = normalize_path(lf)
            if os.path.exists(exp):
                matched.append(lf)
        return matched

    def scan_tool(self, rule: Dict[str, Any]) -> ToolScanReport:
        """针对单个工具规则执行完整扫描 (融入 v1.1 存活交叉验证与安全防线)"""
        # 外层 scan_all 已并行调度规则时，内层容量统计改用单线程遍历，避免嵌套线程池重复创建/销毁大量线程
        parallel_size_scan = not getattr(self._pool_local, "in_pool", False)
        tool_id = rule.get("id", "unknown")
        name = rule.get("name", tool_id)
        category = rule.get("category", "other")
        vendor = rule.get("vendor", "")
        homepage = rule.get("homepage", "")
        safety_config = rule.get("safety", {})
        protection_config = rule.get("protection", {})

        # 1. 活跃保护存活检测 (铁律一：多维存活状态交叉验证)
        proc_names = protection_config.get("process_names", [])
        active_processes = self._check_running_processes(proc_names)

        lock_files = protection_config.get("lock_files", [])
        active_locks = self._check_active_locks(lock_files)

        is_running = bool(active_processes or active_locks)

        # 2. 安装状态检测
        is_installed, det_matches = self.detect_software_installed(rule)
        preliminary_status = "running" if is_running else ("installed" if is_installed else "orphaned")
        
        targets: List[TargetMatch] = []
        total_size = 0
        safe_size = 0
        model_weight_size = 0

        target_categories = rule.get("targets", {})
        # 预收集并按路径深度由深到浅预统计容量，使父目录可以直接复用子目录已计算结果，避免重复遍历数万文件
        expanded_specs: List[Tuple[str, str, Dict[str, Any], List[str]]] = []
        all_candidate_paths: List[str] = []
        for cat_name, items in target_categories.items():
            if not isinstance(items, list):
                continue
            for item in items:
                raw_path = item.get("path", "")
                if not raw_path:
                    continue
                expanded_pattern = normalize_path(raw_path)
                matched_paths = glob.glob(expanded_pattern)
                if not matched_paths and os.path.exists(expanded_pattern):
                    matched_paths = [expanded_pattern]
                valid_paths = [p for p in matched_paths if os.path.exists(p)]
                if valid_paths:
                    expanded_specs.append((cat_name, raw_path, item, valid_paths))
                    all_candidate_paths.extend(valid_paths)
                for sub in item.get("sub_targets", []):
                    sub_raw = sub.get("path", "")
                    if not sub_raw:
                        continue
                    sub_exp = normalize_path(sub_raw)
                    sub_m = glob.glob(sub_exp)
                    if not sub_m and os.path.exists(sub_exp):
                        sub_m = [sub_exp]
                    all_candidate_paths.extend(sp for sp in sub_m if os.path.exists(sp))

        known_stats: Dict[str, PathStats] = {}
        for cp in sorted(set(all_candidate_paths), key=lambda x: x.count(os.sep), reverse=True):
            known_stats[cp] = self._get_path_stats(
                cp, known_subdir_stats=known_stats, parallel=parallel_size_scan
            )

        # 近期写入守卫信号：工具名下任何候选路径在窗口内仍有写入，都说明该工具可能仍在使用
        # (与容量统计共用一次遍历取得，零额外 I/O)
        newest_write = max((stats[2] for stats in known_stats.values()), default=0.0)
        recent_write_days = self._recent_write_days(newest_write)

        for cat_name, raw_path, item, matched_paths in expanded_specs:
            for p in matched_paths:
                    size, count, _ = known_stats.get(p) or self._get_path_stats(
                        p, known_subdir_stats=known_stats, parallel=parallel_size_scan
                    )
                    # 执行端侧 AI 模型与权重专项嗅探 (AIModelScanner)
                    model_res = AIModelScanner.inspect_path(p)
                    is_model = item.get("is_model_weight", False) or cat_name == "ai_models" or model_res.is_model_weight
                    detected_model_name = item.get("model_name") or model_res.model_name
                    detected_model_format = item.get("model_format") or model_res.model_format

                    declared_secret = item.get("contains_secrets", False)
                    if cat_name in ("caches", "ai_models", "binaries_and_scripts") or is_model:
                        secret_res = SecretAuditResult(
                            contains_secrets=declared_secret,
                            severity="medium" if declared_secret else None,
                            findings=["规则声明包含敏感认证凭据"] if declared_secret else [],
                        )
                    else:
                        secret_res = SecretLeakAuditor.inspect_path(p, declared_contains_secrets=declared_secret)

                    has_secret = secret_res.contains_secrets
                    declared_level = item.get("risk_level")

                    # 四级安全矩阵评估
                    risk_lvl, is_safe, reason = assess_risk_level(
                        target_path=p,
                        software_status=preliminary_status,
                        rule_safety=safety_config,
                        is_model_weight=is_model,
                        contains_secrets=has_secret,
                        category=cat_name,
                        declared_risk_level=declared_level,
                        recent_write_days=recent_write_days,
                    )

                    # 默认勾选逻辑:
                    # L1 (极低风险): 默认勾选归档
                    # L2 (明确已卸载): 默认勾选隔离（含敏感凭据时默认取消勾选以提示备份/确认）
                    # L3 (在用软件减负): 默认不勾选，需用户确认
                    # L4 (绝对系统红线): 硬编码阻断，不可勾选
                    if risk_lvl == RiskLevel.L4_DANGER:
                        default_selected = False
                        is_safe = False
                    elif has_secret:
                        default_selected = False
                    elif risk_lvl == RiskLevel.L3_IN_USE:
                        default_selected = False
                    elif risk_lvl in [RiskLevel.L1_SAFE, RiskLevel.L2_ORPHAN]:
                        default_selected = item.get("default_selected", True)
                    else:
                        default_selected = False

                    prunable = item.get("prunable", False)
                    regenerable = item.get("regenerable", True)

                    t_match = TargetMatch(
                        category=cat_name,
                        raw_path=raw_path,
                        resolved_path=p,
                        description=item.get("description", ""),
                        size_bytes=size,
                        file_count=count,
                        contains_secrets=has_secret,
                        is_model_weight=is_model,
                        default_selected=default_selected,
                        is_safe=is_safe,
                        safety_reason=reason,
                        risk_level=risk_lvl.value if isinstance(risk_lvl, RiskLevel) else str(risk_lvl),
                        model_name=detected_model_name,
                        model_format=detected_model_format,
                        prunable=prunable,
                        regenerable=regenerable,
                        tool_id=tool_id,
                        tool_name=name,
                        secret_findings=secret_res.findings,
                        secret_severity=secret_res.severity,
                        rule_safety=safety_config,
                    )
                    targets.append(t_match)

                    # 处理嵌套细粒度子项目 (sub_targets)
                    sub_items = item.get("sub_targets", [])
                    for sub in sub_items:
                        sub_raw_path = sub.get("path", "")
                        if not sub_raw_path:
                            continue
                        sub_expanded = normalize_path(sub_raw_path)
                        sub_matched = glob.glob(sub_expanded)
                        if not sub_matched and os.path.exists(sub_expanded):
                            sub_matched = [sub_expanded]
                        for sp in sub_matched:
                            if not os.path.exists(sp):
                                continue
                            sp_size, sp_count, _ = known_stats.get(sp) or self._get_path_stats(
                                sp, known_subdir_stats=known_stats, parallel=parallel_size_scan
                            )
                            sp_model_res = AIModelScanner.inspect_path(sp)
                            sp_is_model = sub.get("is_model_weight", False) or cat_name == "ai_models" or sp_model_res.is_model_weight
                            sp_model_name = sub.get("model_name") or sp_model_res.model_name
                            sp_model_format = sub.get("model_format") or sp_model_res.model_format
                            sp_declared_secret = sub.get("contains_secrets", False)
                            if cat_name in ("caches", "ai_models") or sp_is_model or sub.get("prunable", False):
                                sp_secret_res = SecretAuditResult(
                                    contains_secrets=sp_declared_secret,
                                    severity="medium" if sp_declared_secret else None,
                                    findings=["规则声明包含敏感认证凭据"] if sp_declared_secret else [],
                                )
                            else:
                                sp_secret_res = SecretLeakAuditor.inspect_path(sp, declared_contains_secrets=sp_declared_secret)
                            sp_secret = sp_secret_res.contains_secrets
                            sp_declared_lvl = sub.get("risk_level")
                            sp_risk_lvl, sp_safe, sp_reason = assess_risk_level(
                                target_path=sp,
                                software_status=preliminary_status,
                                rule_safety=safety_config,
                                is_model_weight=sp_is_model,
                                contains_secrets=sp_secret,
                                category=cat_name,
                                declared_risk_level=sp_declared_lvl,
                                recent_write_days=recent_write_days,
                            )
                            targets.append(TargetMatch(
                                category=cat_name,
                                raw_path=sub_raw_path,
                                resolved_path=sp,
                                description=sub.get("description", ""),
                                size_bytes=sp_size,
                                file_count=sp_count,
                                contains_secrets=sp_secret,
                                is_model_weight=sp_is_model,
                                default_selected=False,
                                is_safe=sp_safe,
                                safety_reason=sp_reason,
                                risk_level=sp_risk_lvl.value if isinstance(sp_risk_lvl, RiskLevel) else str(sp_risk_lvl),
                                model_name=sp_model_name,
                                model_format=sp_model_format,
                                prunable=sub.get("prunable", True),
                                sub_target_of=p,
                                regenerable=sub.get("regenerable", True),
                                tool_id=tool_id,
                                tool_name=name,
                                secret_findings=sp_secret_res.findings,
                                secret_severity=sp_secret_res.severity,
                                rule_safety=safety_config,
                            ))

        # 处理规则中声明的 ghost_rules.root_patterns (Schema v1.2)
        ghost_rules = rule.get("ghost_rules", {})
        root_patterns = ghost_rules.get("root_patterns", []) if isinstance(ghost_rules, dict) else []
        existing_resolved = {t.resolved_path for t in targets}
        for gp in root_patterns:
            regex_str = gp.get("regex", "")
            if not regex_str:
                continue
            try:
                compiled = re.compile(regex_str)
            except re.error:
                continue

            gp_roots = gp.get("target_roots") or ["~/Library/Application Support"]
            gp_desc = gp.get("description", "规则声明的幽灵残留")
            gp_risk = gp.get("risk_level", RiskLevel.L1_SAFE.value)

            for raw_root in gp_roots:
                norm_root = normalize_path(raw_root)
                if not os.path.isdir(norm_root):
                    continue
                try:
                    with os.scandir(norm_root) as it:
                        for entry in it:
                            if entry.path in existing_resolved:
                                continue
                            if compiled.match(entry.name):
                                # 规则声明的幽灵残留按名称模式判定为纯垃圾，不接入近期写入守卫
                                g_size, g_count, _ = self._get_path_stats(entry.path, parallel=parallel_size_scan)
                                g_risk_lvl, g_safe, g_reason = assess_risk_level(
                                    target_path=entry.path,
                                    software_status=preliminary_status,
                                    rule_safety=safety_config,
                                    category="ghost",
                                    declared_risk_level=gp_risk,
                                )
                                g_default_sel = (
                                    g_risk_lvl in [RiskLevel.L1_SAFE, RiskLevel.L2_ORPHAN]
                                    and g_safe
                                )
                                targets.append(TargetMatch(
                                    category="ghost",
                                    raw_path=f"{raw_root}/{entry.name}",
                                    resolved_path=entry.path,
                                    description=gp_desc,
                                    size_bytes=g_size,
                                    file_count=g_count,
                                    contains_secrets=False,
                                    is_model_weight=False,
                                    default_selected=g_default_sel,
                                    is_safe=g_safe,
                                    safety_reason=g_reason,
                                    risk_level=g_risk_lvl.value if isinstance(g_risk_lvl, RiskLevel) else str(g_risk_lvl),
                                    prunable=False,
                                    regenerable=False,
                                    ghost_type="rule_ghost",
                                    tool_id=tool_id,
                                    tool_name=name,
                                    rule_safety=safety_config,
                                ))
                                existing_resolved.add(entry.path)
                except OSError:
                    continue

        # 对命中的路径进行容量去重计算（如果父目录已被包含，不重复累加总大小）
        resolved_dirs = set()
        for t in targets:
            if os.path.isdir(t.resolved_path):
                resolved_dirs.add(t.resolved_path)

        for t in targets:
            is_nested = False
            for d in resolved_dirs:
                if d != t.resolved_path and t.resolved_path.startswith(d + os.sep):
                    is_nested = True
                    break
            
            if not is_nested:
                total_size += t.size_bytes
                if t.is_safe:
                    safe_size += t.size_bytes
                if t.is_model_weight:
                    model_weight_size += t.size_bytes

        # 状态判定状态机
        if is_running:
            status = "running"
        elif is_installed:
            status = "installed"
        elif len(targets) > 0:
            status = "orphaned"
        else:
            status = "clean"

        return ToolScanReport(
            tool_id=tool_id,
            name=name,
            category=category,
            vendor=vendor,
            homepage=homepage,
            status=status,
            detection_matches=det_matches,
            running_processes=active_processes,
            active_locks=active_locks,
            targets=targets,
            total_size_bytes=total_size,
            safe_size_bytes=safe_size,
            model_weight_size_bytes=model_weight_size
        )

    def scan_all(
        self,
        filter_ids: Optional[List[str]] = None,
        include_root_orphans: bool = True,
        include_channel_redundancy: bool = True,
        include_associations: bool = True,
        max_workers: Optional[int] = None,
    ) -> List[ToolScanReport]:
        """使用 ThreadPoolExecutor 并行扫描所有规则，并联动 RootOrphanScanner、ChannelRedundancyScanner 与 AssociationEngine"""
        all_rules = self.load_rules()
        rules = [r for r in all_rules if not filter_ids or r.get("id") in filter_ids]

        # 扫描周期前预热一次进程快照与本地应用索引，供所有并发任务只读共享
        proc_snapshot = self._get_process_snapshot(refresh=True)
        self._get_installed_bundle_ids(refresh=True)

        run_root = include_root_orphans and (filter_ids is None or "root-orphans" in filter_ids)
        run_channels = include_channel_redundancy and (filter_ids is None or "channel-redundancy" in filter_ids)
        run_assoc = include_associations and (filter_ids is None or "orphan-associations" in filter_ids)

        total_tasks = len(rules) + int(run_root) + int(run_channels) + int(run_assoc)
        if total_tasks == 0:
            return []

        if max_workers is not None:
            workers = max(1, min(max_workers, total_tasks))
        else:
            workers = min(max(4, (os.cpu_count() or 4) + 2), 10, total_tasks)

        if workers <= 1:
            reports = [self.scan_tool(r) for r in rules]
            if run_root:
                reports.append(RootOrphanScanner().scan())
            if run_channels:
                reports.append(
                    ChannelRedundancyScanner(
                        rules=all_rules,
                        use_builtin_defaults=True,
                        process_snapshot=proc_snapshot,
                    ).scan()
                )
            if run_assoc:
                reports.append(AssociationEngine(rules=all_rules, running_processes=proc_snapshot).scan())
            return reports

        with ThreadPoolExecutor(max_workers=workers) as executor:
            def _run_rule_in_pool(rule: Dict[str, Any]) -> ToolScanReport:
                self._pool_local.in_pool = True
                try:
                    return self.scan_tool(rule)
                finally:
                    self._pool_local.in_pool = False

            futures = [executor.submit(_run_rule_in_pool, r) for r in rules]
            if run_root:
                futures.append(executor.submit(lambda: RootOrphanScanner().scan()))
            if run_channels:
                futures.append(
                    executor.submit(
                        lambda: ChannelRedundancyScanner(
                            rules=all_rules,
                            use_builtin_defaults=True,
                            process_snapshot=proc_snapshot,
                        ).scan()
                    )
                )
            if run_assoc:
                futures.append(
                    executor.submit(
                        lambda: AssociationEngine(rules=all_rules, running_processes=proc_snapshot).scan()
                    )
                )
            return [fut.result() for fut in futures]
