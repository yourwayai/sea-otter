"""
扫描与清理编排服务层 (Scan & Clean Orchestration Service)
统一 CLI 与 MCP Server 共用的模式解析、报告生成、目标过滤与清理候选筛选逻辑，
避免两套入口各自维护一份实现导致行为漂移。
"""

import os
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from sea_otter.scanner import (
    AssociationEngine,
    BUILTIN_TOOL_IDS,
    ChannelRedundancyScanner,
    RootOrphanScanner,
    RuleScanner,
    TargetMatch,
    ToolScanReport,
)
from sea_otter.safety import RiskLevel

VALID_SCAN_MODES = ("all", "models", "slim", "ghosts", "channels", "associations", "secrets")
VALID_CLEAN_MODES = ("default", "models", "slim", "ghosts", "channels", "associations")

# 这些清理模式本身即针对 L3 在用软件减负项，无需用户再显式传 --include-l3
_L3_IMPLICIT_CLEAN_MODES = ("models", "slim", "channels")
_GHOST_CATEGORIES = ("ghost", "skeleton", "locks", "temp_images")


def find_unknown_tool_ids(scanner: RuleScanner, tools: Optional[Sequence[str]]) -> List[str]:
    """
    找出用户显式指定、却无法对应任何规则或内置扫描器的工具 ID。
    拼错 ID (curser) 或规则因校验失败被拒绝加载都会落到这里：与其静默报告“没有可清理目标”，
    不如让调用方明确知道请求没有被理解。
    """
    if not tools:
        return []
    known = scanner.known_tool_ids() | set(BUILTIN_TOOL_IDS)
    return [t for t in tools if t and t not in known]


def resolve_scan_mode(
    *,
    models: bool = False,
    slim: bool = False,
    ghosts: bool = False,
    channels: bool = False,
    associations: bool = False,
    secrets: bool = False,
) -> str:
    """将 CLI 的布尔开关收敛为单一扫描模式（优先级与历史行为保持一致）。"""
    flags = (
        (models, "models"),
        (slim, "slim"),
        (ghosts, "ghosts"),
        (channels, "channels"),
        (associations, "associations"),
        (secrets, "secrets"),
    )
    for enabled, mode in flags:
        if enabled:
            return mode
    return "all"


def resolve_clean_mode(
    *,
    models: bool = False,
    slim: bool = False,
    ghosts: bool = False,
    channels: bool = False,
    associations: bool = False,
) -> str:
    """将 CLI 的清理开关收敛为单一清理模式。"""
    flags = (
        (models, "models"),
        (slim, "slim"),
        (ghosts, "ghosts"),
        (channels, "channels"),
        (associations, "associations"),
    )
    for enabled, mode in flags:
        if enabled:
            return mode
    return "default"


def _path_segments_lower(path: str) -> set:
    """将路径按分隔符拆分为小写路径段集合，用于精确匹配目录名而非任意子串。"""
    return {seg.lower() for seg in path.replace("\\", "/").split("/") if seg}


def is_slim_target(t: TargetMatch) -> bool:
    """判定目标是否属于安全减负 (--slim) 范围：纯缓存、会话大附件、向量库与工具链。"""
    if t.category in ("credentials", "configs") or t.contains_secrets:
        return False
    lower_path = t.resolved_path.lower()
    if any(lower_path.endswith(ext) for ext in (".sqlite", ".sqlite3", ".db", ".plist")):
        return False
    segments = _path_segments_lower(t.resolved_path)
    return bool(
        t.prunable
        or t.is_model_weight
        or t.category in ("caches", "ai_models")
        or "files" in segments
        or "knowledgebase" in segments
        or "indexeddb" in segments
        or "toolchain" in segments
    )


def recompute_report_totals(report: ToolScanReport) -> None:
    """按当前 targets 重新汇总报告的体积指标。"""
    report.total_size_bytes = sum(t.size_bytes for t in report.targets)
    report.safe_size_bytes = sum(t.size_bytes for t in report.targets if t.is_safe)
    report.model_weight_size_bytes = sum(t.size_bytes for t in report.targets if t.is_model_weight)


def run_reports_for_mode(
    scanner: RuleScanner,
    tools: Optional[Sequence[str]] = None,
    mode: str = "all",
) -> List[ToolScanReport]:
    """按扫描模式生成报告并过滤目标，CLI scan/clean 与 MCP 共用。"""
    tools_filter = [t for t in tools if t] if tools else None

    if mode == "ghosts" and not tools_filter:
        ghost_rules = [r for r in scanner.load_rules() if "ghost_rules" in r]
        reports = [scanner.scan_tool(r) for r in ghost_rules]
        reports.append(RootOrphanScanner().scan())
    elif mode == "channels" and not tools_filter:
        all_rules = scanner.load_rules()
        reports = [ChannelRedundancyScanner(rules=all_rules, use_builtin_defaults=True).scan()]
    elif mode == "associations" and not tools_filter:
        all_rules = scanner.load_rules()
        reports = [AssociationEngine(rules=all_rules).scan()]
    else:
        reports = scanner.scan_all(filter_ids=tools_filter)

    if mode == "models":
        for r in reports:
            r.targets = [t for t in r.targets if t.is_model_weight or t.category == "ai_models"]
            recompute_report_totals(r)
    elif mode == "slim":
        for r in reports:
            r.targets = [t for t in r.targets if is_slim_target(t)]
            recompute_report_totals(r)
    elif mode == "ghosts":
        for r in reports:
            r.targets = [
                t for t in r.targets
                if t.ghost_type is not None or t.category in _GHOST_CATEGORIES
            ]
            recompute_report_totals(r)
    elif mode == "channels":
        for r in reports:
            r.targets = [t for t in r.targets if t.channel_name is not None]
            recompute_report_totals(r)
    elif mode == "associations":
        for r in reports:
            r.targets = [t for t in r.targets if t.association_tier is not None]
            recompute_report_totals(r)
    elif mode == "secrets":
        for r in reports:
            r.targets = [t for t in r.targets if t.contains_secrets]
            recompute_report_totals(r)

    return reports


@dataclass
class CleanSelection:
    """清理候选目标筛选结果与跳过统计。"""
    candidates: List[TargetMatch] = field(default_factory=list)
    skipped_unsafe: int = 0
    skipped_l3_count: int = 0
    skipped_l3_bytes: int = 0
    skipped_secrets_count: int = 0


def _dedupe_overlapping_candidates(candidates: Sequence[TargetMatch]) -> List[TargetMatch]:
    """去除父子路径重叠：父目录已入选时移除其子路径，避免 dry-run 重复统计空间及清理冲突。"""
    paths = [os.path.normpath(t.resolved_path) for t in candidates]
    kept: List[TargetMatch] = []
    for norm, t in zip(paths, candidates):
        is_nested = any(
            other != norm and norm.startswith(other + os.sep)
            for other in paths
        )
        if not is_nested:
            kept.append(t)
    return kept


def select_clean_candidates(
    reports: Sequence[ToolScanReport],
    *,
    mode: str = "default",
    categories_filter: Optional[Sequence[str]] = None,
    include_l3: bool = False,
    include_secrets: bool = False,
) -> CleanSelection:
    """从扫描报告中筛选可清理候选，并统计被四级安全矩阵拦截 / 跳过的目标。"""
    if mode in _L3_IMPLICIT_CLEAN_MODES:
        include_l3 = True

    selection = CleanSelection()
    for r in reports:
        for t in r.targets:
            if not t.tool_id:
                t.tool_id = r.tool_id
            if not t.tool_name:
                t.tool_name = r.name

            if categories_filter and t.category not in categories_filter:
                continue

            if mode == "models" and not (t.is_model_weight or t.category == "ai_models"):
                continue
            if mode == "slim" and not is_slim_target(t):
                continue
            if mode == "ghosts" and t.ghost_type is None and t.category not in _GHOST_CATEGORIES:
                continue
            if mode == "channels" and t.channel_name is None:
                continue
            if mode == "associations" and t.association_tier is None:
                continue

            # 1. L4 绝对系统红线或被安全防线拦截的目标，绝对阻断
            if t.risk_level == RiskLevel.L4_DANGER.value or not t.is_safe:
                selection.skipped_unsafe += 1
                continue

            # 2. L3 在用软件减负默认不勾选，需显式授权或使用专项模式
            if t.risk_level == RiskLevel.L3_IN_USE.value and not include_l3:
                selection.skipped_l3_count += 1
                selection.skipped_l3_bytes += t.size_bytes
                continue

            # 3. 敏感凭据默认跳过，需显式授权
            if t.contains_secrets and not include_secrets:
                selection.skipped_secrets_count += 1
                continue

            selection.candidates.append(t)

    selection.candidates = _dedupe_overlapping_candidates(selection.candidates)
    return selection
