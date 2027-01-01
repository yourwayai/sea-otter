"""
规则库规范校验模块 (Rule Schema v1.2 Validator)
负责对收录的 YAML 规则进行 Schema v1.2 规范校验（支持通道分支、端侧模型与幽灵目录规则）。
"""

import os
import re
from typing import Any, List, Optional, Tuple

from sea_otter.safety import (
    PROTECTED_SYSTEM_PATHS,
    get_protected_user_roots,
    is_protected_home_asset,
    is_system_redline_path,
    normalize_path,
)

SCHEMA_VERSION = "v1.2"

# 合法的工具一级分类
VALID_CATEGORIES = {
    "ide",
    "cli-agent",
    "desktop-agent",
    "runtime",
    "extension",
    "browser",
}

# 合法的 targets 子分类
VALID_TARGET_CATEGORIES = {
    "caches",
    "preferences",
    "credentials",
    "ai_models",
    "data_and_history",
    "configs",
    "binaries_and_scripts",
}

# 合法的四级安全风险等级
VALID_RISK_LEVELS = {
    "L1_SAFE",
    "L2_ORPHAN",
    "L3_IN_USE",
    "L4_DANGER",
}

ID_REGEX = re.compile(r"^[a-z0-9-]+$")

# 各层级允许的字段集合（与 schema/rule.schema.json 的 additionalProperties: false 对齐）
ROOT_ALLOWED_KEYS = {
    "id", "name", "category", "vendor", "homepage", "protection",
    "detection", "channels", "targets", "ghost_rules", "safety",
}
PROTECTION_ALLOWED_KEYS = {"process_names", "lock_files"}
DETECTION_ALLOWED_KEYS = {"app_bundle_id", "app_paths", "cli_binaries"}
CHANNELS_ALLOWED_KEYS = {"current_channel", "stable_data_path", "related_channels"}
RELATED_CHANNEL_ALLOWED_KEYS = {
    "id", "name", "channel", "data_path", "cache_path",
    "process_name", "app_bundle_id", "app_path",
}
GHOST_RULES_ALLOWED_KEYS = {"root_patterns"}
GHOST_PATTERN_ALLOWED_KEYS = {"regex", "description", "risk_level", "target_roots"}
SAFETY_ALLOWED_KEYS = {"protect_git_repos", "protect_workspaces", "exclude_paths"}
TARGET_ITEM_ALLOWED_KEYS = {
    "path", "description", "default_selected", "contains_secrets",
    "is_model_weight", "model_name", "model_format", "regenerable",
    "risk_level", "prunable", "sub_targets",
}


def _check_unknown_keys(obj: dict, allowed: set, context: str, errors: List[str]) -> None:
    """校验对象中不存在 Schema 未声明的额外字段 (additionalProperties: false)"""
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        errors.append(f"{context} 包含未定义的额外字段: {', '.join(unknown)}")


def validate_target_path_policy(path: str) -> Optional[str]:
    """
    规则目标路径策略：规则不应声明安全层本来就会硬拦截的路径 (系统红线库 / 开发者核心资产 /
    受保护的系统或用户根目录 / 卷根)。这类路径出现在规则里几乎总是写错了，在 `rules validate`
    阶段就报出来，比等到 clean 时被静默拦截要清楚得多。合法返回 None，否则返回错误说明。
    """
    if not isinstance(path, str) or not path.strip():
        return None
    norm = normalize_path(path)
    # 含通配符时额外检查通配符之前的字面部分，避免 ~/Library/Keychains/* 这类写法绕过检查
    static_prefix = norm.split("*", 1)[0].rstrip("/\\")
    for candidate in dict.fromkeys((norm, static_prefix)):
        if not candidate:
            continue
        is_redline, redline_reason = is_system_redline_path(candidate)
        if is_redline:
            return f"目标路径命中系统红线库，不应出现在规则中 ({redline_reason}): {path}"
        hit, home_reason = is_protected_home_asset(candidate)
        if hit:
            return f"目标路径命中开发者核心资产保护，不应出现在规则中 ({home_reason}): {path}"
        if candidate in PROTECTED_SYSTEM_PATHS or candidate in get_protected_user_roots():
            return f"目标路径指向受保护的系统/用户根目录，不应出现在规则中: {path}"
        if len([p for p in candidate.split(os.sep) if p]) <= 2:
            return f"目标路径层级过浅 (卷根/用户根)，存在整盘删除风险，不应出现在规则中: {path}"
    return None


def validate_target_item(item: Any, path_context: str = "target") -> List[str]:
    """校验单项目标 (targetItem) 规范"""
    errors = []
    if not isinstance(item, dict):
        return [f"{path_context}: 目标必须是字典对象，收到 {type(item).__name__}"]
    _check_unknown_keys(item, TARGET_ITEM_ALLOWED_KEYS, path_context, errors)

    # 1. 必填字段
    if "path" not in item or not isinstance(item["path"], str) or not item["path"].strip():
        errors.append(f"{path_context}: 缺少非空字符串 path 字段")
    else:
        policy_error = validate_target_path_policy(item["path"])
        if policy_error:
            errors.append(f"{path_context}: {policy_error}")
    if "description" not in item or not isinstance(item["description"], str) or not item["description"].strip():
        errors.append(f"{path_context}: 缺少非空字符串 description 字段")

    # 2. 可选类型约束
    if "risk_level" in item:
        if item["risk_level"] not in VALID_RISK_LEVELS:
            errors.append(
                f"{path_context}: risk_level '{item['risk_level']}' 非法，必须为 {sorted(VALID_RISK_LEVELS)} 之一"
            )

    for bool_field in ["default_selected", "contains_secrets", "is_model_weight", "regenerable", "prunable"]:
        if bool_field in item and not isinstance(item[bool_field], bool):
            errors.append(f"{path_context}: {bool_field} 必须是布尔值 (boolean)")

    for str_field in ["model_name", "model_format"]:
        if str_field in item and not isinstance(item[str_field], str):
            errors.append(f"{path_context}: {str_field} 必须是字符串")

    # 3. 递归校验子目标 (sub_targets)
    if "sub_targets" in item:
        sub_list = item["sub_targets"]
        if not isinstance(sub_list, list):
            errors.append(f"{path_context}: sub_targets 必须是列表")
        else:
            for idx, sub in enumerate(sub_list):
                sub_errors = validate_target_item(sub, f"{path_context}.sub_targets[{idx}]")
                errors.extend(sub_errors)

    return errors


def validate_channels(channels: Any) -> List[str]:
    """校验 Schema v1.2 多通道分支 (channels) 规范"""
    errors = []
    if not isinstance(channels, dict):
        return [f"channels 必须是字典对象，收到 {type(channels).__name__}"]
    _check_unknown_keys(channels, CHANNELS_ALLOWED_KEYS, "channels", errors)

    if "current_channel" in channels and not isinstance(channels["current_channel"], str):
        errors.append("channels.current_channel 必须是字符串")
    if "stable_data_path" in channels and not isinstance(channels["stable_data_path"], str):
        errors.append("channels.stable_data_path 必须是字符串")

    if "related_channels" in channels:
        rel_list = channels["related_channels"]
        if not isinstance(rel_list, list):
            errors.append("channels.related_channels 必须是列表")
        else:
            for idx, ch in enumerate(rel_list):
                ctx = f"channels.related_channels[{idx}]"
                if not isinstance(ch, dict):
                    errors.append(f"{ctx} 必须是字典对象")
                    continue
                _check_unknown_keys(ch, RELATED_CHANNEL_ALLOWED_KEYS, ctx, errors)
                if "id" not in ch or not isinstance(ch["id"], str) or not ch["id"].strip():
                    errors.append(f"{ctx} 缺失必要非空字符串 id 字段")
                if "name" not in ch or not isinstance(ch["name"], str) or not ch["name"].strip():
                    errors.append(f"{ctx} 缺失必要非空字符串 name 字段")
                for opt_str in ["channel", "data_path", "cache_path", "process_name", "app_bundle_id", "app_path"]:
                    if opt_str in ch and not isinstance(ch[opt_str], str):
                        errors.append(f"{ctx}.{opt_str} 必须是字符串")
                # 通道的数据/缓存目录同样是清理目标，必须通过路径策略
                for target_key in ("data_path", "cache_path"):
                    if isinstance(ch.get(target_key), str):
                        policy_error = validate_target_path_policy(ch[target_key])
                        if policy_error:
                            errors.append(f"{ctx}.{target_key}: {policy_error}")
    return errors


def validate_ghost_rules(ghost_rules: Any) -> List[str]:
    """校验 Schema v1.2 根目录与幽灵项匹配规则 (ghost_rules) 规范"""
    errors = []
    if not isinstance(ghost_rules, dict):
        return [f"ghost_rules 必须是字典对象，收到 {type(ghost_rules).__name__}"]
    _check_unknown_keys(ghost_rules, GHOST_RULES_ALLOWED_KEYS, "ghost_rules", errors)

    if "root_patterns" in ghost_rules:
        patterns = ghost_rules["root_patterns"]
        if not isinstance(patterns, list):
            errors.append("ghost_rules.root_patterns 必须是列表")
        else:
            for idx, pat in enumerate(patterns):
                ctx = f"ghost_rules.root_patterns[{idx}]"
                if not isinstance(pat, dict):
                    errors.append(f"{ctx} 必须是字典对象")
                    continue
                _check_unknown_keys(pat, GHOST_PATTERN_ALLOWED_KEYS, ctx, errors)
                if "regex" not in pat or not isinstance(pat["regex"], str) or not pat["regex"].strip():
                    errors.append(f"{ctx} 缺失必要非空字符串 regex 字段")
                else:
                    try:
                        re.compile(pat["regex"])
                    except re.error as e:
                        errors.append(f"{ctx} 正则表达式语法非法: {pat['regex']} ({e})")

                if "description" not in pat or not isinstance(pat["description"], str) or not pat["description"].strip():
                    errors.append(f"{ctx} 缺失必要非空字符串 description 字段")

                if "risk_level" in pat and pat["risk_level"] not in VALID_RISK_LEVELS:
                    errors.append(f"{ctx} risk_level '{pat['risk_level']}' 非法，必须为 {sorted(VALID_RISK_LEVELS)} 之一")

                if "target_roots" in pat:
                    if not isinstance(pat["target_roots"], list) or not all(isinstance(r, str) for r in pat["target_roots"]):
                        errors.append(f"{ctx}.target_roots 必须是字符串列表")
                    else:
                        for root in pat["target_roots"]:
                            policy_error = validate_target_path_policy(root)
                            if policy_error:
                                errors.append(f"{ctx}.target_roots: {policy_error}")

    return errors


def validate_rule_schema_v12(rule: Any) -> Tuple[bool, List[str]]:
    """
    全量校验单条规则是否完全符合 Rule Schema v1.2 规范
    返回: (is_valid: bool, error_messages: List[str])
    """
    errors: List[str] = []
    if not isinstance(rule, dict):
        return False, [f"规则根对象必须是字典，收到 {type(rule).__name__}"]
    _check_unknown_keys(rule, ROOT_ALLOWED_KEYS, "规则", errors)

    # 1. 必填核心元数据
    rid = rule.get("id")
    if not rid or not isinstance(rid, str):
        errors.append("规则缺失必要 id 字段 (字符串)")
    elif not ID_REGEX.match(rid):
        errors.append(f"规则 id '{rid}' 格式不合法，必须由小写字母、数字和连字符组成 (^[a-z0-9-]+$)")

    name = rule.get("name")
    if not name or not isinstance(name, str) or not name.strip():
        errors.append("规则缺失必要 name 字段 (非空字符串)")

    category = rule.get("category")
    if not category or not isinstance(category, str):
        errors.append("规则缺失必要 category 字段")
    elif category not in VALID_CATEGORIES:
        errors.append(f"category '{category}' 非法，必须为 {sorted(VALID_CATEGORIES)} 之一")

    # 2. 目标分类字典 (targets)
    targets = rule.get("targets")
    if targets is None or not isinstance(targets, dict) or len(targets) == 0:
        errors.append("规则缺失 targets 定义或 targets 为空字典")
    else:
        for cat_name, items in targets.items():
            if cat_name not in VALID_TARGET_CATEGORIES:
                errors.append(f"targets 包含未知分类 '{cat_name}'，合法分类为 {sorted(VALID_TARGET_CATEGORIES)}")
            if not isinstance(items, list):
                errors.append(f"targets.{cat_name} 必须是目标项列表")
            else:
                for idx, it in enumerate(items):
                    item_errs = validate_target_item(it, f"targets.{cat_name}[{idx}]")
                    errors.extend(item_errs)

    # 3. 多通道分支矩阵 (channels, Schema v1.2 新增)
    if "channels" in rule:
        ch_errs = validate_channels(rule["channels"])
        errors.extend(ch_errs)

    # 4. 根目录与幽灵异常规则 (ghost_rules, Schema v1.2 新增)
    if "ghost_rules" in rule:
        gh_errs = validate_ghost_rules(rule["ghost_rules"])
        errors.extend(gh_errs)

    # 5. 存活保护 (protection)
    if "protection" in rule:
        prot = rule["protection"]
        if not isinstance(prot, dict):
            errors.append("protection 必须是字典对象")
        else:
            _check_unknown_keys(prot, PROTECTION_ALLOWED_KEYS, "protection", errors)
            for p_list in ["process_names", "lock_files"]:
                if p_list in prot and not isinstance(prot[p_list], list):
                    errors.append(f"protection.{p_list} 必须是字符串列表")

    # 6. 安装检测 (detection)
    if "detection" in rule:
        det = rule["detection"]
        if not isinstance(det, dict):
            errors.append("detection 必须是字典对象")
        else:
            _check_unknown_keys(det, DETECTION_ALLOWED_KEYS, "detection", errors)
            for d_list in ["app_bundle_id", "app_paths", "cli_binaries"]:
                if d_list in det and not isinstance(det[d_list], list):
                    errors.append(f"detection.{d_list} 必须是字符串列表")

    # 7. 安全防线配置 (safety)
    if "safety" in rule:
        safe = rule["safety"]
        if not isinstance(safe, dict):
            errors.append("safety 必须是字典对象")
        else:
            _check_unknown_keys(safe, SAFETY_ALLOWED_KEYS, "safety", errors)
            for s_bool in ["protect_git_repos", "protect_workspaces"]:
                if s_bool in safe and not isinstance(safe[s_bool], bool):
                    errors.append(f"safety.{s_bool} 必须是布尔值")
            if "exclude_paths" in safe and not isinstance(safe["exclude_paths"], list):
                errors.append("safety.exclude_paths 必须是字符串列表")

    return (len(errors) == 0, errors)
