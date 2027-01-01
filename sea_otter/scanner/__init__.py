"""
扫描引擎包 (Scanner Engine)
对外统一导出各专项扫描器与数据模型，保持 `from sea_otter.scanner import ...` 兼容。
"""

from sea_otter.scanner.common import compute_path_size_and_count, compute_path_stats
from sea_otter.scanner.models import TargetMatch, ToolScanReport
from sea_otter.scanner.ai_models import AIModelInspectionResult, AIModelScanner
from sea_otter.scanner.secrets import SecretAuditResult, SecretLeakAuditor
from sea_otter.scanner.orphans import RootOrphanScanner
from sea_otter.scanner.channels import ChannelRedundancyScanner
from sea_otter.scanner.associations import InstalledAppInfo, AssociationResult, AssociationEngine
from sea_otter.scanner.rules import BUILTIN_TOOL_IDS, RuleScanner

__all__ = [
    "compute_path_size_and_count",
    "compute_path_stats",
    "TargetMatch",
    "ToolScanReport",
    "AIModelInspectionResult",
    "AIModelScanner",
    "SecretAuditResult",
    "SecretLeakAuditor",
    "RootOrphanScanner",
    "ChannelRedundancyScanner",
    "InstalledAppInfo",
    "AssociationResult",
    "AssociationEngine",
    "BUILTIN_TOOL_IDS",
    "RuleScanner",
]
