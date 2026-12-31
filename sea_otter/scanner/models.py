"""
扫描结果数据模型 (Scanner Data Models)
定义目标匹配项 (TargetMatch) 与工具扫描报告 (ToolScanReport)。
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sea_otter.safety import RiskLevel


@dataclass
class TargetMatch:
    category: str
    raw_path: str
    resolved_path: str
    description: str
    size_bytes: int
    file_count: int
    contains_secrets: bool
    is_model_weight: bool
    default_selected: bool
    is_safe: bool
    safety_reason: str
    risk_level: str = RiskLevel.L2_ORPHAN.value
    model_name: Optional[str] = None
    model_format: Optional[str] = None
    prunable: bool = False
    sub_target_of: Optional[str] = None
    regenerable: bool = True
    ghost_type: Optional[str] = None
    channel_name: Optional[str] = None
    inactive_days: Optional[int] = None
    stable_channel_id: Optional[str] = None
    tool_id: Optional[str] = None
    tool_name: Optional[str] = None
    association_tier: Optional[int] = None
    association_method: Optional[str] = None
    associated_app: Optional[str] = None
    associated_bundle_id: Optional[str] = None
    secret_findings: List[str] = field(default_factory=list)
    secret_severity: Optional[str] = None
    rule_safety: Optional[Dict[str, Any]] = None


@dataclass
class ToolScanReport:
    tool_id: str
    name: str
    category: str
    vendor: str
    homepage: str
    status: str  # "running" | "installed" | "orphaned" | "clean"
    detection_matches: List[str] = field(default_factory=list)
    running_processes: List[str] = field(default_factory=list)
    active_locks: List[str] = field(default_factory=list)
    targets: List[TargetMatch] = field(default_factory=list)
    total_size_bytes: int = 0
    safe_size_bytes: int = 0
    model_weight_size_bytes: int = 0

    @property
    def has_residuals(self) -> bool:
        return len(self.targets) > 0

    @property
    def secret_count(self) -> int:
        return sum(1 for t in self.targets if t.contains_secrets)

    @property
    def is_running(self) -> bool:
        return self.status == "running"

    @property
    def l1_targets(self) -> List[TargetMatch]:
        return [t for t in self.targets if t.risk_level == RiskLevel.L1_SAFE.value]

    @property
    def l2_targets(self) -> List[TargetMatch]:
        return [t for t in self.targets if t.risk_level == RiskLevel.L2_ORPHAN.value]

    @property
    def l3_targets(self) -> List[TargetMatch]:
        return [t for t in self.targets if t.risk_level == RiskLevel.L3_IN_USE.value]

    @property
    def l4_targets(self) -> List[TargetMatch]:
        return [t for t in self.targets if t.risk_level == RiskLevel.L4_DANGER.value]
