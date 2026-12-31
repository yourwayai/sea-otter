"""
Sea-Otter 测试: CLI 与 MCP 共用的编排服务层 (sea_otter.service)
"""

import unittest

from sea_otter.scanner import TargetMatch, ToolScanReport
from sea_otter.service import (
    is_slim_target,
    recompute_report_totals,
    resolve_clean_mode,
    resolve_scan_mode,
    select_clean_candidates,
)


def _target(**overrides):
    base = dict(
        category="caches",
        raw_path="/tmp/demo",
        resolved_path="/tmp/demo",
        description="demo",
        size_bytes=100,
        file_count=1,
        contains_secrets=False,
        is_model_weight=False,
        default_selected=True,
        is_safe=True,
        safety_reason="ok",
        risk_level="L2_ORPHAN",
        tool_id="demo-tool",
        tool_name="Demo",
    )
    base.update(overrides)
    return TargetMatch(**base)


def _report(targets):
    return ToolScanReport(
        tool_id="demo-tool",
        name="Demo",
        category="ai-ide",
        vendor="Demo",
        homepage="",
        status="orphaned",
        targets=targets,
    )


class TestModeResolution(unittest.TestCase):
    def test_scan_mode_precedence(self):
        self.assertEqual(resolve_scan_mode(), "all")
        self.assertEqual(resolve_scan_mode(models=True), "models")
        self.assertEqual(resolve_scan_mode(slim=True, secrets=True), "slim")
        self.assertEqual(resolve_scan_mode(ghosts=True), "ghosts")
        self.assertEqual(resolve_scan_mode(channels=True), "channels")
        self.assertEqual(resolve_scan_mode(associations=True), "associations")
        self.assertEqual(resolve_scan_mode(secrets=True), "secrets")

    def test_clean_mode_resolution(self):
        self.assertEqual(resolve_clean_mode(), "default")
        self.assertEqual(resolve_clean_mode(models=True), "models")
        self.assertEqual(resolve_clean_mode(slim=True), "slim")
        self.assertEqual(resolve_clean_mode(ghosts=True), "ghosts")
        self.assertEqual(resolve_clean_mode(channels=True), "channels")
        self.assertEqual(resolve_clean_mode(associations=True), "associations")


class TestCleanCandidateSelection(unittest.TestCase):
    def test_slim_target_rules(self):
        self.assertTrue(is_slim_target(_target(category="caches")))
        self.assertTrue(is_slim_target(_target(category="data_and_history", prunable=True)))
        self.assertTrue(is_slim_target(_target(category="data_and_history", resolved_path="/tmp/Chat/Data/Files/a.bin")))
        self.assertFalse(is_slim_target(_target(category="configs", prunable=True)))
        self.assertFalse(is_slim_target(_target(category="credentials")))
        self.assertFalse(is_slim_target(_target(category="caches", contains_secrets=True)))
        self.assertFalse(is_slim_target(_target(category="data_and_history", resolved_path="/tmp/store.sqlite", prunable=True)))

    def test_slim_target_path_segment_precision(self):
        # "Profiles"/"dotfiles" 不得因包含 "files" 子串而误判为会话大附件
        self.assertFalse(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/Profiles/user_data",
            prunable=False,
        )))
        self.assertFalse(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/dotfiles/my_app",
            prunable=False,
        )))
        # 真实 Files / KnowledgeBase / IndexedDB / Toolchain 路径段仍命中
        self.assertTrue(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/Data/Files/session.bin",
            prunable=False,
        )))
        self.assertTrue(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/Data/KnowledgeBase/doc.md",
            prunable=False,
        )))
        self.assertTrue(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/IndexedDB/leveldb",
            prunable=False,
        )))
        self.assertTrue(is_slim_target(_target(
            category="data_and_history",
            resolved_path="/tmp/SomeApp/Toolchain/bin",
            prunable=False,
        )))

    def test_prunable_badge_path_segment_precision(self):
        from sea_otter.ui import get_prunable_badge
        badge_ok = get_prunable_badge(True, "/tmp/SomeApp/Data/Files/a.bin", "会话附件")
        self.assertIn("会话大附件", badge_ok)
        badge_profiles = get_prunable_badge(True, "/tmp/SomeApp/Profiles/user_data", "普通数据")
        self.assertNotIn("会话大附件", badge_profiles)
        badge_dotfiles = get_prunable_badge(True, "/tmp/SomeApp/dotfiles/my_app", "普通数据")
        self.assertNotIn("会话大附件", badge_dotfiles)
        badge_toolchain = get_prunable_badge(True, "/tmp/SomeApp/Toolchain/bin", "运行时")
        self.assertIn("运行时组件", badge_toolchain)
        badge_dot_toolchain = get_prunable_badge(True, "/tmp/SomeApp/mytoolchainx/bin", "运行时")
        self.assertNotIn("运行时组件", badge_dot_toolchain)

    def test_filters_unsafe_l3_and_secrets(self):
        safe = _target()
        l4 = _target(risk_level="L4_DANGER", is_safe=False)
        l3 = _target(risk_level="L3_IN_USE", category="caches")
        secret = _target(contains_secrets=True)
        report = _report([safe, l4, l3, secret])

        sel = select_clean_candidates([report], mode="default")
        self.assertEqual(sel.candidates, [safe])
        self.assertEqual(sel.skipped_unsafe, 1)
        self.assertEqual(sel.skipped_l3_count, 1)
        self.assertEqual(sel.skipped_l3_bytes, 100)
        self.assertEqual(sel.skipped_secrets_count, 1)

        sel_authorized = select_clean_candidates([report], mode="default", include_l3=True, include_secrets=True)
        self.assertEqual(len(sel_authorized.candidates), 3)

    def test_special_modes_imply_include_l3(self):
        l3_cached = _target(risk_level="L3_IN_USE", category="caches")
        l3_plain = _target(risk_level="L3_IN_USE", category="data_and_history", resolved_path="/tmp/docs/readme.txt")
        report = _report([l3_cached, l3_plain])
        sel = select_clean_candidates([report], mode="slim")
        self.assertEqual(sel.candidates, [l3_cached])

    def test_mode_filters_and_category_filter(self):
        model = _target(category="ai_models", is_model_weight=True)
        ghost = _target(category="ghost", ghost_type="null_dir")
        channel = _target(category="caches", channel_name="beta")
        assoc = _target(category="preferences", association_tier=1)
        report = _report([model, ghost, channel, assoc])
        self.assertEqual(select_clean_candidates([report], mode="models").candidates, [model])
        self.assertEqual(select_clean_candidates([report], mode="ghosts").candidates, [ghost])
        self.assertEqual(select_clean_candidates([report], mode="channels").candidates, [channel])
        self.assertEqual(select_clean_candidates([report], mode="associations").candidates, [assoc])
        filtered = select_clean_candidates([report], mode="default", categories_filter=["caches"])
        self.assertEqual(filtered.candidates, [channel])

    def test_recompute_totals(self):
        report = _report([_target(size_bytes=100), _target(size_bytes=50, is_model_weight=True)])
        recompute_report_totals(report)
        self.assertEqual(report.total_size_bytes, 150)
        self.assertEqual(report.safe_size_bytes, 150)
        self.assertEqual(report.model_weight_size_bytes, 50)


if __name__ == "__main__":
    unittest.main()

    def test_overlapping_parent_child_candidates_dedup(self):
        parent = _target(category="caches", resolved_path="/tmp/App/Data")
        child = _target(category="caches", resolved_path="/tmp/App/Data/Files/a.bin")
        sibling = _target(category="caches", resolved_path="/tmp/App/DataBackup")
        report = _report([parent, child, sibling])
        sel = select_clean_candidates([report], mode="default")
        paths = [c.resolved_path for c in sel.candidates]
        self.assertEqual(paths, ["/tmp/App/Data", "/tmp/App/DataBackup"])
        self.assertEqual(sum(c.size_bytes for c in sel.candidates), 200)
