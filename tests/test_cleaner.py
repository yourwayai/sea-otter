"""
Sea-Otter 测试: 安全清理与原子隔离区回滚测试
"""

import os
import shutil
import tempfile
import unittest
import json

from sea_otter.scanner import TargetMatch
from sea_otter.safety import RiskLevel
from sea_otter.cleaner import (
    SafeCleaner,
    QuarantineManager,
    QUARANTINE_DIR_PREFIX,
)

class TestSafeCleaner(unittest.TestCase):
    def setUp(self):
        # 隔离区指向临时目录，确保单元测试绝不触碰真实 ~/.Trash
        self.test_dir = tempfile.mkdtemp(prefix="sea_otter_test_")
        self.trash_dir = os.path.join(self.test_dir, ".Trash")
        os.makedirs(self.trash_dir)
        self.cleaner = SafeCleaner(use_trash=True, quarantine_base_dir=self.trash_dir)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_dry_run_does_not_delete(self):
        dummy_file = os.path.join(self.test_dir, "cache.tmp")
        with open(dummy_file, "w") as f:
            f.write("test cache data")

        target = TargetMatch(
            category="caches",
            raw_path=dummy_file,
            resolved_path=dummy_file,
            description="测试缓存",
            size_bytes=len("test cache data"),
            file_count=1,
            contains_secrets=False,
            is_model_weight=False,
            default_selected=True,
            is_safe=True,
            safety_reason="安全"
        )

        res = self.cleaner.clean_target(target, dry_run=True)
        self.assertTrue(res.success)
        self.assertTrue(res.is_dry_run)
        self.assertTrue(os.path.exists(dummy_file), "Dry-run 模式下文件不应被删除")

    def test_secret_protection_by_default(self):
        dummy_secret = os.path.join(self.test_dir, "token.json")
        with open(dummy_secret, "w") as f:
            f.write('{"token": "secret123"}')

        target = TargetMatch(
            category="credentials",
            raw_path=dummy_secret,
            resolved_path=dummy_secret,
            description="测试凭据",
            size_bytes=20,
            file_count=1,
            contains_secrets=True,
            is_model_weight=False,
            default_selected=True,
            is_safe=True,
            safety_reason="安全"
        )

        # 未传 force_secret 时应被跳过
        res = self.cleaner.clean_target(target, dry_run=False, force_secret=False)
        self.assertFalse(res.success)
        self.assertEqual(res.method_used, "skipped_secret")
        self.assertTrue(os.path.exists(dummy_secret), "敏感文件未明确授权不应被清理")

    def test_safe_cleanup_moves_to_quarantine(self):
        """清理后原路径消失，目标应归档到隔离区并记录会话，可随时回滚"""
        dummy_file = os.path.join(self.test_dir, "trash_me.tmp")
        with open(dummy_file, "w") as f:
            f.write("trash me safely")

        target = TargetMatch(
            category="caches",
            raw_path=dummy_file,
            resolved_path=dummy_file,
            description="隔离区测试",
            size_bytes=15,
            file_count=1,
            contains_secrets=False,
            is_model_weight=False,
            default_selected=True,
            is_safe=True,
            safety_reason="安全"
        )

        res = self.cleaner.clean_target(target, dry_run=False)
        self.assertTrue(res.success)
        self.assertEqual(res.method_used, "quarantine")
        self.assertFalse(os.path.exists(dummy_file), "归档至隔离区后原路径文件应已不存在")
        self.assertIsNotNone(res.quarantine_path)
        self.assertTrue(os.path.exists(res.quarantine_path))
        self.assertIsNotNone(self.cleaner.last_session_id)
        self.assertTrue(self.cleaner.last_quarantine_dir.startswith(self.trash_dir))
        self.assertIsNotNone(self.cleaner.last_manifest_path)
        self.assertTrue(os.path.exists(self.cleaner.last_manifest_path))

    def test_l4_target_strictly_blocked(self):
        """测试 L4 绝对系统红线被 cleaner 强制拦截"""
        home = os.path.expanduser("~")
        tcc_path = os.path.join(home, "Library/Application Support/com.apple.TCC")
        target = TargetMatch(
            category="preferences",
            raw_path=tcc_path,
            resolved_path=tcc_path,
            description="TCC 权限库",
            size_bytes=1024,
            file_count=1,
            contains_secrets=False,
            is_model_weight=False,
            default_selected=False,
            is_safe=False,
            safety_reason="触发系统红线硬白名单保护",
            risk_level="L4_DANGER"
        )
        res = self.cleaner.clean_target(target, dry_run=False)
        self.assertFalse(res.success)
        self.assertEqual(res.method_used, "blocked")
        self.assertIn("L4 绝对系统红线", res.message)


class TestQuarantineRollback(unittest.TestCase):
    """测试 Task 06: 原子隔离区与一键无损回滚系统 (Quarantine & Rollback)"""

    def _make_workspace(self, tmp_dir: str):
        app_support = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
        trash_dir = os.path.join(tmp_dir, "Users", "tester", ".Trash")
        os.makedirs(app_support, exist_ok=True)
        os.makedirs(trash_dir, exist_ok=True)
        return app_support, trash_dir

    def test_quarantine_manifest_and_full_rollback(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_support, trash_dir = self._make_workspace(tmp_dir)

            # 创建测试残留：Skype 目录、散落 png 文件、以及两个同名的 Cache 目录
            skype_dir = os.path.join(app_support, "Skype")
            os.makedirs(os.path.join(skype_dir, "Profile"))
            with open(os.path.join(skype_dir, "Profile", "db.dat"), "wb") as f:
                f.write(b"skype_data_123")

            png_file = os.path.join(app_support, "2052-TM10002069.png")
            with open(png_file, "wb") as f:
                f.write(b"png_bytes")

            cache_a = os.path.join(app_support, "AppA", "Cache")
            cache_b = os.path.join(app_support, "AppB", "Cache")
            os.makedirs(cache_a)
            os.makedirs(cache_b)
            with open(os.path.join(cache_a, "a.bin"), "wb") as f:
                f.write(b"aaa")
            with open(os.path.join(cache_b, "b.bin"), "wb") as f:
                f.write(b"bbb")

            targets = [
                TargetMatch(
                    category="data_and_history",
                    raw_path=skype_dir,
                    resolved_path=skype_dir,
                    description="Skype 已卸载孤儿目录",
                    size_bytes=14,
                    file_count=1,
                    contains_secrets=False,
                    is_model_weight=False,
                    default_selected=True,
                    is_safe=True,
                    safety_reason="孤儿残留",
                    risk_level=RiskLevel.L2_ORPHAN.value,
                    tool_id="skype",
                    tool_name="Skype",
                ),
                TargetMatch(
                    category="temp_images",
                    raw_path=png_file,
                    resolved_path=png_file,
                    description="历史引导图",
                    size_bytes=9,
                    file_count=1,
                    contains_secrets=False,
                    is_model_weight=False,
                    default_selected=True,
                    is_safe=True,
                    safety_reason="L1",
                    risk_level=RiskLevel.L1_SAFE.value,
                    tool_id="root-orphans",
                    tool_name="Root Orphans",
                ),
                TargetMatch(
                    category="caches",
                    raw_path=cache_a,
                    resolved_path=cache_a,
                    description="AppA Cache",
                    size_bytes=3,
                    file_count=1,
                    contains_secrets=False,
                    is_model_weight=False,
                    default_selected=True,
                    is_safe=True,
                    safety_reason="L2",
                    risk_level=RiskLevel.L2_ORPHAN.value,
                    tool_id="app-a",
                    tool_name="AppA",
                ),
                TargetMatch(
                    category="caches",
                    raw_path=cache_b,
                    resolved_path=cache_b,
                    description="AppB Cache",
                    size_bytes=3,
                    file_count=1,
                    contains_secrets=False,
                    is_model_weight=False,
                    default_selected=True,
                    is_safe=True,
                    safety_reason="L2",
                    risk_level=RiskLevel.L2_ORPHAN.value,
                    tool_id="app-b",
                    tool_name="AppB",
                ),
            ]

            cleaner = SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir)
            results = cleaner.clean_targets(targets, dry_run=False)
            self.assertTrue(all(r.success for r in results))
            self.assertTrue(all(r.method_used == "quarantine" for r in results))
            self.assertIsNotNone(cleaner.last_session_id)
            self.assertIsNotNone(cleaner.last_quarantine_dir)
            self.assertTrue(os.path.basename(cleaner.last_quarantine_dir).startswith(QUARANTINE_DIR_PREFIX))

            # 原路径均已被移走
            for p in [skype_dir, png_file, cache_a, cache_b]:
                self.assertFalse(os.path.exists(p))

            # 验证 manifest.json 结构与关键元数据
            self.assertTrue(os.path.isfile(cleaner.last_manifest_path))
            with open(cleaner.last_manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

            self.assertEqual(manifest["version"], "1.2.0")
            self.assertEqual(manifest["session_id"], cleaner.last_session_id)
            self.assertEqual(manifest["total_reclaimed_bytes"], 29)
            self.assertEqual(manifest["status"], "active")
            self.assertEqual(len(manifest["items"]), 4)
            self.assertEqual(manifest["items"][0]["app_id"], "skype")
            self.assertEqual(manifest["items"][0]["original_path"], skype_dir)
            self.assertEqual(manifest["items"][0]["risk_level"], "L2_ORPHAN")
            # 同名 Cache 目录应自动去重命名，互不覆盖
            self.assertNotEqual(
                manifest["items"][2]["target_relative_path"],
                manifest["items"][3]["target_relative_path"],
            )

            qm = QuarantineManager(quarantine_base_dir=trash_dir)
            sessions = qm.list_sessions()
            self.assertEqual(len(sessions), 1)

            # 1. Dry-run 回滚不改变文件状态
            dry_rb = qm.rollback_session(cleaner.last_session_id, dry_run=True)
            self.assertEqual(dry_rb.restored_count, 4)
            self.assertFalse(os.path.exists(skype_dir))

            # 2. 正式一键无损回滚 (省略 session_id 默认回滚最新会话)
            rb = qm.rollback_session(dry_run=False)
            self.assertEqual(rb.restored_count, 4)
            self.assertEqual(rb.failed_count, 0)
            self.assertTrue(os.path.isfile(os.path.join(skype_dir, "Profile", "db.dat")))
            self.assertTrue(os.path.isfile(png_file))
            with open(os.path.join(cache_a, "a.bin"), "rb") as f:
                self.assertEqual(f.read(), b"aaa")
            with open(os.path.join(cache_b, "b.bin"), "rb") as f:
                self.assertEqual(f.read(), b"bbb")

            # 3. 验证 manifest 已标记为 rolled_back，重复回滚会安全跳过
            with open(cleaner.last_manifest_path, "r", encoding="utf-8") as f:
                manifest_after = json.load(f)
            self.assertEqual(manifest_after["status"], "rolled_back")
            rb_again = qm.rollback_session(cleaner.last_session_id, dry_run=False)
            self.assertEqual(rb_again.restored_count, 0)
            self.assertTrue(all(r.skipped for r in rb_again.results))

    def test_rollback_conflict_and_path_traversal_guard(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_support, trash_dir = self._make_workspace(tmp_dir)
            target_file = os.path.join(app_support, "conflict.log")
            with open(target_file, "w") as f:
                f.write("original_content")

            target = TargetMatch(
                category="caches",
                raw_path=target_file,
                resolved_path=target_file,
                description="日志",
                size_bytes=16,
                file_count=1,
                contains_secrets=False,
                is_model_weight=False,
                default_selected=True,
                is_safe=True,
                safety_reason="L1",
                risk_level=RiskLevel.L1_SAFE.value,
                tool_id="test",
                tool_name="Test",
            )
            cleaner = SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir)
            cleaner.clean_targets([target], dry_run=False)

            # 原路径出现新建同名文件 -> 默认不覆盖
            with open(target_file, "w") as f:
                f.write("new_file")

            qm = QuarantineManager(quarantine_base_dir=trash_dir)
            rb_conflict = qm.rollback_session(cleaner.last_session_id, overwrite=False)
            self.assertEqual(rb_conflict.failed_count, 1)
            self.assertIn("已存在同名", rb_conflict.results[0].message)
            with open(target_file, "r") as f:
                self.assertEqual(f.read(), "new_file")

            # 使用 overwrite=True 强制恢复
            rb_force = qm.rollback_session(cleaner.last_session_id, overwrite=True)
            self.assertEqual(rb_force.restored_count, 1)
            with open(target_file, "r") as f:
                self.assertEqual(f.read(), "original_content")

            # 路径穿越防护校验
            with open(cleaner.last_manifest_path, "r", encoding="utf-8") as f:
                m = json.load(f)
            m["items"][0]["rolled_back"] = False
            m["items"][0]["target_relative_path"] = "../../etc/passwd"
            qm.write_manifest(cleaner.last_quarantine_dir, m)
            rb_traversal = qm.rollback_session(cleaner.last_session_id)
            self.assertEqual(rb_traversal.failed_count, 1)
            self.assertIn("越界", rb_traversal.results[0].message)


class TestAppleScriptEscaping(unittest.TestCase):
    """Finder AppleScript 路径转义应同时处理反斜杠与双引号"""

    def test_escape_quotes_and_backslashes(self):
        raw = '/Users/test/My "Weird" \\ Folder'
        escaped = SafeCleaner._escape_applescript_string(raw)
        self.assertEqual(escaped, '/Users/test/My \\"Weird\\" \\\\ Folder')


class TestBatch2SafetyHardening(unittest.TestCase):
    """Batch 2: 回滚覆盖安全校验与 rule_safety 透传"""

    def test_rollback_overwrite_refuses_protected_target(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_support = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            trash_dir = os.path.join(tmp_dir, "Users", "tester", ".Trash")
            os.makedirs(app_support)
            os.makedirs(trash_dir)

            victim = os.path.join(app_support, "orphan.log")
            with open(victim, "w", encoding="utf-8") as f:
                f.write("quarantine_me")

            target = TargetMatch(
                category="caches",
                raw_path=victim,
                resolved_path=victim,
                description="log",
                size_bytes=13,
                file_count=1,
                contains_secrets=False,
                is_model_weight=False,
                default_selected=True,
                is_safe=True,
                safety_reason="L1",
                risk_level=RiskLevel.L1_SAFE.value,
                tool_id="demo",
                tool_name="Demo",
            )
            cleaner = SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir)
            cleaner.clean_targets([target], dry_run=False)

            # 构造被篡改的 manifest：original_path 指向受保护的系统红线路径，且该路径已存在
            protected_dir = os.path.join(tmp_dir, "Library", "Application Support", "com.apple.TCC")
            os.makedirs(protected_dir)
            protected_file = os.path.join(protected_dir, "TCC.db")
            with open(protected_file, "w", encoding="utf-8") as f:
                f.write("must_not_be_deleted")

            qm = QuarantineManager(quarantine_base_dir=trash_dir)
            with open(cleaner.last_manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            manifest["items"][0]["original_path"] = protected_file
            qm.write_manifest(cleaner.last_quarantine_dir, manifest)

            report = qm.rollback_session(cleaner.last_session_id, dry_run=False, overwrite=True)
            self.assertEqual(report.failed_count, 1)
            self.assertIn("拒绝覆盖受保护路径", report.results[0].message)
            self.assertTrue(os.path.isfile(protected_file), "受保护路径不得被覆盖删除")
            with open(protected_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "must_not_be_deleted")

    def test_cleaner_precheck_honors_rule_safety_exclude_paths(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            trash_dir = os.path.join(tmp_dir, ".Trash")
            protected_dir = os.path.join(tmp_dir, "MyProject")
            os.makedirs(trash_dir)
            os.makedirs(protected_dir)
            excluded_file = os.path.join(protected_dir, "important.txt")
            with open(excluded_file, "w", encoding="utf-8") as f:
                f.write("keep me")

            target = TargetMatch(
                category="caches",
                raw_path=excluded_file,
                resolved_path=excluded_file,
                description="cache in excluded path",
                size_bytes=7,
                file_count=1,
                contains_secrets=False,
                is_model_weight=False,
                default_selected=True,
                is_safe=True,
                safety_reason="L2",
                risk_level=RiskLevel.L2_ORPHAN.value,
                tool_id="demo",
                tool_name="Demo",
                rule_safety={"exclude_paths": [protected_dir]},
            )
            cleaner = SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir)
            res = cleaner.clean_target(target, dry_run=False)
            self.assertFalse(res.success)
            self.assertEqual(res.method_used, "blocked")
            self.assertIn("严格排除路径", res.message)
            self.assertTrue(os.path.isfile(excluded_file), "规则排除路径内的文件应被硬拦截")
