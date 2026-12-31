"""
Sea-Otter 测试: 命令行入口 (sea-otter CLI) 端到端测试
"""

import unittest
import os
import sys
import shutil
import subprocess
import tempfile
import json

# 优先使用已安装的 sea-otter 入口；未安装时回退到 `python -m sea_otter.cli`，避免依赖全局环境
CLI_CMD = [shutil.which("sea-otter") or sys.executable]
if not shutil.which("sea-otter"):
    CLI_CMD += ["-m", "sea_otter.cli"]


class TestCLIExecution(unittest.TestCase):
    def test_cli_rules_list(self):
        proc = subprocess.run([*CLI_CMD, "rules", "list"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("当前规则库共收录", proc.stdout)

    def test_cli_rules_validate(self):
        proc = subprocess.run([*CLI_CMD, "rules", "validate"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("条规则完全合规", proc.stdout)

    def test_cli_scan_json(self):
        proc = subprocess.run([*CLI_CMD, "scan", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        self.assertGreaterEqual(len(data), 12)
        # 校验返回数据中的 targets 包含 risk_level 字段且符合 L1~L4 规范
        for tool in data:
            for t in tool.get("targets", []):
                self.assertIn("risk_level", t)
                self.assertIn(t["risk_level"], ["L1_SAFE", "L2_ORPHAN", "L3_IN_USE", "L4_DANGER"])

    def test_cli_clean_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_models_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "-m", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertTrue(t.get("is_model_weight") or t.get("category") == "ai_models")

    def test_cli_clean_models_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "google-chrome", "--models", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_slim_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "cherry-studio", "--slim", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertNotIn(t.get("category"), ["credentials", "configs"])
                self.assertFalse(any(t["path"].endswith(ext) for ext in [".sqlite", ".db", ".plist"]))

    def test_cli_clean_slim_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "cherry-studio", "--slim", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("安全减负模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_ghosts_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "--ghosts", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertTrue(
                    t.get("ghost_type") is not None
                    or t.get("category") in ["ghost", "skeleton", "locks", "temp_images"]
                )
                self.assertEqual(t.get("risk_level"), "L1_SAFE")

    def test_cli_clean_ghosts_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "--ghosts", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("根目录散落与幽灵清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_channels_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "--channels", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertIsNotNone(t.get("channel_name"))
                self.assertGreaterEqual(t.get("inactive_days", 0), 90)

    def test_cli_clean_channels_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "--channels", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("多通道发布孤岛清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_rollback_list(self):
        proc = subprocess.run([*CLI_CMD, "rollback", "--list", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)

    def test_cli_scan_associations_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "-A", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertIn(t.get("association_tier"), [1, 2, 3])
                self.assertEqual(t.get("risk_level"), "L2_ORPHAN")

    def test_cli_clean_associations_dry_run(self):
        proc = subprocess.run([*CLI_CMD, "clean", "-A", "--dry-run"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("三级反向映射孤儿清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_secrets_flag(self):
        proc = subprocess.run([*CLI_CMD, "scan", "-S", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, list)
        for tool in data:
            for t in tool.get("targets", []):
                self.assertTrue(t.get("contains_secrets"))
                self.assertIn("secret_findings", t)

    def test_cli_rules_validate_invalid_schema_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_rule = os.path.join(tmp_dir, "bad-rule.yaml")
            with open(bad_rule, "w", encoding="utf-8") as f:
                f.write(
                    "id: Invalid_ID_Uppercase\n"
                    "name: Broken Rule\n"
                    "category: not-a-category\n"
                    "targets:\n"
                    "  caches:\n"
                    "    - path: /tmp/x\n"
                    "      description: demo\n"
                )
            env = dict(os.environ, SEA_OTTER_RULES_DIR=tmp_dir)
            proc = subprocess.run([*CLI_CMD, "rules", "validate"], capture_output=True, text=True, env=env)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("校验失败", proc.stdout)

    def test_cli_rules_validate_malformed_yaml_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_rule = os.path.join(tmp_dir, "malformed.yaml")
            with open(bad_rule, "w", encoding="utf-8") as f:
                f.write("id: [unclosed\n  targets: :::\n")
            env = dict(os.environ, SEA_OTTER_RULES_DIR=tmp_dir)
            proc = subprocess.run([*CLI_CMD, "rules", "validate"], capture_output=True, text=True, env=env)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("解析失败", proc.stdout)

    def test_cli_rollback_missing_session_returns_nonzero(self):
        proc = subprocess.run(
            [*CLI_CMD, "rollback", "no-such-session-xyz", "--json"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertFalse(data.get("success"))

    def test_cli_scan_json_stdout_not_polluted_by_broken_rule(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_rule = os.path.join(tmp_dir, "malformed.yaml")
            with open(bad_rule, "w", encoding="utf-8") as f:
                f.write("id: [unclosed\n  targets: :::\n")
            env = dict(os.environ, SEA_OTTER_RULES_DIR=tmp_dir)
            proc = subprocess.run(
                [*CLI_CMD, "scan", "zed", "--json"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertIsInstance(data, list)
            self.assertIn("读取规则文件", proc.stderr)

    def test_cli_version_uses_package_version(self):
        from sea_otter import __version__
        proc = subprocess.run([*CLI_CMD, "--version"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn(f"Sea-Otter v{__version__}", proc.stdout)

    def test_cli_mutually_exclusive_mode_flags(self):
        for sub in ("scan", "clean"):
            proc = subprocess.run(
                [*CLI_CMD, sub, "--models", "--slim"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, f"{sub} 同时传 --models 与 --slim 应报互斥错误")
            self.assertIn("not allowed with argument", proc.stderr)
