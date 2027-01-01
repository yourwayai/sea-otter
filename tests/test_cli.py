"""
Sea-Otter 测试: 命令行入口 (sea-otter CLI) 端到端测试

全部子进程都在一次性 HOME 沙箱中运行 (见 fixtures.py)：既不触碰运行机器的真实 ~/.Trash 与真实工具数据，
结果也不依赖机器上装了哪些软件。会改动沙箱的用例各自使用独立的私有 HOME。
"""

import json
import os
import tempfile
import unittest

import fixtures
from sea_otter.cleaner import QUARANTINE_DIR_PREFIX

APP_SUPPORT = os.path.join("Library", "Application Support")


def _targets(reports):
    """展平 scan --json 输出中的全部 (tool_id, target)"""
    return [(r["id"], t) for r in reports for t in r.get("targets", [])]


def _orphan_rule(rule_id, path):
    """一条探测不到任何安装、只含单个数据目录的规则 (路径需事先做旧才是“已卸载”状态)"""
    return f"""id: {rule_id}
name: {rule_id}
category: cli-agent
detection:
  cli_binaries:
    - ~/.nonexistent/bin/{rule_id}
targets:
  data_and_history:
    - path: {path}
      description: fixture data
"""


class TestCLIExecution(unittest.TestCase):
    """只读与 dry-run 路径：共享同一个沙箱 HOME"""

    @classmethod
    def setUpClass(cls):
        cls.temp_root, cls.home = fixtures.build_fake_home()

    @classmethod
    def tearDownClass(cls):
        fixtures.cleanup(cls.temp_root)

    def cli(self, *args, **kwargs):
        return fixtures.run_cli(self.home, *args, **kwargs)

    def scan_json(self, *args):
        proc = self.cli("scan", *args, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_cli_rules_list(self):
        proc = self.cli("rules", "list")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("当前规则库共收录", proc.stdout)

    def test_cli_rules_validate(self):
        proc = self.cli("rules", "validate")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("条规则完全合规", proc.stdout)

    def test_cli_scan_json(self):
        data = self.scan_json()
        self.assertIsInstance(data, list)
        self.assertGreaterEqual(len(data), 12)
        # 校验返回数据中的 targets 包含 risk_level 字段且符合 L1~L4 规范
        for tool in data:
            for t in tool.get("targets", []):
                self.assertIn("risk_level", t)
                self.assertIn(t["risk_level"], ["L1_SAFE", "L2_ORPHAN", "L3_IN_USE", "L4_DANGER"])
                self.assertIn("safety_reason", t)

    def test_cli_clean_dry_run(self):
        proc = self.cli("clean", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_models_flag(self):
        targets = _targets(self.scan_json("-m"))
        self.assertTrue(targets, "夹具中的 .gguf 权重应被 --models 模式识别")
        for _tool, t in targets:
            self.assertTrue(t.get("is_model_weight") or t.get("category") == "ai_models")

    def test_cli_clean_models_dry_run(self):
        proc = self.cli("clean", "google-chrome", "--models", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_slim_flag(self):
        targets = _targets(self.scan_json("cherry-studio", "--slim"))
        self.assertTrue(targets, "夹具中 Cherry Studio 的可裁剪子目标应被 --slim 模式识别")
        for _tool, t in targets:
            self.assertNotIn(t.get("category"), ["credentials", "configs"])
            self.assertFalse(any(t["path"].endswith(ext) for ext in [".sqlite", ".db", ".plist"]))

    def test_cli_clean_slim_dry_run(self):
        proc = self.cli("clean", "cherry-studio", "--slim", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("安全减负模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_ghosts_flag(self):
        targets = _targets(self.scan_json("--ghosts"))
        names = {os.path.basename(t["path"]) for _tool, t in targets}
        self.assertIn("(null)", names)
        self.assertTrue(any(t.get("ghost_type") == "skeleton_dir" for _tool, t in targets))
        for _tool, t in targets:
            self.assertTrue(
                t.get("ghost_type") is not None
                or t.get("category") in ["ghost", "skeleton", "locks", "temp_images"]
            )
            self.assertEqual(t.get("risk_level"), "L1_SAFE")

    def test_cli_clean_ghosts_dry_run(self):
        proc = self.cli("clean", "--ghosts", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("根目录散落与幽灵清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_channels_flag(self):
        targets = _targets(self.scan_json("--channels"))
        self.assertTrue(targets, "夹具中停用 120 天的 Chrome Canary 应被识别为测试通道孤岛")
        for _tool, t in targets:
            self.assertIsNotNone(t.get("channel_name"))
            self.assertGreaterEqual(t.get("inactive_days", 0), 90)

    def test_cli_clean_channels_dry_run(self):
        proc = self.cli("clean", "--channels", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("多通道发布孤岛清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_rollback_list(self):
        proc = self.cli("rollback", "--list", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsInstance(json.loads(proc.stdout), list)

    def test_cli_scan_associations_flag(self):
        targets = _targets(self.scan_json("-A"))
        self.assertTrue(targets, "夹具中含 Info.plist 的孤儿目录应被反向映射引擎识别")
        for _tool, t in targets:
            self.assertIn(t.get("association_tier"), [1, 2, 3])
            if t["association_tier"] <= 2:
                self.assertEqual(t.get("risk_level"), "L2_ORPHAN")
            else:
                # 三级启发式只是推测，不得标成“明确已卸载”
                self.assertEqual(t.get("risk_level"), "L3_IN_USE")
                self.assertFalse(t.get("default_selected"))

    def test_cli_clean_associations_dry_run(self):
        proc = self.cli("clean", "-A", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("三级反向映射孤儿清理模式", proc.stdout)
        self.assertIn("Dry-run 只读模式", proc.stdout)

    def test_cli_scan_secrets_flag(self):
        targets = _targets(self.scan_json("-S"))
        self.assertTrue(targets, "夹具中的 auth.json 明文凭据应被审计出来")
        for _tool, t in targets:
            self.assertTrue(t.get("contains_secrets"))
            self.assertIn("secret_findings", t)

    def test_cli_rules_validate_invalid_schema_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with open(os.path.join(tmp_dir, "bad-rule.yaml"), "w", encoding="utf-8") as f:
                f.write(
                    "id: Invalid_ID_Uppercase\n"
                    "name: Broken Rule\n"
                    "category: not-a-category\n"
                    "targets:\n"
                    "  caches:\n"
                    "    - path: /tmp/x\n"
                    "      description: demo\n"
                )
            proc = self.cli("rules", "validate", extra_env={"SEA_OTTER_RULES_DIR": tmp_dir})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("校验失败", proc.stdout)

    def test_cli_rules_validate_malformed_yaml_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with open(os.path.join(tmp_dir, "malformed.yaml"), "w", encoding="utf-8") as f:
                f.write("id: [unclosed\n  targets: :::\n")
            proc = self.cli("rules", "validate", extra_env={"SEA_OTTER_RULES_DIR": tmp_dir})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("解析失败", proc.stdout)

    def test_cli_rollback_missing_session_returns_nonzero(self):
        proc = self.cli("rollback", "no-such-session-xyz", "--json")
        self.assertNotEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertFalse(data.get("success"))

    def test_cli_scan_json_stdout_not_polluted_by_broken_rule(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with open(os.path.join(tmp_dir, "malformed.yaml"), "w", encoding="utf-8") as f:
                f.write("id: [unclosed\n  targets: :::\n")
            proc = self.cli("scan", "zed", "--json", extra_env={"SEA_OTTER_RULES_DIR": tmp_dir})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIsInstance(json.loads(proc.stdout), list)
            self.assertIn("读取规则文件", proc.stderr)

    def test_cli_version_uses_package_version(self):
        from sea_otter import __version__
        proc = self.cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(f"Sea-Otter v{__version__}", proc.stdout)

    def test_cli_mutually_exclusive_mode_flags(self):
        for sub in ("scan", "clean"):
            proc = self.cli(sub, "--models", "--slim")
            self.assertNotEqual(proc.returncode, 0, f"{sub} 同时传 --models 与 --slim 应报互斥错误")
            self.assertIn("not allowed with argument", proc.stderr)


class TestCLISafetyGates(unittest.TestCase):
    """会改动沙箱或依赖确认门禁的路径：每个用例使用独立的私有 HOME"""

    def setUp(self):
        self.temp_root, self.home = fixtures.build_fake_home(tool_ids=[])
        self.app_support = os.path.join(self.home, APP_SUPPORT)

    def tearDown(self):
        fixtures.cleanup(self.temp_root)

    def cli(self, *args, **kwargs):
        return fixtures.run_cli(self.home, *args, **kwargs)

    def _add_orphan(self, rule_id, rel_path, age_days):
        data_dir = os.path.join(self.home, rel_path)
        fixtures.write(os.path.join(data_dir, "state.db"), b"state")
        if age_days:
            fixtures.age_tree(data_dir, age_days)
        fixtures.write_user_rule(self.home, f"{rule_id}.yaml", _orphan_rule(rule_id, f"~/{rel_path}"))
        return data_dir

    def test_recently_written_orphan_is_never_default_selected(self):
        """安装探测落空但目录近期仍有写入 -> 不得判为“明确已卸载”并默认勾选"""
        data_dir = self._add_orphan("active-tool", os.path.join(APP_SUPPORT, "ActiveTool"), age_days=0)

        (_tool, t), = _targets(json.loads(self.cli("scan", "active-tool", "--json").stdout))
        self.assertEqual(t["risk_level"], "L3_IN_USE")
        self.assertFalse(t["default_selected"])
        self.assertIn("写入记录", t["safety_reason"])

        # 默认 clean (不带 --include-l3) 不得把它列为待清理目标
        proc = self.cli("clean", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("ActiveTool", proc.stdout)
        self.assertIn("--include-l3", proc.stdout)
        self.assertTrue(os.path.isdir(data_dir))

        # 同一目录做旧 30 天后，才符合“已卸载残留”的语义
        fixtures.age_tree(data_dir, 30)
        (_tool, t), = _targets(json.loads(self.cli("scan", "active-tool", "--json").stdout))
        self.assertEqual(t["risk_level"], "L2_ORPHAN")
        self.assertTrue(t["default_selected"])

    def test_cli_clean_rejects_rules_failing_validation(self):
        """校验失败的规则 (含指向 ~/Library/Keychains 的规则) 不得被 clean 加载执行"""
        keychain = fixtures.write(os.path.join(self.home, "Library", "Keychains", "login.keychain-db"), b"k")
        fixtures.age_tree(keychain, 30)
        bad_dir = os.path.join(self.app_support, "BadRule")
        fixtures.write(os.path.join(bad_dir, "cache.bin"), b"c")
        fixtures.age_tree(bad_dir, 30)

        # 1. 字段非法
        fixtures.write_user_rule(self.home, "bad-rule.yaml", _orphan_rule("bad-rule", "~/Library/Application Support/BadRule")
                                 .replace("category: cli-agent", "category: not-a-category"))
        # 2. 字段合法，但目标命中系统红线库
        fixtures.write_user_rule(self.home, "keychain-rule.yaml", _orphan_rule("keychain-rule", "~/Library/Keychains"))

        proc = self.cli("rules", "validate")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("category 'not-a-category' 非法", proc.stdout)
        self.assertIn("系统红线库", proc.stdout)

        proc = self.cli("clean", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("未通过 Schema 校验，已拒绝加载", proc.stderr)
        self.assertNotIn("BadRule", proc.stdout)
        self.assertNotIn("Keychains", proc.stdout)

        # 显式点名被拒绝的规则 -> 用法错误，而不是静默“没有可清理目标”
        proc = self.cli("clean", "keychain-rule", "--dry-run")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("未知的工具 ID", proc.stderr)
        self.assertNotIn("Keychains", proc.stdout)
        self.assertTrue(os.path.isfile(keychain))

    def test_cli_clean_exit_code_nonzero_when_move_fails(self):
        rel = os.path.join(APP_SUPPORT, "LockedApp", "Cache")
        cache_dir = self._add_orphan("locked-tool", rel, age_days=30)
        parent = os.path.dirname(cache_dir)
        fixtures.make_read_only_parent(parent)
        try:
            proc = self.cli("clean", "locked-tool", "-y")
        finally:
            fixtures.restore_writable(parent)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("✖", proc.stdout)
        self.assertIn("未能归档", proc.stdout)
        self.assertTrue(os.path.isdir(cache_dir), "移动失败时原目录必须完好")

    def test_cli_clean_requires_confirmation_when_stdin_closed(self):
        data_dir = self._add_orphan("quiet-tool", os.path.join(APP_SUPPORT, "QuietTool"), age_days=30)

        proc = self.cli("clean", "quiet-tool")  # 无 -y 且 stdin 关闭
        self.assertEqual(proc.returncode, 1)
        self.assertIn("未获得确认", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertTrue(os.path.isdir(data_dir))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".Trash")))

        proc = self.cli("clean", "quiet-tool", "-y")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(data_dir))
        sessions = [d for d in os.listdir(os.path.join(self.home, ".Trash")) if d.startswith(QUARANTINE_DIR_PREFIX)]
        self.assertEqual(len(sessions), 1)

    def test_cli_rollback_json_requires_explicit_yes(self):
        """--json 只是输出格式，不能顺带绕过确认：--force --json 不带 -y 不得覆盖任何文件"""
        rel = os.path.join(APP_SUPPORT, "RbTool", "Cache")
        cache_dir = self._add_orphan("rb-tool", rel, age_days=30)
        proc = self.cli("clean", "rb-tool", "-y")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(cache_dir))

        # 清理之后原路径被新文件占用
        new_file = fixtures.write(os.path.join(cache_dir, "NEW-work.txt"), "work created after the clean")

        proc = self.cli("rollback", "--force", "--json")
        self.assertEqual(proc.returncode, 1)
        out = json.loads(proc.stdout)
        self.assertTrue(out["needs_confirmation"])
        self.assertFalse(out["success"])
        self.assertTrue(os.path.isfile(new_file), "未经 -y 确认不得删除原路径上的新文件")

        proc = self.cli("rollback", "--force", "--json", "-y")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["success"])
        self.assertEqual(out["restored_count"], 1)
        self.assertTrue(os.path.isfile(os.path.join(cache_dir, "state.db")))
        self.assertFalse(os.path.exists(new_file))

    def test_cli_rollback_lists_interrupted_session_without_manifest(self):
        """旧版本被打断的清理会留下没有清单的隔离目录；rollback 必须让它可见"""
        session_dir = os.path.join(self.home, ".Trash", f"{QUARANTINE_DIR_PREFIX}20260101_000000")
        fixtures.write(os.path.join(session_dir, "Cache", "fixture.bin"), b"orphaned archive")
        fixtures.write(os.path.join(self.home, ".Trash", f"{QUARANTINE_DIR_PREFIX}20260102_000000", "manifest.json"), "{}")

        proc = self.cli("rollback", "--list", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sessions = json.loads(proc.stdout)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["status"], "interrupted")
        self.assertTrue(sessions[0]["missing_manifest"])
        self.assertEqual([it["name"] for it in sessions[0]["items"]], ["Cache"])

        proc = self.cli("rollback", "--list")
        self.assertIn("缺少清单", proc.stdout)
        self.assertIn("- Cache", proc.stdout)

    def test_cli_unknown_tool_id_is_an_error(self):
        """拼错的工具 ID 不能静默返回“没有可清理目标”"""
        for args in (("clean", "no-such-tool-xyz", "--dry-run"), ("scan", "no-such-tool-xyz", "--json")):
            proc = self.cli(*args)
            self.assertEqual(proc.returncode, 2, args)
            self.assertIn("未知的工具 ID", proc.stderr)


if __name__ == "__main__":
    unittest.main()
