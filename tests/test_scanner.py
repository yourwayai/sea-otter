"""
Sea-Otter 测试: 扫描引擎各专项扫描器测试（细粒度裁剪、端侧模型、幽灵、通道、关联、凭据、性能）
"""

import os
import io
import time
import shutil
import tempfile
import threading
import unittest
import json
import sqlite3
import plistlib
import yaml
from contextlib import redirect_stderr
from unittest import mock

import fixtures
from sea_otter.scanner import (
    RuleScanner,
    AIModelScanner,
    RootOrphanScanner,
    ChannelRedundancyScanner,
    AssociationEngine,
    SecretLeakAuditor,
    compute_path_size_and_count,
    compute_path_stats,
)
from sea_otter.safety import RiskLevel
from sea_otter.cleaner import SafeCleaner
from sea_otter.validator import validate_rule_schema_v12

class TestFineGrainedSlimming(unittest.TestCase):
    """测试细粒度子项目分解与安全减负裁剪机制"""

    def setUp(self):
        self.scanner = RuleScanner()

    def test_cherry_studio_rule_structure(self):
        rules = self.scanner.load_rules(filter_ids=["cherry-studio"])
        self.assertEqual(len(rules), 1)
        r = rules[0]
        targets = r.get("targets", {})
        
        # 验证包含本地向量库与附件细分项
        self.assertIn("ai_models", targets)
        self.assertIn("data_and_history", targets)
        self.assertIn("caches", targets)

        paths = [item["path"] for cat in targets.values() for item in cat]
        self.assertTrue(any("IndexedDB" in p for p in paths), "必须收录 IndexedDB 向量嵌入库")
        self.assertTrue(any("Data/Files" in p for p in paths), "必须收录 Data/Files 会话大附件")
        self.assertTrue(any("Data/KnowledgeBase" in p for p in paths), "必须收录 KnowledgeBase 知识库向量索引")

        # 验证核心数据库在排除名单中
        exclude_paths = r.get("safety", {}).get("exclude_paths", [])
        self.assertTrue(any("cherrystudio.sqlite" in ep for ep in exclude_paths), "核心会话 SQLite 必须在排除免疫名单中")
        self.assertTrue(any("agents.db" in ep for ep in exclude_paths), "助手数据库必须在排除免疫名单中")

    def test_sub_targets_expansion_in_scan(self):
        dummy_rule = {
            "id": "test-slim-tool",
            "name": "Test Slim Tool",
            "category": "desktop-agent",
            "targets": {
                "data_and_history": [
                    {
                        "path": "/dummy/parent",
                        "description": "父目录",
                        "sub_targets": [
                            {
                                "path": "/dummy/parent/attachments",
                                "description": "会话大附件",
                                "prunable": True
                            }
                        ]
                    }
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            parent_dir = os.path.join(tmp_dir, "parent")
            attach_dir = os.path.join(parent_dir, "attachments")
            os.makedirs(attach_dir)
            with open(os.path.join(attach_dir, "file.bin"), "wb") as f:
                f.write(b"x" * 1024)

            dummy_rule["targets"]["data_and_history"][0]["path"] = parent_dir
            dummy_rule["targets"]["data_and_history"][0]["sub_targets"][0]["path"] = attach_dir

            report = self.scanner.scan_tool(dummy_rule)
            target_paths = [t.resolved_path for t in report.targets]
            self.assertIn(attach_dir, target_paths, "子项目应被 scan_tool 递归解析")
            attach_target = next(t for t in report.targets if t.resolved_path == attach_dir)
            self.assertTrue(attach_target.prunable)
            self.assertEqual(attach_target.sub_target_of, parent_dir)


class TestAIModelScanner(unittest.TestCase):
    def test_model_file_extensions(self):
        cases = [
            ("model.gguf", "GGUF"),
            ("weights.safetensors", "SafeTensors"),
            ("encoder.onnx", "ONNX"),
            ("checkpoint.pt", "PyTorch Checkpoint"),
            ("model.tflite", "TensorFlow Lite"),
            ("classifier.mlmodel", "CoreML"),
            ("weights.bin", "Binary Weights"),
        ]
        for fname, expected_fmt in cases:
            is_model, fmt = AIModelScanner.is_model_file(f"/dummy/path/{fname}")
            self.assertTrue(is_model, f"文件 {fname} 应被识别为模型")
            self.assertEqual(fmt, expected_fmt)

    def test_gguf_magic_header(self):
        with tempfile.NamedTemporaryFile(suffix=".tmp") as tmp:
            tmp.write(b"GGUF\x00\x00\x00\x03some_tensor_bytes")
            tmp.flush()
            is_model, fmt = AIModelScanner.is_model_file(tmp.name)
            self.assertTrue(is_model)
            self.assertEqual(fmt, "GGUF")

    def test_pth_python_vs_pytorch(self):
        # 1. 文本 .pth (Python path file)
        with tempfile.NamedTemporaryFile(suffix=".pth", mode="w") as tmp_txt:
            tmp_txt.write("import sys; sys.path.insert(0, '/some/dir')\n")
            tmp_txt.flush()
            is_model, _ = AIModelScanner.is_model_file(tmp_txt.name)
            self.assertFalse(is_model, "Python site-packages 路径配置 .pth 不应被误判为模型权重")

        # 2. 二进制 .pth (PyTorch zip or pickle)
        with tempfile.NamedTemporaryFile(suffix=".pth", mode="wb") as tmp_bin:
            tmp_bin.write(b"PK\x03\x04pytorch_archive_bytes")
            tmp_bin.flush()
            is_model, fmt = AIModelScanner.is_model_file(tmp_bin.name)
            self.assertTrue(is_model, "包含 PK 头的 PyTorch .pth 应被识别为模型权重")
            self.assertEqual(fmt, "PyTorch Checkpoint")

    def test_chrome_optguide_detection(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            chrome_opt_dir = os.path.join(tmp_dir, "OptGuideOnDeviceModel", "version_123")
            os.makedirs(chrome_opt_dir)
            manifest_file = os.path.join(chrome_opt_dir, "manifest.json")
            with open(manifest_file, "w") as f:
                json.dump({"BaseModelSpec": {"name": "v3Nano"}}, f)
            weights_file = os.path.join(chrome_opt_dir, "weights.bin")
            with open(weights_file, "wb") as f:
                f.write(b"dummy_weights" * 100)

            res = AIModelScanner.inspect_path(chrome_opt_dir)
            self.assertTrue(res.is_model_weight)
            self.assertIn("Gemini Nano", res.model_name)
            self.assertIn("v3Nano", res.model_name)
            self.assertEqual(res.model_files_count, 1)

    def test_ignore_virtualenv_in_inspect(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            venv_dir = os.path.join(tmp_dir, "my_project", ".venv", "site-packages")
            os.makedirs(venv_dir)
            dummy_onnx = os.path.join(venv_dir, "library_model.onnx")
            with open(dummy_onnx, "wb") as f:
                f.write(b"onnx_content")

            project_dir = os.path.join(tmp_dir, "my_project")
            res = AIModelScanner.inspect_path(project_dir)
            self.assertFalse(res.is_model_weight, "虚拟环境内部库的模型不应导致整个项目目录被误判为端侧模型权重资产")


class TestRootOrphanScanner(unittest.TestCase):
    """测试 Task 04: 跨平台代码 Bug 与根目录散落探测引擎 (RootOrphanScanner)"""

    def _make_root(self, tmp_dir: str) -> str:
        # 使用深层路径避免触发根路径层级过浅保护 (<= 2 层)
        root = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
        os.makedirs(root, exist_ok=True)
        return root

    def test_abnormal_bug_names_detection(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = self._make_root(tmp_dir)
            bug_names = ["(null)", "undefined", "null", "none", "   "]
            for name in bug_names:
                p = os.path.join(root, name)
                os.makedirs(p)
                with open(os.path.join(p, "orphan.dat"), "wb") as f:
                    f.write(b"x" * 16)

            report = RootOrphanScanner(roots=[root]).scan()
            self.assertEqual(report.tool_id, "root-orphans")
            self.assertEqual(report.status, "orphaned")
            found_names = {os.path.basename(t.resolved_path) for t in report.targets}
            self.assertEqual(found_names, set(bug_names))
            for t in report.targets:
                self.assertEqual(t.risk_level, RiskLevel.L1_SAFE.value)
                self.assertTrue(t.is_safe)
                self.assertTrue(t.default_selected)
                self.assertEqual(t.ghost_type, "bug_name")
                self.assertEqual(t.category, "ghost")

    def test_scattered_files_and_dead_locks_detection(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = self._make_root(tmp_dir)
            files = {
                "2052-TM10002069.png": "scattered_file",
                "default.store": "scattered_file",
                ".ACCC_Lock": "dead_lock",
                ".ADCS_Lock": "dead_lock",
                "legacy.lock": "dead_lock",
            }
            for fname in files:
                with open(os.path.join(root, fname), "wb") as f:
                    f.write(b"dummy")

            report = RootOrphanScanner(roots=[root]).scan()
            by_name = {os.path.basename(t.resolved_path): t for t in report.targets}
            self.assertEqual(set(by_name.keys()), set(files.keys()))
            for fname, expected_type in files.items():
                t = by_name[fname]
                self.assertEqual(t.ghost_type, expected_type)
                self.assertEqual(t.risk_level, RiskLevel.L1_SAFE.value)
                self.assertTrue(t.is_safe)
                self.assertTrue(t.default_selected)

    def test_skeleton_empty_dirs_detection_and_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = self._make_root(tmp_dir)

            # 1. 纯空嵌套骨架目录 (< 64KB 且子孙全空) -> 应捕获
            pro_apps = os.path.join(root, "ProApps", "Custom LUTs", "Presets")
            os.makedirs(pro_apps)

            # 2. 仅包含小体积 .DS_Store 的空骨架目录 -> 应捕获
            finder_empty = os.path.join(root, "OldEmptyPlugin")
            os.makedirs(os.path.join(finder_empty, "Sub"))
            with open(os.path.join(finder_empty, ".DS_Store"), "wb") as f:
                f.write(b"\x00" * 4096)

            # 3. 含真实业务文件的正常目录 (即使体积很小) -> 不应被误判
            real_app = os.path.join(root, "RealApp")
            os.makedirs(real_app)
            with open(os.path.join(real_app, "settings.json"), "w") as f:
                f.write("{}")

            # 4. 体积 >= 64KB 的目录 (即使仅有 .DS_Store) -> 不应被误判为骨架空目录
            oversized_ds = os.path.join(root, "LargeMetadataDir")
            os.makedirs(oversized_ds)
            with open(os.path.join(oversized_ds, ".DS_Store"), "wb") as f:
                f.write(b"\x00" * (65 * 1024))

            # 5. 含有 .git 的空工作区目录 -> 强制免疫不捕获
            git_ws = os.path.join(root, "UserRepo")
            os.makedirs(os.path.join(git_ws, ".git"))

            report = RootOrphanScanner(roots=[root]).scan()
            found_names = {os.path.basename(t.resolved_path) for t in report.targets}
            self.assertEqual(found_names, {"ProApps", "OldEmptyPlugin"})
            for t in report.targets:
                self.assertEqual(t.ghost_type, "skeleton_dir")
                self.assertEqual(t.category, "skeleton")
                self.assertEqual(t.risk_level, RiskLevel.L1_SAFE.value)
                self.assertLess(t.size_bytes, RootOrphanScanner.SKELETON_MAX_BYTES)

    def test_system_redline_and_native_dirs_never_flagged(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = self._make_root(tmp_dir)
            for protected_name in [
                "com.apple.TCC",
                "com.apple.spotlight",
                "AskPermission",
                "CoreParsec",
                "AddressBook",
                "Preview",
                "System Preferences",
                "TrustedPeersHelper",
                "accountsd",
                ".DS_Store",
                ".localized",
            ]:
                p = os.path.join(root, protected_name)
                if protected_name in [".DS_Store", ".localized"]:
                    with open(p, "wb") as f:
                        f.write(b"")
                else:
                    os.makedirs(p)

            report = RootOrphanScanner(roots=[root]).scan()
            self.assertEqual(len(report.targets), 0, "系统红线与 macOS 原生空目录绝不应被判定为幽灵残留")
            self.assertEqual(report.status, "clean")

    def test_rule_ghost_patterns_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            chrome_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support", "Google", "Chrome")
            os.makedirs(chrome_dir)
            sock = os.path.join(chrome_dir, ".org.chromium.Chromium.XYZ123")
            with open(sock, "wb") as f:
                f.write(b"")

            rule = {
                "id": "mock-chrome",
                "name": "Mock Chrome",
                "category": "browser",
                "targets": {"caches": [{"path": os.path.join(chrome_dir, "NonExistentCache"), "description": "cache"}]},
                "ghost_rules": {
                    "root_patterns": [
                        {
                            "regex": r"^\.org\.chromium\.Chromium\..*$",
                            "description": "Chromium 临时残留套接字",
                            "risk_level": "L1_SAFE",
                            "target_roots": [chrome_dir],
                        }
                    ]
                },
            }
            report = RuleScanner().scan_tool(rule)
            self.assertEqual(len(report.targets), 1)
            t = report.targets[0]
            self.assertEqual(t.resolved_path, sock)
            self.assertEqual(t.ghost_type, "rule_ghost")
            self.assertEqual(t.risk_level, RiskLevel.L1_SAFE.value)
            self.assertTrue(t.default_selected)

    def test_l1_root_orphan_dry_run_and_clean(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = self._make_root(tmp_dir)
            null_dir = os.path.join(root, "(null)")
            os.makedirs(null_dir)
            report = RootOrphanScanner(roots=[root]).scan()
            self.assertEqual(len(report.targets), 1)

            cleaner = SafeCleaner(use_trash=True)
            dry_results = cleaner.clean_targets(report.targets, dry_run=True)
            self.assertEqual(len(dry_results), 1)
            self.assertTrue(dry_results[0].success)
            self.assertTrue(os.path.exists(null_dir))


class TestChannelRedundancyScanner(unittest.TestCase):
    """测试 Task 05: 浏览器与 IDE 多通道发布孤岛检测引擎 (ChannelRedundancyScanner)"""

    def _set_mtime(self, path: str, ts: float):
        os.utime(path, (ts, ts))

    def test_edge_and_chrome_rules_have_valid_channels(self):
        scanner = RuleScanner()
        rules = scanner.load_rules(filter_ids=["microsoft-edge", "google-chrome"])
        self.assertEqual(len(rules), 2)
        for r in rules:
            is_valid, errors = validate_rule_schema_v12(r)
            self.assertTrue(is_valid, f"{r['id']} 校验失败: {errors}")
            self.assertIn("channels", r)
            self.assertGreaterEqual(len(r["channels"]["related_channels"]), 2)

    def test_channel_cross_check_detects_stale_orphan_and_installed(self):
        now = 1_800_000_000.0
        recent_ts = now - 2 * 86400        # 2 天前活跃
        stale_120d_ts = now - 120 * 86400  # 120 天未启动 (> 90 天)
        active_15d_ts = now - 15 * 86400   # 15 天前启动 (< 90 天，不应误报)

        with tempfile.TemporaryDirectory() as tmp_dir:
            base = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            cache_base = os.path.join(tmp_dir, "Users", "tester", "Library", "Caches")
            stable_data = os.path.join(base, "Microsoft Edge")
            canary_data = os.path.join(base, "Microsoft Edge Canary")
            canary_cache = os.path.join(cache_base, "Microsoft Edge Canary")
            dev_data = os.path.join(base, "Microsoft Edge Dev")
            dev_app = os.path.join(tmp_dir, "Applications", "Microsoft Edge Dev.app")
            beta_data = os.path.join(base, "Microsoft Edge Beta")

            for d in [stable_data, canary_data, canary_cache, dev_data, dev_app, beta_data]:
                os.makedirs(d, exist_ok=True)

            # 写入占位文件并精确设定时间戳
            stable_state = os.path.join(stable_data, "Local State")
            with open(stable_state, "w") as f:
                f.write("{}")
            self._set_mtime(stable_state, recent_ts)
            self._set_mtime(stable_data, recent_ts)

            canary_file = os.path.join(canary_data, "History")
            with open(canary_file, "wb") as f:
                f.write(b"x" * 2048)
            self._set_mtime(canary_file, stale_120d_ts)
            self._set_mtime(canary_data, stale_120d_ts)

            canary_cache_file = os.path.join(canary_cache, "cache.bin")
            with open(canary_cache_file, "wb") as f:
                f.write(b"c" * 4096)
            self._set_mtime(canary_cache_file, stale_120d_ts)
            self._set_mtime(canary_cache, stale_120d_ts)

            dev_file = os.path.join(dev_data, "Preferences")
            with open(dev_file, "w") as f:
                f.write("{}")
            self._set_mtime(dev_file, stale_120d_ts)
            self._set_mtime(dev_data, stale_120d_ts)

            beta_file = os.path.join(beta_data, "Preferences")
            with open(beta_file, "w") as f:
                f.write("{}")
            self._set_mtime(beta_file, active_15d_ts)
            self._set_mtime(beta_data, active_15d_ts)

            mock_rule = {
                "id": "microsoft-edge",
                "name": "Microsoft Edge",
                "category": "browser",
                "protection": {"lock_files": [os.path.join(stable_data, "SingletonLock")]},
                "channels": {
                    "current_channel": "stable",
                    "related_channels": [
                        {
                            "id": "edge-canary",
                            "name": "Microsoft Edge Canary",
                            "channel": "canary",
                            "data_path": canary_data,
                            "app_path": os.path.join(tmp_dir, "Applications", "NonExistent Canary.app"),
                        },
                        {
                            "id": "edge-dev",
                            "name": "Microsoft Edge Dev",
                            "channel": "dev",
                            "data_path": dev_data,
                            "app_path": dev_app,
                        },
                        {
                            "id": "edge-beta",
                            "name": "Microsoft Edge Beta",
                            "channel": "beta",
                            "data_path": beta_data,
                            "app_path": os.path.join(tmp_dir, "Applications", "NonExistent Beta.app"),
                        },
                    ],
                },
                "targets": {"caches": [{"path": canary_cache, "description": "cache"}]},
            }

            report = ChannelRedundancyScanner(rules=[mock_rule], now=now).scan()
            self.assertEqual(report.tool_id, "channel-redundancy")
            self.assertEqual(report.status, "orphaned")
            by_path = {t.resolved_path: t for t in report.targets}

            # Canary (.app 已卸载 + 120天未用) -> L2_ORPHAN + 伴随缓存
            self.assertIn(canary_data, by_path)
            self.assertIn(canary_cache, by_path)
            self.assertEqual(by_path[canary_data].risk_level, RiskLevel.L2_ORPHAN.value)
            self.assertTrue(by_path[canary_data].default_selected)
            self.assertEqual(by_path[canary_data].channel_name, "canary")
            self.assertEqual(by_path[canary_data].inactive_days, 120)

            # Dev (.app 仍在 + 120天未用) -> L3_IN_USE (需确认或 --channels)
            self.assertIn(dev_data, by_path)
            self.assertEqual(by_path[dev_data].risk_level, RiskLevel.L3_IN_USE.value)
            self.assertFalse(by_path[dev_data].default_selected)

            # Beta (15天前用过) -> 不应被判定为孤岛
            self.assertNotIn(beta_data, by_path)

    def test_channel_cross_check_skips_when_stable_inactive_or_test_running(self):
        now = 1_800_000_000.0
        stale_ts = now - 120 * 86400

        with tempfile.TemporaryDirectory() as tmp_dir:
            base = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            stable_data = os.path.join(base, "Google", "Chrome")
            canary_data = os.path.join(base, "Google", "Chrome Canary")
            os.makedirs(stable_data)
            os.makedirs(canary_data)
            self._set_mtime(stable_data, stale_ts)
            self._set_mtime(canary_data, stale_ts)

            mock_rule = {
                "id": "google-chrome",
                "name": "Google Chrome",
                "category": "browser",
                "protection": {"lock_files": [os.path.join(stable_data, "SingletonLock")]},
                "channels": {
                    "current_channel": "stable",
                    "related_channels": [
                        {"id": "chrome-canary", "name": "Chrome Canary", "channel": "canary", "data_path": canary_data}
                    ],
                },
                "targets": {"caches": [{"path": canary_data, "description": "c"}]},
            }

            # 1. Stable 也超过 30 天未活跃 -> Cross-Check 不触发
            report1 = ChannelRedundancyScanner(rules=[mock_rule], now=now).scan()
            self.assertEqual(len(report1.targets), 0)

            # 2. Stable 恢复活跃，但 Canary 持有 SingletonLock (正在运行) -> 保护跳过
            self._set_mtime(stable_data, now - 86400)
            with open(os.path.join(canary_data, "SingletonLock"), "w") as f:
                f.write("lock")
            self._set_mtime(canary_data, stale_ts)
            report2 = ChannelRedundancyScanner(rules=[mock_rule], now=now).scan()
            self.assertEqual(len(report2.targets), 0)


class TestAssociationEngine(unittest.TestCase):
    """测试 Task 08: 应用名与路径脱节的三级反向映射引擎 (Association Engine)"""

    @staticmethod
    def _create_mock_app(app_dir: str, app_filename: str, bundle_id: str, display_name: str, executable: str = ""):
        contents = os.path.join(app_dir, app_filename, "Contents")
        os.makedirs(contents, exist_ok=True)
        plist_data = {
            "CFBundleIdentifier": bundle_id,
            "CFBundleDisplayName": display_name,
            "CFBundleName": display_name,
            "CFBundleExecutable": executable or display_name,
        }
        with open(os.path.join(contents, "Info.plist"), "wb") as f:
            plistlib.dump(plist_data, f)

    @staticmethod
    def _set_tree_time(path: str, ts: float):
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                for fn in files:
                    os.utime(os.path.join(root, fn), (ts, ts))
                for dn in dirs:
                    os.utime(os.path.join(root, dn), (ts, ts))
        os.utime(path, (ts, ts))

    def test_tier1_plist_and_bundle_id_reverse_lookup(self):
        now = 1_800_000_000.0
        with tempfile.TemporaryDirectory() as tmp_dir:
            apps_dir = os.path.join(tmp_dir, "Applications")
            support_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            os.makedirs(apps_dir)
            os.makedirs(support_dir)

            # 安装两个应用：DemoApp 与 ChatGPT (bundle_id 与数据目录 com.openai.chat 不同)
            self._create_mock_app(apps_dir, "DemoApp.app", "com.example.demoapp", "DemoApp")
            self._create_mock_app(apps_dir, "ChatGPT.app", "com.openai.codex", "ChatGPT")

            # 1. 已卸载应用的 Info.plist 目录 -> Tier 1 判定为孤儿
            orphan_plist_dir = os.path.join(support_dir, "LegacyHelperData")
            os.makedirs(orphan_plist_dir)
            with open(os.path.join(orphan_plist_dir, "Info.plist"), "wb") as f:
                plistlib.dump({
                    "CFBundleIdentifier": "com.vendor.ghostapp",
                    "CFBundleDisplayName": "Ghost App",
                }, f)
            with open(os.path.join(orphan_plist_dir, "cache.bin"), "wb") as f:
                f.write(b"123456")
            self._set_tree_time(orphan_plist_dir, now - 30 * 86400)  # 长期未动，而非仍在写入

            # 2. 已安装应用的辅助启动器 Bundle ID 目录 -> 前缀回溯判定为 installed
            helper_dir = os.path.join(support_dir, "com.example.demoapp.launcher")
            os.makedirs(helper_dir)

            # 3. 脱节的反向域名目录 com.openai.chat -> 通过 signatures/name_idx 关联到 ChatGPT.app (installed)
            openai_dir = os.path.join(support_dir, "com.openai.chat")
            os.makedirs(openai_dir)

            engine = AssociationEngine(
                roots=[support_dir],
                app_dirs=[apps_dir],
                rules=[],
                now=now,
                use_spotlight=False,
                running_processes=[],
            )
            report = engine.scan()
            resolved_paths = {t.resolved_path for t in report.targets}

            self.assertIn(orphan_plist_dir, resolved_paths)
            self.assertNotIn(helper_dir, resolved_paths)
            self.assertNotIn(openai_dir, resolved_paths)

            match = next(t for t in report.targets if t.resolved_path == orphan_plist_dir)
            self.assertEqual(match.association_tier, 1)
            self.assertEqual(match.association_method, "plist_bundle_id")
            self.assertEqual(match.associated_app, "Ghost App")
            self.assertEqual(match.associated_bundle_id, "com.vendor.ghostapp")
            self.assertEqual(match.risk_level, RiskLevel.L2_ORPHAN.value)

    def test_tier2_signature_db_and_running_protection(self):
        now = 1_800_000_000.0
        with tempfile.TemporaryDirectory() as tmp_dir:
            apps_dir = os.path.join(tmp_dir, "Applications")
            support_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            os.makedirs(apps_dir)
            os.makedirs(support_dir)

            # Mock 安装了 Visual Studio Code.app，其数据目录叫 Code
            self._create_mock_app(apps_dir, "Visual Studio Code.app", "com.microsoft.VSCode", "Visual Studio Code")

            code_dir = os.path.join(support_dir, "Code")
            os.makedirs(code_dir)
            with open(os.path.join(code_dir, "state.vscdb"), "wb") as f:
                f.write(b"vscode")

            # 未安装的 Skype 孤儿目录 (使用自定义 signatures 避免依赖宿主机 /Applications)
            uninstalled_dir = os.path.join(support_dir, "CustomDecoupledDir")
            os.makedirs(uninstalled_dir)
            with open(os.path.join(uninstalled_dir, "history.db"), "wb") as f:
                f.write(b"history_bytes")
            self._set_tree_time(uninstalled_dir, now - 30 * 86400)  # 长期未动，而非仍在写入

            # 另一个在进程中运行的应用目录
            running_dir = os.path.join(support_dir, "RunningToolDir")
            os.makedirs(running_dir)
            with open(os.path.join(running_dir, "data.bin"), "wb") as f:
                f.write(b"running")

            extra_sigs = {
                "customdecoupleddir": {
                    "app_name": "Custom Decoupled App",
                    "bundle_ids": ["com.test.customdecoupled"],
                    "app_paths": [os.path.join(apps_dir, "Custom Decoupled App.app")],
                    "process_names": ["CustomDecoupled"],
                },
                "runningtooldir": {
                    "app_name": "Running Tool",
                    "bundle_ids": ["com.test.runningtool"],
                    "app_paths": [os.path.join(apps_dir, "Running Tool.app")],
                    "process_names": ["RunningToolProc"],
                },
            }

            engine = AssociationEngine(
                roots=[support_dir],
                app_dirs=[apps_dir],
                rules=[],
                now=now,
                use_spotlight=False,
                running_processes=["/Applications/RunningToolProc"],
                extra_signatures=extra_sigs,
            )
            report = engine.scan()
            resolved_paths = {t.resolved_path for t in report.targets}

            self.assertNotIn(code_dir, resolved_paths, "已安装 VS Code 的 Code 目录不应误判为孤儿")
            self.assertNotIn(running_dir, resolved_paths, "正在运行的进程对应目录必须保护跳过")
            self.assertIn(uninstalled_dir, resolved_paths)

            match = next(t for t in report.targets if t.resolved_path == uninstalled_dir)
            self.assertEqual(match.association_tier, 2)
            self.assertEqual(match.association_method, "signature_db")
            self.assertEqual(match.associated_app, "Custom Decoupled App")
            self.assertEqual(match.associated_bundle_id, "com.test.customdecoupled")
            self.assertEqual(match.risk_level, RiskLevel.L2_ORPHAN.value)

    def test_tier3_heuristic_idle_and_safety_filters(self):
        now = 1_800_000_000.0
        old_ts = now - 200 * 86400
        recent_ts = now - 30 * 86400

        with tempfile.TemporaryDirectory() as tmp_dir:
            apps_dir = os.path.join(tmp_dir, "Applications")
            support_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            os.makedirs(apps_dir)
            os.makedirs(support_dir)

            # 已安装 Cool Editor.app，其数据目录名称去空格后为 CoolEditor (超过200天未改但应用在用)
            self._create_mock_app(apps_dir, "Cool Editor.app", "com.cool.editor", "Cool Editor")
            installed_norm_dir = os.path.join(support_dir, "CoolEditor")
            os.makedirs(installed_norm_dir)
            with open(os.path.join(installed_norm_dir, "prefs.json"), "w") as f:
                f.write("{}")
            self._set_tree_time(installed_norm_dir, old_ts)

            # 1. 超过 180 天未访问且无对应应用的未知目录 -> Tier 3 孤儿
            stale_unknown = os.path.join(support_dir, "OldAbandonedClient")
            os.makedirs(stale_unknown)
            with open(os.path.join(stale_unknown, "session.dat"), "wb") as f:
                f.write(b"old_session_payload")
            self._set_tree_time(stale_unknown, old_ts)

            # 2. 仅 30 天未访问的未知目录 -> 不应标记
            recent_unknown = os.path.join(support_dir, "RecentCliTool")
            os.makedirs(recent_unknown)
            with open(os.path.join(recent_unknown, "db.dat"), "wb") as f:
                f.write(b"recent")
            self._set_tree_time(recent_unknown, recent_ts)

            # 3. 含 .git 工程目录的旧目录 -> 免疫保护
            git_dir = os.path.join(support_dir, "AbandonedGitRepo")
            os.makedirs(os.path.join(git_dir, ".git"))
            with open(os.path.join(git_dir, "README.md"), "w") as f:
                f.write("repo")
            self._set_tree_time(git_dir, old_ts)

            # 4. 系统红线/原生目录 & 已被 YAML 规则覆盖的目录 -> 保护跳过
            sys_dir = os.path.join(support_dir, "Quick Look")
            os.makedirs(sys_dir)
            with open(os.path.join(sys_dir, "index.db"), "wb") as f:
                f.write(b"sys")
            self._set_tree_time(sys_dir, old_ts)

            rule_covered = os.path.join(support_dir, "CoveredTool")
            os.makedirs(rule_covered)
            with open(os.path.join(rule_covered, "cache.bin"), "wb") as f:
                f.write(b"covered")
            self._set_tree_time(rule_covered, old_ts)

            mock_rules = [
                {
                    "id": "covered-tool",
                    "name": "Covered Tool",
                    "targets": {"caches": [{"path": rule_covered}]},
                }
            ]

            engine = AssociationEngine(
                roots=[support_dir],
                app_dirs=[apps_dir],
                rules=mock_rules,
                stale_days=180,
                now=now,
                use_spotlight=False,
                running_processes=[],
            )
            report = engine.scan()
            resolved_paths = {t.resolved_path for t in report.targets}

            self.assertIn(stale_unknown, resolved_paths)
            self.assertNotIn(installed_norm_dir, resolved_paths)
            self.assertNotIn(recent_unknown, resolved_paths)
            self.assertNotIn(git_dir, resolved_paths)
            self.assertNotIn(sys_dir, resolved_paths)
            self.assertNotIn(rule_covered, resolved_paths)

            match = next(t for t in report.targets if t.resolved_path == stale_unknown)
            self.assertEqual(match.association_tier, 3)
            self.assertEqual(match.association_method, "heuristic")
            self.assertGreaterEqual(match.inactive_days, 200)
            # 三级只是启发式推测：不得标成“明确已卸载”并默认勾选，必须是需确认的 L3
            self.assertEqual(match.risk_level, RiskLevel.L3_IN_USE.value)
            self.assertFalse(match.default_selected)
            self.assertTrue(match.is_safe)


class TestSecretLeakAuditor(unittest.TestCase):
    """测试 Task 09: 敏感凭据与 API Key 深度隐私审计 (Secret Leak Warning)"""

    def test_credential_filenames_and_false_positive_guards(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            # 1. 典型敏感凭据文件名
            for fname in ["oauth_creds.json", "auth.json", "bootstrap_token.enc", "id_ed25519", ".env"]:
                fp = os.path.join(tmp_dir, fname)
                with open(fp, "w", encoding="utf-8") as f:
                    f.write("placeholder")
                res = SecretLeakAuditor.inspect_path(fp)
                self.assertTrue(res.contains_secrets, f"凭据文件 {fname} 应触发敏感审计")
                self.assertEqual(res.severity, "high")

            # 2. 易误报的非凭据文件：microcredentials.json、tokenizer.json、公用 CA cacert.pem、.env.example
            for safe_name, content in [
                ("verified_nace_microcredentials.json", '{"courses": []}'),
                ("tokenizer.json", '{"vocab_size": 32000}'),
                ("cacert.pem", "-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n"),
                (".env.example", "OPENAI_API_KEY="),
            ]:
                fp = os.path.join(tmp_dir, safe_name)
                with open(fp, "w", encoding="utf-8") as f:
                    f.write(content)
                res = SecretLeakAuditor.inspect_path(fp)
                self.assertFalse(res.contains_secrets, f"普通文件 {safe_name} 不应误报为敏感凭据")

    def test_sensitive_keys_detection_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            raw_secret = "sk-live-secret-token-value-987654321"
            cfg_path = os.path.join(tmp_dir, "settings.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({
                    "access_token": "oauth_tok_abc12345",
                    "api_key": raw_secret,
                    "client_secret": "sec_xyz_999",
                    "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----",
                }, f)

            # 空值/占位符文件不应误报
            empty_cfg = os.path.join(tmp_dir, "template.json")
            with open(empty_cfg, "w", encoding="utf-8") as f:
                json.dump({"api_key": None, "access_token": "", "secret": "<placeholder>"}, f)

            res = SecretLeakAuditor.inspect_path(cfg_path)
            self.assertTrue(res.contains_secrets)
            self.assertEqual(res.severity, "high")
            for expected_key in ["access_token", "api_key", "secret", "private_key"]:
                self.assertIn(expected_key, res.matched_keys)
            # 绝不泄露明文凭据值
            joined = " ".join(res.findings)
            self.assertNotIn(raw_secret, joined)
            self.assertNotIn("oauth_tok_abc12345", joined)

            res_empty = SecretLeakAuditor.inspect_path(empty_cfg)
            self.assertFalse(res_empty.contains_secrets)

    def test_sqlite_readonly_secret_audit(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = os.path.join(tmp_dir, "workbuddy_state.sqlite")
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)")
            conn.execute("INSERT INTO ItemTable VALUES ('oauth.access_token', 'tok_secret_value_12345')")
            conn.execute("INSERT INTO ItemTable VALUES ('openai.api_key', 'sk-sqlite-secret-1234567890abcdef')")
            conn.commit()
            conn.close()

            res = SecretLeakAuditor.inspect_path(db_path)
            self.assertTrue(res.contains_secrets)
            self.assertEqual(res.severity, "high")
            self.assertIn("access_token", res.matched_keys)
            self.assertIn("api_key", res.matched_keys)
            self.assertFalse(os.path.exists(db_path + "-wal"))

    def test_scanner_and_preclean_secret_warning_output(self):
        temp_root, home = fixtures.build_fake_home(tool_ids=[])
        try:
            data_dir = os.path.join(home, "Library", "Application Support", "LegacyAI")
            fixtures.write(os.path.join(data_dir, "oauth_creds.json"),
                           '{"access_token": "tok_legacy_12345", "api_key": "sk-legacy-1234567890abcdef"}')
            fixtures.age_tree(data_dir, 30)  # 长期未动的已卸载残留 (而非仍在写入的在用目录)

            rule_yaml = {
                "id": "legacy-ai",
                "name": "Legacy AI",
                "category": "desktop-agent",
                "vendor": "Legacy",
                "detection": {"cli_binaries": ["~/.nonexistent/bin/legacy-ai"]},
                "targets": {
                    "data_and_history": [
                        {"path": "~/Library/Application Support/LegacyAI", "description": "残留工作区目录"}
                    ]
                },
            }
            # 同一条规则注册为沙箱 HOME 的用户规则，供 CLI 子进程使用
            fixtures.write_user_rule(home, "legacy-ai.yaml", yaml.safe_dump(rule_yaml, allow_unicode=True))

            # 1. RuleScanner 扫描应自动升级包含明文凭据的目录
            report = RuleScanner().scan_tool(dict(rule_yaml, targets={
                "data_and_history": [{"path": data_dir, "description": "残留工作区目录"}]
            }))
            self.assertEqual(len(report.targets), 1)
            t = report.targets[0]
            self.assertTrue(t.contains_secrets)
            self.assertEqual(t.secret_severity, "high")
            self.assertFalse(t.default_selected)
            self.assertEqual(t.risk_level, RiskLevel.L2_ORPHAN.value)
            self.assertTrue(any("oauth_creds.json" in fn for fn in t.secret_findings))

            # 2. CLI clean --dry-run（未加 --include-secrets）应安全跳过并提示备份/授权
            proc_skip = fixtures.run_cli(home, "clean", "legacy-ai", "--dry-run")
            self.assertEqual(proc_skip.returncode, 0, proc_skip.stderr)
            self.assertIn("隐私安全提示", proc_skip.stdout)
            self.assertIn("--include-secrets", proc_skip.stdout)

            # 3. CLI clean --include-secrets --dry-run 应在清理前展示高危隐私告警与备份/抹除提示
            proc_warn = fixtures.run_cli(home, "clean", "legacy-ai", "--include-secrets", "--dry-run")
            self.assertEqual(proc_warn.returncode, 0, proc_warn.stderr)
            self.assertIn("高危隐私告警", proc_warn.stdout)
            self.assertIn("备份", proc_warn.stdout)
            self.assertIn("oauth_creds.json", proc_warn.stdout)
        finally:
            fixtures.cleanup(temp_root)

    def test_credential_filename_after_many_siblings_is_not_missed(self):
        """内容扫描有 400 个文件的上限，但按文件名识别凭据文件是零 I/O 的，绝不能因此被静默跳过"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            for i in range(400):
                with open(os.path.join(tmp_dir, f"a{i:03d}.json"), "w", encoding="utf-8") as f:
                    f.write('{"theme": "dark"}')
            with open(os.path.join(tmp_dir, "zz-credentials.json"), "w", encoding="utf-8") as f:
                f.write('{"api_key": "sk-abcdefghijklmnopqrstuvwxyz0123456789"}')
            res = SecretLeakAuditor.inspect_path(tmp_dir)
            self.assertTrue(res.contains_secrets, "排在 400 个普通文件之后的凭据文件也必须被审计到")
            self.assertEqual(res.severity, "high")
            self.assertTrue(any("zz-credentials.json" in fn for fn in res.findings))

            # 嵌套在 400 个兄弟文件之后的子目录里同样不能漏
            nested = os.path.join(tmp_dir, "zz", "nested", "auth.json")
            os.makedirs(os.path.dirname(nested))
            shutil.move(os.path.join(tmp_dir, "zz-credentials.json"), nested)
            res = SecretLeakAuditor.inspect_path(tmp_dir)
            self.assertTrue(res.contains_secrets)

    def test_secret_audit_traversal_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            for i in range(30):
                with open(os.path.join(tmp_dir, f"f{i:03d}.bin"), "wb") as f:
                    f.write(b"x")
            self.assertFalse(SecretLeakAuditor.inspect_path(tmp_dir, max_entries=5).contains_secrets)
            self.assertEqual(SecretLeakAuditor.inspect_path(tmp_dir, max_entries=5).matched_files, [])


class TestScannerPerformanceAndConcurrency(unittest.TestCase):
    """测试 Task 11: os.scandir 替代 os.walk 与 ThreadPoolExecutor 并发扫描"""

    def test_no_os_walk_and_scandir_size_accuracy(self):
        # 1. 静态检查 scanner 包已全面使用 os.scandir 替代 os.walk
        scanner_pkg = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "sea_otter",
            "scanner",
        )
        sources = []
        for fname in sorted(os.listdir(scanner_pkg)):
            if fname.endswith(".py"):
                with open(os.path.join(scanner_pkg, fname), "r", encoding="utf-8") as f:
                    sources.append(f.read())
        src = "\n".join(sources)
        self.assertNotIn("os.walk", src, "sea_otter/scanner 包不应再残留 os.walk 调用")
        self.assertIn("os.scandir", src)
        self.assertIn("ThreadPoolExecutor", src)

        # 2. 验证串行/并发 os.scandir 对多层级目录与软链接统计结果完全一致
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = os.path.join(tmp_dir, "tree")
            for sub in ("a/deep", "b/deep", "c/deep", "d/deep"):
                os.makedirs(os.path.join(root, sub))
                with open(os.path.join(root, sub, "data.bin"), "wb") as f:
                    f.write(b"1234567890")
            # 软链接应仅计自身 lstat 大小，不应重复累加目标文件体积
            outside = os.path.join(tmp_dir, "outside.bin")
            with open(outside, "wb") as f:
                f.write(b"Z" * 5000)
            link_path = os.path.join(root, "link.bin")
            os.symlink(outside, link_path)
            expected_link_size = os.lstat(link_path).st_size

            seq_sz, seq_cnt = compute_path_size_and_count(root, parallel=False)
            par_sz, par_cnt = compute_path_size_and_count(root, parallel=True)
            self.assertEqual((seq_sz, seq_cnt), (par_sz, par_cnt))
            self.assertEqual(par_cnt, 5)
            self.assertEqual(par_sz, 40 + expected_link_size)

    def test_parallel_scan_all_preserves_order_and_accelerates(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_dir = os.path.join(tmp_dir, "rules")
            os.makedirs(rules_dir)
            tool_ids = [f"perf-tool-{i}" for i in range(6)]
            for tid in tool_ids:
                data_dir = os.path.join(tmp_dir, "data", tid)
                os.makedirs(data_dir)
                with open(os.path.join(data_dir, "payload.bin"), "wb") as f:
                    f.write(b"x" * 128)
                with open(os.path.join(rules_dir, f"{tid}.yaml"), "w", encoding="utf-8") as f:
                    yaml.safe_dump({
                        "id": tid,
                        "name": f"Perf {tid}",
                        "category": "desktop-agent",
                        "vendor": "Test",
                        "targets": {"caches": [{"path": data_dir, "description": "cache"}]},
                    }, f)

            scanner = RuleScanner(rules_dir=rules_dir)
            orig_scan_tool = scanner.scan_tool

            # 用「同时在执行的 scan_tool 数量」验证并发，而不是比较墙钟耗时：
            # coverage 插桩与共享 Runner 抖动会让计时断言偶发失败（曾出现并发 1.48s vs 串行 1.49s），
            # 但并发峰值是可确定性观测的。
            lock = threading.Lock()
            active = 0
            max_active = 0

            def delayed_scan(rule):
                nonlocal active, max_active
                with lock:
                    active += 1
                    max_active = max(max_active, active)
                time.sleep(0.1)
                try:
                    return orig_scan_tool(rule)
                finally:
                    with lock:
                        active -= 1

            scanner.scan_tool = delayed_scan

            seq_reports = scanner.scan_all(
                include_root_orphans=False,
                include_channel_redundancy=False,
                include_associations=False,
                max_workers=1,
            )
            self.assertEqual([r.tool_id for r in seq_reports], tool_ids)
            self.assertEqual(max_active, 1, "max_workers=1 时不应出现并发执行")

            max_active = 0
            par_reports = scanner.scan_all(
                include_root_orphans=False,
                include_channel_redundancy=False,
                include_associations=False,
                max_workers=6,
            )
            self.assertEqual([r.tool_id for r in par_reports], tool_ids)
            self.assertGreaterEqual(
                max_active,
                2,
                f"max_workers=6 时应并发执行多个 scan_tool（实测峰值 {max_active}）",
            )

    def test_known_subdir_stats_dedup_consistency(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            parent = os.path.join(tmp_dir, "app_root")
            child_a = os.path.join(parent, "tools")
            child_b = os.path.join(parent, "logs")
            os.makedirs(child_a)
            os.makedirs(child_b)
            with open(os.path.join(child_a, "runtime.bin"), "wb") as f:
                f.write(b"a" * 1024)
            with open(os.path.join(child_b, "app.log"), "wb") as f:
                f.write(b"b" * 256)
            with open(os.path.join(parent, "root.dat"), "wb") as f:
                f.write(b"c" * 128)

            rule = {
                "id": "dedup-size-test",
                "name": "Dedup Size Test",
                "category": "desktop-agent",
                "targets": {
                    "binaries_and_scripts": [{"path": child_a, "description": "tools"}],
                    "caches": [{"path": child_b, "description": "logs"}],
                    "data_and_history": [{"path": parent, "description": "root"}],
                },
            }
            report = RuleScanner().scan_tool(rule)
            by_path = {t.resolved_path: t.size_bytes for t in report.targets}
            self.assertEqual(by_path[child_a], 1024)
            self.assertEqual(by_path[child_b], 256)
            self.assertEqual(by_path[parent], 1408)
            self.assertEqual(report.total_size_bytes, 1408)


class TestProcessNameMatching(unittest.TestCase):
    """进程名匹配必须按可执行身份精确比对，消除短名子串误报（避免误触发 L4 锁定）"""

    def _scanner_with_snapshot(self, snapshot):
        scanner = RuleScanner()
        scanner._process_snapshot = list(snapshot)
        return scanner

    def test_short_name_substring_false_positives_eliminated(self):
        cases = [
            ("jan", "  1234 node django-server.js"),
            ("idea", "  1235 vim my-idea-notes.md"),
            ("lms", "  1236 less films.txt"),
            ("warp", "  1237 /Applications/Cloudflare WARP.app/Contents/MacOS/Cloudflare WARP"),
            ("Warp", "  1238 /Applications/Cloudflare WARP.app"),
            ("zed", "  1239 /usr/bin/python3 -m sea_otter.cli scan zed"),
            ("zed", "  1240 /usr/bin/python3 foo.py --initialized"),
            ("idea", "  1241 /usr/bin/python3 foo.py --initialized"),
            ("arc", "  1242 /usr/bin/python3 search_archive.py"),
            ("dia", "  1243 /usr/bin/python3 diagnose.py"),
            ("5ire", "  1244 /usr/bin/python3 firebase_deploy.py"),
            ("lark", "  1245 /usr/bin/python3 clark_kent.py"),
        ]
        for pname, line in cases:
            scanner = self._scanner_with_snapshot([line])
            self.assertEqual(
                scanner._check_running_processes([pname]),
                [],
                f"命令行 {line!r} 不应误匹配进程名 {pname!r}",
            )

    def test_real_running_apps_still_matched(self):
        cases = [
            ("Jan", "  2001 /Applications/Jan.app/Contents/MacOS/Jan"),
            ("Warp", "  2002 /Applications/Warp.app/Contents/MacOS/stable --login-shell"),
            ("zed", "  2003 /Applications/Zed.app/Contents/MacOS/zed"),
            ("idea", "  2004 /Applications/IntelliJ IDEA.app/Contents/MacOS/idea"),
            ("Lark", "  2005 /Applications/Lark.app/Contents/MacOS/Lark"),
            ("5ire", "  2006 /Applications/5ire.app/Contents/MacOS/5ire"),
            ("Arc", "  2007 /Applications/Arc.app/Contents/MacOS/Arc"),
            ("Dia", "  2008 /Applications/Dia.app/Contents/MacOS/Dia"),
            ("lms", "  2009 /usr/local/bin/lms server start"),
            ("hermes_cli", "  2010 /usr/bin/python3 /opt/hermes/hermes_cli.py --serve"),
            ("browser_harness.daemon", "  2011 /usr/bin/python3 -m browser_harness.daemon"),
            ("process_supervisor.sh", "  2012 /bin/bash /opt/hermes/process_supervisor.sh"),
        ]
        for pname, line in cases:
            scanner = self._scanner_with_snapshot([line])
            hits = scanner._check_running_processes([pname])
            self.assertEqual(hits, [line], f"真实运行进程 {line!r} 应匹配进程名 {pname!r}")

    def test_association_engine_process_match_precision(self):
        procs = [
            "/Applications/Cloudflare WARP.app/Contents/MacOS/warp-svc",
            "/usr/bin/vim",
        ]
        engine = AssociationEngine(rules=[], running_processes=procs)
        self.assertFalse(engine._is_process_active(["Warp"]))
        self.assertFalse(engine._is_process_active(["idea"]))
        engine_active = AssociationEngine(
            rules=[],
            running_processes=["/Applications/Jan.app/Contents/MacOS/Jan"],
        )
        self.assertTrue(engine_active._is_process_active(["Jan"]))

    def test_channel_running_check_precision(self):
        snapshot = ["  3001 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
        self.assertFalse(
            ChannelRedundancyScanner._is_channel_running("/nonexistent", "Google Chrome Canary", snapshot)
        )
        snapshot_hit = ["  3002 /Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary --type=gpu"]
        self.assertTrue(
            ChannelRedundancyScanner._is_channel_running("/nonexistent", "Google Chrome Canary", snapshot_hit)
        )


class TestSpotlightQuerySanitization(unittest.TestCase):
    """mdfind 查询中的 Bundle ID 必须校验字符集/转义，特殊字符不得破坏查询语法"""

    def test_sanitize_bundle_id_for_spotlight(self):
        from sea_otter.scanner.common import sanitize_bundle_id_for_spotlight
        self.assertEqual(sanitize_bundle_id_for_spotlight("com.example.App-1_2"), "com.example.App-1_2")
        self.assertIsNone(sanitize_bundle_id_for_spotlight("com.example.bad'id"))
        self.assertIsNone(sanitize_bundle_id_for_spotlight("com.example.bad\\id"))
        self.assertIsNone(sanitize_bundle_id_for_spotlight("com.example.' && kMDItemFSName == '*"))
        self.assertIsNone(sanitize_bundle_id_for_spotlight(""))

    def test_rule_scanner_skips_mdfind_for_unsafe_bundle_id(self):
        from unittest import mock
        scanner = RuleScanner()
        scanner._installed_bundle_ids = set()
        with mock.patch("sea_otter.scanner.rules.subprocess.run") as mock_run:
            self.assertFalse(scanner._check_bundle_id_installed("bad'id && kMDItemFSName == '*"))
            mock_run.assert_not_called()

    def test_association_engine_skips_mdfind_for_unsafe_bundle_id(self):
        from unittest import mock
        engine = AssociationEngine(rules=[], use_spotlight=True)
        engine._bundle_index = {}
        engine._name_index = {}
        engine._apps_indexed = True
        with mock.patch("sea_otter.scanner.associations.subprocess.run") as mock_run:
            self.assertIsNone(engine._is_bundle_id_installed("bad'id"))
            mock_run.assert_not_called()


class TestBatch3PerformanceAndAlignment(unittest.TestCase):
    """Batch 3: 嵌套线程池消除、骨架目录工作区探测、模型识别边界与版本号统一"""

    def test_scan_all_avoids_nested_thread_pool(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_dir = os.path.join(tmp_dir, "rules")
            os.makedirs(rules_dir)
            for tid in ("pool-tool-a", "pool-tool-b"):
                data_dir = os.path.join(tmp_dir, "data", tid)
                os.makedirs(data_dir)
                with open(os.path.join(data_dir, "payload.bin"), "wb") as f:
                    f.write(b"x" * 64)
                with open(os.path.join(rules_dir, f"{tid}.yaml"), "w", encoding="utf-8") as f:
                    yaml.safe_dump({
                        "id": tid,
                        "name": tid,
                        "category": "desktop-agent",
                        "vendor": "Test",
                        "targets": {"caches": [{"path": data_dir, "description": "cache"}]},
                    }, f)

            scanner = RuleScanner(rules_dir=rules_dir)
            import sea_otter.scanner.rules as rules_mod
            orig = rules_mod.compute_path_stats
            calls = []

            def recording(path, parallel=True, known_subdir_stats=None):
                calls.append(parallel)
                return orig(path, parallel=parallel, known_subdir_stats=known_subdir_stats)

            with mock.patch.object(rules_mod, "compute_path_stats", side_effect=recording):
                scanner.scan_all(
                    include_root_orphans=False,
                    include_channel_redundancy=False,
                    include_associations=False,
                    max_workers=2,
                )
            self.assertTrue(calls)
            self.assertTrue(all(p is False for p in calls), f"外层并行时内层不应再创建线程池: {calls}")

            calls.clear()
            with mock.patch.object(rules_mod, "compute_path_stats", side_effect=recording):
                scanner.scan_all(
                    include_root_orphans=False,
                    include_channel_redundancy=False,
                    include_associations=False,
                    max_workers=1,
                )
            self.assertTrue(calls)
            self.assertTrue(all(p is True for p in calls), f"串行扫描时内层应保持并行统计: {calls}")

    def test_skeleton_dir_detects_nested_workspace_indicators(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            empty_dir = os.path.join(tmp_dir, "empty_skeleton")
            os.makedirs(os.path.join(empty_dir, "a", "b"))
            is_sk, _, _ = RootOrphanScanner.inspect_skeleton_dir(empty_dir)
            self.assertTrue(is_sk)

            repo_dir = os.path.join(tmp_dir, "has_git")
            os.makedirs(os.path.join(repo_dir, "a", "b", ".git"))
            is_sk2, _, _ = RootOrphanScanner.inspect_skeleton_dir(repo_dir)
            self.assertFalse(is_sk2, "嵌套 .git 目录不得被判定为骨架空目录")

            obsidian_dir = os.path.join(tmp_dir, "has_obsidian")
            os.makedirs(os.path.join(obsidian_dir, "notes", ".obsidian"))
            is_sk3, _, _ = RootOrphanScanner.inspect_skeleton_dir(obsidian_dir)
            self.assertFalse(is_sk3, "嵌套 .obsidian 目录不得被判定为骨架空目录")

    def test_pth_nonexistent_file_not_model(self):
        is_model, fmt = AIModelScanner.is_model_file("/nonexistent/path/missing.pth")
        self.assertFalse(is_model)
        self.assertIsNone(fmt)

    def test_non_model_extensions_fast_skip(self):
        with tempfile.NamedTemporaryFile(suffix=".json", mode="wb") as tmp:
            tmp.write(b"GGUF" + b"\x00" * 64)
            tmp.flush()
            is_model, _ = AIModelScanner.is_model_file(tmp.name)
            self.assertFalse(is_model, "非模型扩展名应快速跳过，不做 GGUF Magic 嗅探")

    def test_version_single_source(self):
        from sea_otter import __version__
        from sea_otter import mcp_server
        from sea_otter import ui
        self.assertEqual(mcp_server.SERVER_VERSION, __version__)
        self.assertEqual(mcp_server.SeaOtterMCPService.get_tool_definitions()[0]["name"], "sea_otter_scan")
        # ui 横幅输出应包含统一版本号
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            ui.print_banner(full=True)
        self.assertIn(f"v{__version__}", buf.getvalue())

    def test_channel_stable_active_uses_process_names(self):
        """主通道进程正在运行时，即使数据目录陈旧也应判定为活跃"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = os.path.join(tmp_dir, "Library", "Application Support")
            stable_data = os.path.join(base, "Google", "Chrome")
            canary_data = os.path.join(base, "Google", "Chrome Canary")
            os.makedirs(stable_data)
            os.makedirs(canary_data)
            stale_ts = 1_800_000_000.0 - 120 * 86400
            for d in (stable_data, canary_data):
                os.utime(d, (stale_ts, stale_ts))
            rule = {
                "id": "google-chrome",
                "name": "Google Chrome",
                "category": "browser",
                "detection": {"app_paths": []},
                "protection": {"process_names": ["Google Chrome"]},
                "channels": {
                    "current_channel": "stable",
                    "stable_data_path": stable_data,
                    "related_channels": [
                        {"id": "chrome-canary", "name": "Chrome Canary", "channel": "canary", "data_path": canary_data}
                    ],
                },
                "targets": {"caches": [{"path": canary_data, "description": "c"}]},
            }
            snapshot = ["  4001 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
            report = ChannelRedundancyScanner(
                rules=[rule], now=1_800_000_000.0, process_snapshot=snapshot
            ).scan()
            by_path = {t.resolved_path: t for t in report.targets}
            self.assertIn(canary_data, by_path, "主通道进程运行时，陈旧测试通道应被识别为孤岛")

class TestSpacedExecutableNameMatching(unittest.TestCase):
    """带空格的可执行名应通过 /Contents/MacOS/ 逐词前缀精确匹配命中"""

    def _scanner_with_snapshot(self, snapshot):
        scanner = RuleScanner()
        scanner._process_snapshot = list(snapshot)
        return scanner

    def test_spaced_executable_names_matched(self):
        """带空格的可执行名（无独立 .app bundle 时）应通过逐词前缀匹配命中"""
        cases = [
            ("Jan Helper", "  2013 /Applications/Jan.app/Contents/MacOS/Jan Helper"),
            (
                "Code Helper",
                "  2014 /Applications/Visual Studio Code.app/Contents/Frameworks/"
                "Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer) --type=renderer",
            ),
            (
                "LM Studio Helper",
                "  2015 /Applications/LM Studio.app/Contents/Frameworks/"
                "LM Studio Helper.app/Contents/MacOS/LM Studio Helper",
            ),
            ("Electron", "  2016 /Applications/Visual Studio Code.app/Contents/MacOS/Electron --v8-snapshot"),
        ]
        for pname, line in cases:
            scanner = self._scanner_with_snapshot([line])
            self.assertEqual(scanner._check_running_processes([pname]), [line], f"{pname!r} 应命中 {line!r}")

    def test_macos_exe_prefixes_never_capture_flags(self):
        """flag 后的参数 token 不应被当作可执行名前缀，但可执行名本身应命中"""
        scanner = self._scanner_with_snapshot([
            "  2017 /Applications/IntelliJ IDEA.app/Contents/MacOS/idea --remote-server idea-extra"
        ])
        self.assertEqual(scanner._check_running_processes(["idea"]), [scanner._process_snapshot[0]])
        self.assertEqual(scanner._check_running_processes(["remote-server"]), [])
        self.assertEqual(scanner._check_running_processes(["idea-extra"]), [])
        scanner2 = self._scanner_with_snapshot([
            "  2018 /Applications/Some App.app/Contents/MacOS/RealName --mode jan"
        ])
        self.assertEqual(scanner2._check_running_processes(["jan"]), [])
        self.assertEqual(scanner2._check_running_processes(["RealName"]), [scanner2._process_snapshot[0]])


class TestRecentWriteGuard(unittest.TestCase):
    """近期写入守卫：安装探测落空 (版本管理器 / 内嵌 / 改名) 但目录仍在被写入的工具，绝不能默认勾选"""

    def _rule(self, paths):
        items = [{"path": p, "description": "d"} for p in paths]
        return {
            "id": "undetected-tool",
            "name": "Undetected Tool",
            "category": "cli-agent",
            "detection": {"cli_binaries": ["/nonexistent/bin/undetected-tool-xyz"]},
            "targets": {"data_and_history": items},
        }

    def test_scan_tool_demotes_freshly_written_orphan_to_l3(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            fresh = os.path.join(tmp_dir, "FreshTool")
            old = os.path.join(tmp_dir, "OldTool")
            for d in (fresh, old):
                os.makedirs(d)
                with open(os.path.join(d, "state.db"), "wb") as f:
                    f.write(b"state")
            fixtures.age_tree(old, 30)
            # 两个相互独立的工具：一个仍在被写入，一个长期未动
            rule = self._rule([fresh])
            rule["targets"]["data_and_history"].append({"path": old, "description": "d"})
            old_rule = dict(rule, id="undetected-old-tool", name="Undetected Old Tool",
                            targets={"data_and_history": [{"path": old, "description": "d"}]})
            report = RuleScanner().scan_tool(rule)
            self.assertEqual(report.status, "orphaned", "探测层面确实没找到软件，状态不变")
            t = report.targets[0]
            self.assertEqual(t.resolved_path, fresh)
            self.assertEqual(t.risk_level, RiskLevel.L3_IN_USE.value)
            self.assertFalse(t.default_selected)
            self.assertIn("写入记录", t.safety_reason)

            old_report = RuleScanner().scan_tool(old_rule)
            self.assertEqual(old_report.targets[0].risk_level, RiskLevel.L2_ORPHAN.value, "长期未动的残留不受守卫影响")
            self.assertTrue(old_report.targets[0].default_selected)

    def test_guard_signal_is_tool_wide(self):
        """同一工具名下只要有一处近期写入 (哪怕只在子目标里)，全部目标都按疑似在用处理"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            parent = os.path.join(tmp_dir, "Tool", "Data")
            attachments = os.path.join(parent, "attachments")
            other = os.path.join(tmp_dir, "Tool", "Cache")
            for d in (parent, attachments, other):
                os.makedirs(d)
                with open(os.path.join(d, "f.bin"), "wb") as f:
                    f.write(b"x")
            rule = {
                "id": "undetected-tool",
                "name": "Undetected Tool",
                "category": "cli-agent",
                "targets": {
                    "data_and_history": [
                        {"path": parent, "description": "d",
                         "sub_targets": [{"path": attachments, "description": "s", "prunable": True}]}
                    ],
                    "caches": [{"path": other, "description": "c"}],
                },
            }
            fixtures.age_tree(parent, 30)
            fixtures.age_tree(other, 30)
            # 只有子目录里有新鲜写入
            with open(os.path.join(attachments, "recent.log"), "wb") as f:
                f.write(b"fresh")
            report = RuleScanner().scan_tool(rule)
            self.assertEqual(len(report.targets), 3)
            for t in report.targets:
                self.assertEqual(t.risk_level, RiskLevel.L3_IN_USE.value, t.resolved_path)
                self.assertFalse(t.default_selected)

    def test_ds_store_writes_do_not_count_as_activity(self):
        """Finder 浏览目录会写 .DS_Store，这不代表软件仍在使用"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            d = os.path.join(tmp_dir, "Tool")
            os.makedirs(d)
            with open(os.path.join(d, "state.db"), "wb") as f:
                f.write(b"state")
            fixtures.age_tree(d, 30)
            with open(os.path.join(d, ".DS_Store"), "wb") as f:
                f.write(b"finder")
            report = RuleScanner().scan_tool(self._rule([d]))
            self.assertEqual(report.targets[0].risk_level, RiskLevel.L2_ORPHAN.value)

    def test_compute_path_stats_reports_newest_content_mtime(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = os.path.join(tmp_dir, "app")
            sub = os.path.join(root, "sub", "deep")
            os.makedirs(sub)
            with open(os.path.join(sub, "a.bin"), "wb") as f:
                f.write(b"a" * 100)
            with open(os.path.join(root, "b.txt"), "wb") as f:
                f.write(b"b" * 50)
            fixtures.age_tree(root, 30)
            old_ts = os.lstat(os.path.join(sub, "a.bin")).st_mtime

            for parallel in (False, True):
                size, count, newest = compute_path_stats(root, parallel=parallel)
                self.assertEqual((size, count), (150, 2))
                self.assertAlmostEqual(newest, old_ts, delta=1)
            self.assertEqual(compute_path_size_and_count(root), (150, 2), "旧接口保持 (size, count) 二元组")

            fresh = os.path.join(root, "c.log")
            with open(fresh, "wb") as f:
                f.write(b"c")
            _, _, newest = compute_path_stats(root)
            self.assertAlmostEqual(newest, os.lstat(fresh).st_mtime, delta=1)

            # 单文件 / 符号链接 / 不存在
            self.assertEqual(compute_path_stats(fresh)[0], 1)
            link = os.path.join(tmp_dir, "link")
            os.symlink(fresh, link)
            self.assertEqual(compute_path_stats(link)[2], os.lstat(link).st_mtime)
            self.assertEqual(compute_path_stats(os.path.join(tmp_dir, "missing")), (0, 0, 0.0))

    def test_association_engine_demotes_recently_written_orphan(self):
        """Tier 1 判为孤儿但目录近 7 天仍有写入 -> L3；同一引擎下做旧的孤儿仍是 L2"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            apps_dir = os.path.join(tmp_dir, "Applications")
            support_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support")
            os.makedirs(apps_dir)
            os.makedirs(support_dir)
            for name in ("com.example.recent", "com.example.stale"):
                d = os.path.join(support_dir, name)
                os.makedirs(d)
                with open(os.path.join(d, "data.bin"), "wb") as f:
                    f.write(b"x")
                with open(os.path.join(d, "Info.plist"), "wb") as f:
                    plistlib.dump({"CFBundleIdentifier": name, "CFBundleName": name}, f)
            fixtures.age_tree(os.path.join(support_dir, "com.example.stale"), 30)
            engine = AssociationEngine(roots=[support_dir], app_dirs=[apps_dir], rules=[], use_spotlight=False,
                                       running_processes=[])
            by_name = {os.path.basename(t.resolved_path): t for t in engine.scan().targets}
            self.assertEqual(by_name["com.example.recent"].risk_level, RiskLevel.L3_IN_USE.value)
            self.assertFalse(by_name["com.example.recent"].default_selected)
            self.assertEqual(by_name["com.example.stale"].risk_level, RiskLevel.L2_ORPHAN.value)
            self.assertTrue(by_name["com.example.stale"].default_selected)


class TestDetectionHardening(unittest.TestCase):
    """安装探测：PATH 查找覆盖非固定路径的 CLI 安装；规则加载强制 Schema 校验"""

    def test_cli_binary_found_on_path_counts_as_installed(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            bin_dir = os.path.join(tmp_dir, "version-manager", "bin")
            os.makedirs(bin_dir)
            exe = os.path.join(bin_dir, "zz-fixture-cli-xyz")
            with open(exe, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(exe, 0o755)
            rule = {
                "id": "zz-fixture-cli-xyz",
                "detection": {"cli_binaries": [os.path.join(tmp_dir, "declared", "zz-fixture-cli-xyz")]},
                "targets": {},
            }
            scanner = RuleScanner(rules_dir=tmp_dir)
            with mock.patch.dict(os.environ, {"PATH": tmp_dir}):
                self.assertFalse(scanner.detect_software_installed(rule)[0], "不在 PATH 上时仍判定为未安装")
            with mock.patch.dict(os.environ, {"PATH": bin_dir + os.pathsep + tmp_dir}):
                installed, matches = scanner.detect_software_installed(rule)
            self.assertTrue(installed)
            self.assertTrue(any("PATH" in m for m in matches), matches)

    def test_strict_loading_rejects_rules_failing_schema(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_dir = os.path.join(tmp_dir, "rules")
            data_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support", "Good")
            os.makedirs(rules_dir)
            os.makedirs(data_dir)
            with open(os.path.join(rules_dir, "good.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump({
                    "id": "good", "name": "Good", "category": "cli-agent",
                    "targets": {"caches": [{"path": data_dir, "description": "d"}]},
                }, f)
            with open(os.path.join(rules_dir, "bad.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump({
                    "id": "bad", "name": "Bad", "category": "not-a-category",
                    "targets": {"caches": [{"path": data_dir, "description": "d"}]},
                }, f)
            scanner = RuleScanner(rules_dir=rules_dir)

            err = io.StringIO()
            with redirect_stderr(err):
                strict = scanner.load_rules()
            self.assertEqual([r["id"] for r in strict], ["good"], "校验失败的规则不得进入扫描/清理")
            self.assertEqual(len(scanner.load_errors), 1)
            self.assertIn("未通过 Schema 校验", err.getvalue())

            lax = scanner.load_rules(strict=False)
            self.assertEqual(sorted(r["id"] for r in lax), ["bad", "good"], "rules validate 仍需看到原始规则")
            self.assertEqual(scanner.known_tool_ids(), {"good", "root-orphans", "channel-redundancy", "orphan-associations"})

            # 同一个问题在一次进程内只告警一次
            err2 = io.StringIO()
            with redirect_stderr(err2):
                scanner.load_rules()
                scanner.load_rules()
            self.assertEqual(err2.getvalue().count("未通过 Schema 校验"), 0)

    def test_all_builtin_rules_declare_running_protection(self):
        """每条内置规则都应声明 process_names，否则应用运行时也不会被锁定为 L4"""
        missing = [r["id"] for r in fixtures.load_builtin_rules() if not r.get("protection", {}).get("process_names")]
        self.assertEqual(missing, [], f"缺少 protection.process_names 的规则: {missing}")

    def test_workbuddy_ai_electron_processes_are_matched(self):
        """真实样本：WorkBuddy AI 的可执行文件名是通用的 Electron，只能靠 .app 名称识别"""
        scanner = RuleScanner()
        scanner._process_snapshot = [
            "  86051 /Applications/WorkBuddy AI.app/Contents/MacOS/Electron",
            "  86052 /Applications/WorkBuddy AI.app/Contents/Frameworks/WorkBuddy AI Helper (GPU).app/Contents/MacOS/WorkBuddy AI Helper (GPU) --type=gpu-process",
            "  86053 /Applications/WorkBuddy AI.app/Contents/Frameworks/WorkBuddy AI Helper.app/Contents/MacOS/WorkBuddy AI Helper --type=renderer",
            "  86060 /Applications/Safari.app/Contents/MacOS/Safari",
        ]
        hits = scanner._check_running_processes(["WorkBuddy AI"])
        self.assertEqual(len(hits), 2, "主进程与至少一个 Helper 应命中 (每个名字最多记录 2 条)")
        self.assertTrue(all("WorkBuddy AI.app" in h for h in hits))
        self.assertEqual(scanner._check_running_processes(["Safari"]), [scanner._process_snapshot[3]], "其它应用只命中自己")

    def test_codex_rule_recognizes_chatgpt_desktop_bundle(self):
        """Codex 内嵌于 ChatGPT 桌面端 (Bundle ID com.openai.codex)，规则必须能据此判定“已安装”"""
        codex = next(r for r in fixtures.load_builtin_rules() if r["id"] == "codex")
        det = codex.get("detection", {})
        self.assertIn("com.openai.codex", det.get("app_bundle_id", []))
        self.assertIn("/Applications/ChatGPT.app", det.get("app_paths", []))
        workbuddy = next(r for r in fixtures.load_builtin_rules() if r["id"] == "workbuddy")
        self.assertIn("com.workbuddy.workbuddy-ai", workbuddy["detection"]["app_bundle_id"])
        self.assertIn("/Applications/WorkBuddy AI.app", workbuddy["detection"]["app_paths"])
        self.assertIn("WorkBuddy AI", workbuddy["protection"]["process_names"])
