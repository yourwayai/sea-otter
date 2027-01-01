"""
Sea-Otter 测试: 规则库与 Rule Schema v1.2 规范校验测试
"""

import os
import unittest

from sea_otter.scanner import RuleScanner
from sea_otter.validator import validate_rule_schema_v12

class TestRules(unittest.TestCase):
    def setUp(self):
        self.scanner = RuleScanner()
        self.rules = self.scanner.load_rules()

    def test_rules_loaded(self):
        self.assertGreaterEqual(len(self.rules), 12, "规则库收录数量应不少于 12 款主流工具")

    def test_rules_dirs_layout(self):
        """防止 RuleScanner 规则目录 __file__ 层级回退错位"""
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pkg_rules = os.path.abspath(os.path.join(repo_root, "sea_otter", "rules"))
        repo_rules = os.path.abspath(os.path.join(repo_root, "rules"))
        wrong_rules = os.path.abspath(os.path.join(repo_root, "sea_otter", "scanner", "rules"))
        dirs = [os.path.abspath(d) for d in self.scanner.rules_dirs]
        self.assertIn(pkg_rules, dirs, "应包含包内置规则目录 sea_otter/rules")
        self.assertIn(repo_rules, dirs, "应包含仓库根目录 rules/")
        self.assertNotIn(wrong_rules, dirs, "不得指向错误层级 sea_otter/scanner/rules")
        self.assertEqual(len(dirs), len(set(dirs)), "规则目录不应重复")

    def test_rule_schema_fields(self):
        required_keys = {"id", "name", "category", "vendor", "targets"}
        for r in self.rules:
            rule_id = r.get("id")
            for k in required_keys:
                self.assertIn(k, r, f"规则 [{rule_id}] 缺失必要字段: {k}")
            self.assertIsInstance(r["targets"], dict, f"规则 [{rule_id}] targets 必须是字典")


class TestRuleSchemaV12(unittest.TestCase):
    """测试 Rule Schema v1.2 规范与字段完整性校验器"""

    def setUp(self):
        self.scanner = RuleScanner()
        self.rules = self.scanner.load_rules()

    def test_all_rules_pass_v12_validator(self):
        self.assertGreaterEqual(len(self.rules), 19, "收录规则数量应不少于 19 款")
        loaded_ids = {r.get("id") for r in self.rules}
        for expected_id in ["google-chrome", "microsoft-edge", "wechat-devtools", "lark-and-steam", "vscode"]:
            self.assertIn(expected_id, loaded_ids, f"应收录高频规则 {expected_id}")
        for r in self.rules:
            is_valid, errors = validate_rule_schema_v12(r)
            self.assertTrue(is_valid, f"规则 [{r.get('id')}] 未通过 Schema v1.2 校验: {errors}")

    def test_invalid_rule_id(self):
        invalid_rule = {
            "id": "Invalid_ID_Uppercase",
            "name": "Invalid Tool",
            "category": "ide",
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("id" in err for err in errors))

    def test_invalid_category(self):
        invalid_rule = {
            "id": "valid-id",
            "name": "Tool",
            "category": "invalid-category-xyz",
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("category" in err for err in errors))

    def test_channels_validation(self):
        valid_rule = {
            "id": "browser-tool",
            "name": "Browser Tool",
            "category": "browser",
            "channels": {
                "current_channel": "stable",
                "related_channels": [
                    {"id": "browser-beta", "name": "Browser Beta", "channel": "beta"}
                ]
            },
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(valid_rule)
        self.assertTrue(is_valid, errors)

        invalid_rule = {
            "id": "browser-tool",
            "name": "Browser Tool",
            "category": "browser",
            "channels": {
                "related_channels": [
                    {"id": "missing-name"} # 缺少 name
                ]
            },
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("name" in err for err in errors))

    def test_ghost_rules_validation(self):
        valid_rule = {
            "id": "ghost-tool",
            "name": "Ghost Tool",
            "category": "runtime",
            "ghost_rules": {
                "root_patterns": [
                    {
                        "regex": r"^\(null\)$",
                        "description": "空指针幽灵目录",
                        "risk_level": "L1_SAFE"
                    }
                ]
            },
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(valid_rule)
        self.assertTrue(is_valid, errors)

        invalid_regex_rule = {
            "id": "ghost-tool",
            "name": "Ghost Tool",
            "category": "runtime",
            "ghost_rules": {
                "root_patterns": [
                    {
                        "regex": r"^([a-z$",  # 非法未闭合正则
                        "description": "非法正则"
                    }
                ]
            },
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_regex_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("正则" in err for err in errors))


class TestSchemaAdditionalPropertiesAndChannels(unittest.TestCase):
    """Batch 3: Schema/Validator 对齐 channels 扩展字段与 additionalProperties 校验"""

    def _base_rule(self, **extra):
        rule = {
            "id": "aligned-tool",
            "name": "Aligned Tool",
            "category": "browser",
            "channels": {
                "current_channel": "stable",
                "stable_data_path": "~/Library/Application Support/Aligned",
                "related_channels": [
                    {
                        "id": "aligned-beta",
                        "name": "Aligned Beta",
                        "channel": "beta",
                        "data_path": "~/Library/Application Support/Aligned Beta",
                        "cache_path": "~/Library/Caches/Aligned Beta",
                        "process_name": "Aligned Beta",
                    }
                ],
            },
            "targets": {"caches": [{"path": "~/Library/Application Support/FakeTool/Cache", "description": "desc"}]},
        }
        rule.update(extra)
        return rule

    def test_extended_channel_fields_valid(self):
        is_valid, errors = validate_rule_schema_v12(self._base_rule())
        self.assertTrue(is_valid, errors)

    def test_unknown_root_field_rejected(self):
        is_valid, errors = validate_rule_schema_v12(self._base_rule(unexpected_field=1))
        self.assertFalse(is_valid)
        self.assertTrue(any("unexpected_field" in e for e in errors))

    def test_unknown_nested_fields_rejected(self):
        rule = self._base_rule()
        rule["channels"]["related_channels"][0]["unknown_channel_key"] = "x"
        rule["protection"] = {"process_names": ["x"], "bogus": True}
        rule["targets"]["caches"][0]["unknown_target_key"] = True
        is_valid, errors = validate_rule_schema_v12(rule)
        self.assertFalse(is_valid)
        joined = "\n".join(errors)
        self.assertIn("unknown_channel_key", joined)
        self.assertIn("bogus", joined)
        self.assertIn("unknown_target_key", joined)

    def test_channel_extended_field_types(self):
        rule = self._base_rule()
        rule["channels"]["stable_data_path"] = 123
        rule["channels"]["related_channels"][0]["cache_path"] = 456
        rule["channels"]["related_channels"][0]["process_name"] = ["bad"]
        is_valid, errors = validate_rule_schema_v12(rule)
        self.assertFalse(is_valid)
        joined = "\n".join(errors)
        self.assertIn("stable_data_path", joined)
        self.assertIn("cache_path", joined)
        self.assertIn("process_name", joined)

    def test_schema_files_in_sync_and_include_fields(self):
        import json
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "schema", "rule.schema.json"), encoding="utf-8") as f:
            root_schema = json.load(f)
        with open(os.path.join(repo_root, "sea_otter", "schema", "rule.schema.json"), encoding="utf-8") as f:
            pkg_schema = json.load(f)
        self.assertEqual(root_schema, pkg_schema)
        ch_props = root_schema["properties"]["channels"]["properties"]
        self.assertIn("stable_data_path", ch_props)
        rel_props = ch_props["related_channels"]["items"]["properties"]
        self.assertIn("cache_path", rel_props)
        self.assertIn("process_name", rel_props)


class TestRuleTargetPathPolicy(unittest.TestCase):
    """规则目标路径策略：安全层会硬拦截的路径不应出现在规则里，validate 阶段就要报出来"""

    def _rule(self, path, extra=None):
        rule = {
            "id": "policy-probe",
            "name": "Policy Probe",
            "category": "cli-agent",
            "targets": {"data_and_history": [{"path": path, "description": "desc"}]},
        }
        if extra:
            rule.update(extra)
        return rule

    def test_dangerous_target_paths_are_rejected(self):
        for path in (
            "~/Library/Keychains",
            "~/Library/Keychains/login.keychain-db",
            "~/Library/Mobile Documents/com~apple~CloudDocs",
            "~/Library/Application Support/com.apple.TCC",
            "~/.ssh",
            "~/.ssh/*",
            "~/.gnupg/private-keys-v1.d",
            "~/.aws/credentials",
            "~/.kube/config",
            "~/.config/sea-otter/rules/evil.yaml",
            "~/.netrc",
            "~/.zshrc",
            "/Volumes/External",
            "~/*",
            "~/Documents",
        ):
            is_valid, errors = validate_rule_schema_v12(self._rule(path))
            self.assertFalse(is_valid, f"危险路径应被策略拒绝: {path}")
            self.assertTrue(any("不应出现在规则中" in e for e in errors), f"{path}: {errors}")

    def test_ordinary_target_paths_still_pass_policy(self):
        from sea_otter.validator import validate_target_path_policy
        for path in (
            "~/.cursor",
            "~/.config/zed",
            "~/.local/share/fake-tool",
            "~/Library/Application Support/FakeTool/Cache",
            "~/Library/Application Support/Cherry*Studio/IndexedDB",
            "~/Library/Preferences/ByHost/com.example.tool.ShipIt.*.plist",
            "/usr/local/bin/cursor",
            "/Volumes/Ext/AppData/FakeTool",
        ):
            self.assertIsNone(validate_target_path_policy(path), f"普通目标路径不应被策略误伤: {path}")

    def test_policy_also_covers_sub_targets_channels_and_ghost_roots(self):
        rule = self._rule("~/Library/Application Support/FakeTool")
        rule["targets"]["data_and_history"][0]["sub_targets"] = [
            {"path": "~/Library/Keychains", "description": "sub"}
        ]
        is_valid, errors = validate_rule_schema_v12(rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("sub_targets[0]" in e and "不应出现在规则中" in e for e in errors), errors)

        rule = self._rule("~/Library/Application Support/FakeTool", extra={
            "channels": {
                "current_channel": "stable",
                "related_channels": [
                    {"id": "beta", "name": "Beta", "channel": "beta", "data_path": "~/.aws"}
                ],
            }
        })
        is_valid, errors = validate_rule_schema_v12(rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("data_path" in e and "不应出现在规则中" in e for e in errors), errors)

        rule = self._rule("~/Library/Application Support/FakeTool", extra={
            "ghost_rules": {
                "root_patterns": [
                    {"regex": "^.*$", "description": "everything", "target_roots": ["~/Library/Keychains"]}
                ]
            }
        })
        is_valid, errors = validate_rule_schema_v12(rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("target_roots" in e and "不应出现在规则中" in e for e in errors), errors)
