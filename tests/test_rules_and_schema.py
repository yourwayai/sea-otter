"""
Sea-Otter 测试: 规则库与 Rule Schema v1.2 规范校验测试
"""

import unittest

from sea_otter.scanner import RuleScanner
from sea_otter.validator import validate_rule_schema_v12

class TestRules(unittest.TestCase):
    def setUp(self):
        self.scanner = RuleScanner()
        self.rules = self.scanner.load_rules()

    def test_rules_loaded(self):
        self.assertGreaterEqual(len(self.rules), 12, "规则库收录数量应不少于 12 款主流工具")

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
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("id" in err for err in errors))

    def test_invalid_category(self):
        invalid_rule = {
            "id": "valid-id",
            "name": "Tool",
            "category": "invalid-category-xyz",
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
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
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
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
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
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
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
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
            "targets": {"caches": [{"path": "/a", "description": "desc"}]}
        }
        is_valid, errors = validate_rule_schema_v12(invalid_regex_rule)
        self.assertFalse(is_valid)
        self.assertTrue(any("正则" in err for err in errors))
