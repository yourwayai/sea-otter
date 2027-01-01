#!/usr/bin/env python3
"""
Sea-Otter 自动化测试统一入口
按模块组织的测试位于 tests/test_*.py，本脚本聚合执行全部用例：
    python3 tests/test_suite.py [-v]
也可直接用标准库发现机制运行：
    python3 -m unittest discover -s tests -p "test_*.py" -v
"""

import os
import sys
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(TESTS_DIR)
# 同时把 tests/ (便于 import fixtures) 与项目根目录 (便于 import sea_otter) 加入模块搜索路径，
# 这样 `python3 tests/test_suite.py` 无需先 pip install -e . 也能直接运行
for p in (TESTS_DIR, PROJECT_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

TEST_MODULES = (
    "test_rules_and_schema",
    "test_safety",
    "test_service",
    "test_scanner",
    "test_cleaner",
    "test_cli",
    "test_mcp",
)


def build_suite() -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for module_name in TEST_MODULES:
        suite.addTests(loader.loadTestsFromName(module_name))
    return suite


if __name__ == "__main__":
    verbosity = 2 if "-v" in sys.argv else 1
    result = unittest.TextTestRunner(verbosity=verbosity).run(build_suite())
    sys.exit(0 if result.wasSuccessful() else 1)
