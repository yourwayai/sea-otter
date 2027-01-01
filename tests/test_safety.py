"""
Sea-Otter 测试: 四级安全防护矩阵、系统红线库与工作区免疫测试
"""

import os
import tempfile
import unittest

from sea_otter.safety import (
    validate_target_safety,
    contains_workspace_or_repo,
    is_system_redline_path,
)

class TestSafetyGuard(unittest.TestCase):
    def test_system_root_protection(self):
        for sys_path in ["/", "/System", "/Library", "/usr", "/usr/bin", "/var", "/etc"]:
            is_safe, reason = validate_target_safety(sys_path)
            self.assertFalse(is_safe, f"系统目录 {sys_path} 应被严格拦截")
            self.assertIn("系统核心根路径", reason)

    def test_user_root_protection(self):
        home = os.path.expanduser("~")
        for user_path in [home, os.path.join(home, "Desktop"), os.path.join(home, "Documents")]:
            is_safe, reason = validate_target_safety(user_path)
            self.assertFalse(is_safe, f"用户主目录 {user_path} 应被严格拦截")

    def test_system_redline_vault_protection(self):
        """测试系统红线库 (System Redline Vault) 硬阻断"""
        home = os.path.expanduser("~")
        redline_cases = [
            os.path.join(home, "Library/Application Support/com.apple.TCC"),
            os.path.join(home, "Library/Application Support/com.apple.TCC/TCC.db"),
            os.path.join(home, "Library/Application Support/AddressBook"),
            os.path.join(home, "Library/Application Support/CallHistoryDB"),
            os.path.join(home, "Library/Application Support/CloudDocs"),
            os.path.join(home, "Library/Application Support/com.apple.sharedfilelist"),
        ]
        for rp in redline_cases:
            is_safe, reason = validate_target_safety(rp)
            self.assertFalse(is_safe, f"系统红线路径 {rp} 应被硬编码阻断")
            self.assertIn("系统红线", reason)

    def test_git_workspace_protection(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            # 创建模拟 git 项目 (使用嵌套目录避免直接命中 Linux 下 /tmp/xxx 的层级过浅保护)
            repo_dir = os.path.join(tmp_dir, "test_repo")
            git_dir = os.path.join(repo_dir, ".git")
            os.makedirs(git_dir)
            is_repo, ind = contains_workspace_or_repo(repo_dir)
            self.assertTrue(is_repo)
            self.assertEqual(ind, ".git")

            is_safe, reason = validate_target_safety(repo_dir)
            self.assertFalse(is_safe, "包含 .git 的目录应被安全防线拦截")
            self.assertIn(".git", reason)

    def test_rule_exclude_paths(self):
        rule_safety = {
            "protect_git_repos": True,
            "exclude_paths": ["~/Projects", "~/Documents"]
        }
        test_path = os.path.expanduser("~/Projects/my-app")
        is_safe, reason = validate_target_safety(test_path, rule_safety=rule_safety)
        self.assertFalse(is_safe)
        self.assertIn("严格排除路径", reason)

    def test_nested_git_workspace_protection(self):
        """嵌套在子目录中的工程仓库同样应被识别并阻断清理"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_data = os.path.join(tmp_dir, "AppData")
            nested_repo = os.path.join(app_data, "workspace", "level2", "my_repo")
            os.makedirs(os.path.join(nested_repo, ".git"))

            is_repo, indicator = contains_workspace_or_repo(app_data)
            self.assertTrue(is_repo, "应能探测到嵌套子目录中的 .git 仓库")
            self.assertEqual(indicator, ".git")

            is_safe, reason = validate_target_safety(app_data)
            self.assertFalse(is_safe, "包含嵌套 Git 仓库的目录应被安全防线拦截")
            self.assertIn(".git", reason)

    def test_nested_obsidian_vault_protection(self):
        """嵌套的 Obsidian 笔记库 (.obsidian) 同样应被识别并阻断清理"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_data = os.path.join(tmp_dir, "AppData")
            vault = os.path.join(app_data, "notes", "my_vault")
            os.makedirs(os.path.join(vault, ".obsidian"))

            is_repo, indicator = contains_workspace_or_repo(app_data)
            self.assertTrue(is_repo)
            self.assertEqual(indicator, ".obsidian")

    def test_symlink_dir_not_followed_by_workspace_scan(self):
        """工作区探测不应跟随符号链接，避免越界误判或目录环路"""
        with tempfile.TemporaryDirectory() as tmp_dir:
            real_repo = os.path.join(tmp_dir, "real_repo")
            os.makedirs(os.path.join(real_repo, ".git"))
            app_data = os.path.join(tmp_dir, "AppData")
            os.makedirs(app_data)
            os.symlink(real_repo, os.path.join(app_data, "linked_repo"))

            is_repo, _ = contains_workspace_or_repo(app_data)
            self.assertFalse(is_repo, "符号链接指向的仓库不应被视作目标目录内部资产")


class TestRiskMatrix(unittest.TestCase):
    """测试四级安全防护矩阵 (L1 ~ L4) 判定逻辑"""

    def test_l1_zero_impact_junk(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        # Bug 幽灵目录、散落锁文件等
        null_dir = os.path.join(home, "Library/Application Support/(null)")
        lvl, is_safe, reason = assess_risk_level(null_dir, software_status="orphaned")
        self.assertEqual(lvl, RiskLevel.L1_SAFE)
        self.assertTrue(is_safe)
        self.assertIn("极低风险", reason)

        lock_file = os.path.join(home, "Library/Application Support/.ACCC_Lock")
        lvl2, is_safe2, _ = assess_risk_level(lock_file, software_status="orphaned")
        self.assertEqual(lvl2, RiskLevel.L1_SAFE)
        self.assertTrue(is_safe2)

    def test_l2_orphaned_apps(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        orphan_dir = os.path.join(home, "Library/Application Support/UninstalledApp")
        lvl, is_safe, reason = assess_risk_level(orphan_dir, software_status="orphaned")
        self.assertEqual(lvl, RiskLevel.L2_ORPHAN)
        self.assertTrue(is_safe)
        self.assertIn("明确已卸载", reason)

    def test_l3_in_use_bloatware(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        active_cache = os.path.join(home, "Library/Caches/com.google.Chrome")
        lvl, is_safe, reason = assess_risk_level(active_cache, software_status="installed")
        self.assertEqual(lvl, RiskLevel.L3_IN_USE)
        self.assertTrue(is_safe)
        self.assertIn("在用软件减负", reason)

        # 本地模型权重
        model_dir = os.path.join(home, ".ollama/models")
        lvl2, is_safe2, _ = assess_risk_level(model_dir, software_status="installed", is_model_weight=True)
        self.assertEqual(lvl2, RiskLevel.L3_IN_USE)

    def test_l4_protected_system_and_running(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        
        # 1. 系统红线服务 -> L4
        tcc_path = os.path.join(home, "Library/Application Support/com.apple.TCC")
        lvl, is_safe, _ = assess_risk_level(tcc_path, software_status="orphaned")
        self.assertEqual(lvl, RiskLevel.L4_DANGER)
        self.assertFalse(is_safe)

        # 2. 软件运行中 -> L4
        running_path = os.path.join(home, "Library/Application Support/RunningApp")
        lvl2, is_safe2, _ = assess_risk_level(running_path, software_status="running")
        self.assertEqual(lvl2, RiskLevel.L4_DANGER)
        self.assertFalse(is_safe2)


class TestRedlineScoping(unittest.TestCase):
    """系统红线匹配应限定在 Library 关键目录层级内，避免误伤普通应用的同名子目录"""

    def test_app_owned_subdirs_not_treated_as_redline(self):
        home = os.path.expanduser("~")
        for p in [
            os.path.join(home, "Library/Application Support/SomeApp/Mail/cache.db"),
            os.path.join(home, "Library/Application Support/SomeApp/AddressBook"),
            os.path.join(home, "Library/Caches/SomeApp/Mail"),
        ]:
            is_redline, reason = is_system_redline_path(p)
            self.assertFalse(is_redline, f"普通应用子目录不应命中红线: {p} ({reason})")
            is_safe, _ = validate_target_safety(p)
            self.assertTrue(is_safe, f"普通应用子目录不应被红线阻断: {p}")

    def test_apple_native_library_services_still_blocked(self):
        home = os.path.expanduser("~")
        for p in [
            os.path.join(home, "Library/Mail"),
            os.path.join(home, "Library/Caches/Safari"),
            os.path.join(home, "Library/Group Containers/CloudDocs"),
            "/Library/Application Support/AddressBook",
        ]:
            is_redline, _ = is_system_redline_path(p)
            self.assertTrue(is_redline, f"系统红线服务应保持阻断: {p}")


class TestAppleContainerRedlineCoverage(unittest.TestCase):
    """com.apple.* 原生系统容器覆盖：Containers / Group Containers / Preferences / Caches 均应硬阻断"""

    def test_com_apple_containers_are_redline(self):
        home = os.path.expanduser("~")
        cases = [
            os.path.join(home, "Library/Containers/com.apple.mail/Data"),
            os.path.join(home, "Library/Containers/com.apple.Safari/Data/Library/Cookies"),
            os.path.join(home, "Library/Group Containers/com.apple.group/Shared"),
            os.path.join(home, "Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"),
            os.path.join(home, "Library/Preferences/com.apple.finder.plist"),
            os.path.join(home, "Library/Caches/com.apple.Safari"),
            os.path.join(home, "Library/Caches/com.apple.Safari/Cache.db"),
            os.path.join(home, "Library/Application Support/com.apple.sharedfilelist"),
        ]
        for p in cases:
            is_redline, reason = is_system_redline_path(p)
            self.assertTrue(is_redline, f"com.apple.* 原生容器路径应命中红线: {p}")
            is_safe, _ = validate_target_safety(p)
            self.assertFalse(is_safe, f"com.apple.* 原生容器路径应被阻断: {p}")

    def test_third_party_containers_not_affected(self):
        home = os.path.expanduser("~")
        cases = [
            os.path.join(home, "Library/Caches/com.google.Chrome"),
            os.path.join(home, "Library/Containers/com.tencent.xinWeChat/Data"),
            os.path.join(home, "Library/Preferences/com.microsoft.VSCode.plist"),
            os.path.join(home, "Library/Group Containers/group.com.tencent.wechat/Shared"),
            os.path.join(home, "Library/Caches/SomeApp/com.apple.fake/nested"),
        ]
        for p in cases:
            is_redline, reason = is_system_redline_path(p)
            self.assertFalse(is_redline, f"第三方缓存/容器不应被误判为 Apple 红线: {p} ({reason})")


class TestRedlineVaultCoverage(unittest.TestCase):
    """系统红线库必须覆盖真实存在的 macOS 位置 (而不是只在文档里存在)"""

    def test_real_macos_user_data_stores_are_blocked(self):
        home = os.path.expanduser("~")
        for rel in [
            "Library/Keychains",                              # 真实目录是复数；此前写作 Keychain 永远匹配不到
            "Library/Keychains/login.keychain-db",
            "Library/Mobile Documents/com~apple~CloudDocs/Documents/report.pages",
            "Library/Messages/chat.db",
            "Library/Calendars/Calendar Cache",
            "Library/Reminders",
            "Library/Accounts",
            "Library/Cookies/Cookies.binarycookies",
            "Library/Metadata/CoreSpotlight/index.SpotlightV100",
        ]:
            p = os.path.join(home, rel)
            is_redline, reason = is_system_redline_path(p)
            self.assertTrue(is_redline, f"系统红线位置应命中红线库: {rel} ({reason})")
            is_safe, why = validate_target_safety(p)
            self.assertFalse(is_safe, f"系统红线位置应被阻断: {rel}")

    def test_generic_names_only_apply_to_user_library_toplevel(self):
        home = os.path.expanduser("~")
        # 通用词 (Messages / Accounts / Cookies) 只在 ~/Library 直属层级生效，
        # 第三方应用自己的同名子目录不应被误伤
        for rel in [
            "Library/Application Support/SomeApp/Messages/attachments",
            "Library/Application Support/SomeApp/Accounts/accounts.json",
            "Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/Cookies",
            "Library/Application Support/MessengerApp",
        ]:
            p = os.path.join(home, rel)
            is_redline, reason = is_system_redline_path(p)
            self.assertFalse(is_redline, f"第三方同名目录不应命中红线: {rel} ({reason})")


class TestDeveloperAssetProtection(unittest.TestCase):
    """SSH 密钥、云凭证、shell 配置等开发者核心资产，任何规则都不得把它们声明为清理目标"""

    def test_home_asset_trees_are_blocked(self):
        from sea_otter.safety import PROTECTED_HOME_TREES, is_protected_home_asset
        home = os.path.expanduser("~")
        for tree in PROTECTED_HOME_TREES:
            for suffix in ("", "/id_ed25519", "/nested/deeper/file"):
                p = os.path.join(home, tree) + suffix
                hit, _ = is_protected_home_asset(p)
                self.assertTrue(hit, f"受保护目录及其内部路径应被阻断: {tree}{suffix}")
                is_safe, why = validate_target_safety(p)
                self.assertFalse(is_safe, f"受保护目录应被安全防线阻断: {tree}{suffix}")
                self.assertIn("开发者核心资产", why)

    def test_home_asset_entries_block_exact_path_only(self):
        home = os.path.expanduser("~")
        for name in (".netrc", ".zshrc", ".zshenv", ".bashrc", ".profile", ".gitconfig", ".config", ".local"):
            is_safe, why = validate_target_safety(os.path.join(home, name))
            self.assertFalse(is_safe, f"家目录配置文件/目录应被阻断: {name}")
            self.assertIn("开发者核心资产", why)

    def test_legitimate_dotfile_targets_remain_allowed(self):
        home = os.path.expanduser("~")
        # ~/.config 与 ~/.local 仅自身被保护，规则仍然可以按需声明其下的工具目录；
        # 前缀相似的 sea-otter-tools 也不应被 .config/sea-otter 误伤
        for rel in (".config/zed", ".config/sea-otter-tools/cache", ".local/share/fake-tool", ".cursor", ".cache/fake-tool"):
            is_safe, _ = validate_target_safety(os.path.join(home, rel))
            self.assertTrue(is_safe, f"普通工具目录不应被误伤: {rel}")


class TestShallowPathProtection(unittest.TestCase):
    def test_volume_root_is_never_cleanable(self):
        """/Volumes/<卷名> 是整个外置卷的根，不能因为 /Volumes 豁免而绕过层级过浅保护"""
        for p in ("/Volumes/External", "/Volumes/External/", "/Volumes/Ext", "/Users/someone", "/tmp/x"):
            is_safe, why = validate_target_safety(p)
            self.assertFalse(is_safe, f"层级过浅的路径应被阻断: {p}")
            self.assertIn("路径层级过浅", why)

    def test_volume_subdirectories_remain_allowed(self):
        is_safe, _ = validate_target_safety("/Volumes/Ext/AppData/SomeTool")
        self.assertTrue(is_safe)


class TestRecentWriteGuard(unittest.TestCase):
    """安装探测落空但近期仍有写入的目标，不得判定为“明确已卸载”并默认勾选"""

    def test_orphan_with_recent_writes_is_l3(self):
        from sea_otter.safety import assess_risk_level, RiskLevel, RECENT_WRITE_WINDOW_DAYS
        home = os.path.expanduser("~")
        target = os.path.join(home, "Library/Application Support/UndetectedTool")
        for days in (0.0, 0.2, RECENT_WRITE_WINDOW_DAYS - 0.01, -1.0):
            lvl, is_safe, reason = assess_risk_level(target, software_status="orphaned", recent_write_days=days)
            self.assertEqual(lvl, RiskLevel.L3_IN_USE, f"写入于 {days} 天前的目标应为 L3")
            self.assertTrue(is_safe)
            self.assertIn("写入记录", reason)

    def test_orphan_without_recent_writes_stays_l2(self):
        from sea_otter.safety import assess_risk_level, RiskLevel, RECENT_WRITE_WINDOW_DAYS
        home = os.path.expanduser("~")
        target = os.path.join(home, "Library/Application Support/OldTool")
        for days in (None, RECENT_WRITE_WINDOW_DAYS, RECENT_WRITE_WINDOW_DAYS + 0.5, 365):
            lvl, is_safe, reason = assess_risk_level(target, software_status="orphaned", recent_write_days=days)
            self.assertEqual(lvl, RiskLevel.L2_ORPHAN, f"写入于 {days} 天前的目标应为 L2")
            self.assertIn("明确已卸载", reason)

    def test_declared_level_and_model_flags_cannot_override_guard(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        target = os.path.join(home, "Library/Application Support/UndetectedTool/Cache")
        for kwargs in ({"declared_risk_level": "L1_SAFE"}, {"declared_risk_level": "L2_ORPHAN"}, {"category": "caches"},
                       {"is_model_weight": True}):
            lvl, _, _ = assess_risk_level(target, software_status="orphaned", recent_write_days=0.5, **kwargs)
            self.assertEqual(lvl, RiskLevel.L3_IN_USE, f"近期写入守卫不应被 {kwargs} 绕过")

    def test_running_still_wins_and_installed_keeps_its_reason(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        target = os.path.join(home, "Library/Application Support/SomeTool")
        lvl, is_safe, _ = assess_risk_level(target, software_status="running", recent_write_days=0.1)
        self.assertEqual(lvl, RiskLevel.L4_DANGER)
        self.assertFalse(is_safe)

        lvl, _, reason = assess_risk_level(target, software_status="installed", recent_write_days=0.1)
        self.assertEqual(lvl, RiskLevel.L3_IN_USE)
        self.assertIn("在用软件减负", reason, "已安装软件应保留更准确的理由")

    def test_unknown_status_falls_back_to_l3(self):
        from sea_otter.safety import assess_risk_level, RiskLevel
        home = os.path.expanduser("~")
        target = os.path.join(home, "Library/Application Support/Mystery")
        for status in ("unknown", "", None):
            lvl, is_safe, reason = assess_risk_level(target, software_status=status)
            self.assertEqual(lvl, RiskLevel.L3_IN_USE, f"状态 {status!r} 的兜底应为保守的 L3")
            self.assertTrue(is_safe)
            self.assertIn("无法确认", reason)
