"""
Sea-Otter 测试: MCP Server 协议与工具测试
"""

import os
import io
import shutil
import tempfile
import unittest
import subprocess
import json
import yaml

import fixtures
from sea_otter.scanner import RuleScanner
from sea_otter.mcp_server import (
    MCPStdioServer,
    SeaOtterMCPService,
)
from sea_otter.cleaner import (
    SafeCleaner,
    QuarantineManager,
)

class TestMCPServer(unittest.TestCase):
    """测试 Task 10: Agentic MCP Server 原生接口集成 (JSON-RPC 2.0 over stdio)"""

    def test_mcp_protocol_handshake_and_tools_list(self):
        server = MCPStdioServer()

        # 1. initialize
        init_resp = server.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test-agent", "version": "1.0"}},
        })
        self.assertEqual(init_resp["id"], 1)
        self.assertEqual(init_resp["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "sea-otter-mcp")
        self.assertIn("tools", init_resp["result"]["capabilities"])

        # 2. notifications/initialized (通知无 id，不返回响应)
        notif_resp = server.handle_message({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        })
        self.assertIsNone(notif_resp)
        self.assertTrue(server.initialized)

        # 3. ping
        ping_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping_resp["result"], {})

        # 4. tools/list
        list_resp = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools = {t["name"]: t for t in list_resp["result"]["tools"]}
        self.assertEqual(set(tools.keys()), {"sea_otter_scan", "sea_otter_clean", "sea_otter_rollback"})
        for tool_def in tools.values():
            self.assertIn("description", tool_def)
            self.assertEqual(tool_def["inputSchema"]["type"], "object")

        # 5. 未知方法与未知工具错误码
        unknown_method = server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"})
        self.assertEqual(unknown_method["error"]["code"], -32601)

        unknown_tool = server.handle_message({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        })
        self.assertEqual(unknown_tool["error"]["code"], -32602)

    def test_mcp_scan_clean_confirm_and_rollback_e2e(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_dir = os.path.join(tmp_dir, "rules")
            trash_dir = os.path.join(tmp_dir, ".Trash")
            app_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support", "McpDemo")
            cache_dir = os.path.join(app_dir, "Cache")
            auth_file = os.path.join(app_dir, "oauth_creds.json")
            os.makedirs(rules_dir)
            os.makedirs(trash_dir)
            os.makedirs(cache_dir)

            with open(os.path.join(cache_dir, "bundle.cache"), "wb") as f:
                f.write(b"x" * 2048)
            with open(auth_file, "w", encoding="utf-8") as f:
                json.dump({"access_token": "tok_mcp_demo_12345"}, f)
            fixtures.age_tree(app_dir, 30)  # 已卸载、长期未动的残留 (而非仍在写入的在用目录)

            rule_yaml = {
                "id": "mcp-demo",
                "name": "MCP Demo Tool",
                "category": "desktop-agent",
                "vendor": "Demo",
                "targets": {
                    "caches": [{"path": cache_dir, "description": "可清理缓存"}],
                    "credentials": [{"path": auth_file, "description": "OAuth 凭据", "contains_secrets": True}],
                },
            }
            with open(os.path.join(rules_dir, "mcp-demo.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump(rule_yaml, f, allow_unicode=True)

            service = SeaOtterMCPService(
                scanner_factory=lambda: RuleScanner(rules_dir=rules_dir),
                cleaner_factory=lambda: SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir),
                quarantine_factory=lambda: QuarantineManager(quarantine_base_dir=trash_dir),
            )
            server = MCPStdioServer(service=service)

            # 1. sea_otter_scan
            scan_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "sea_otter_scan", "arguments": {"tools": ["mcp-demo"], "mode": "all"}},
            })
            self.assertFalse(scan_resp["result"]["isError"])
            scan_payload = json.loads(scan_resp["result"]["content"][0]["text"])
            self.assertGreaterEqual(scan_payload["summary"]["total_size_bytes"], 2048)
            self.assertEqual(scan_payload["summary"]["secret_targets_count"], 1)

            # 2. sea_otter_clean (dry_run=false 但 confirm=false -> 强制拦截并返回预览确认)
            preview_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_clean",
                    "arguments": {"tools": ["mcp-demo"], "dry_run": False, "confirm": False},
                },
            })
            preview_payload = json.loads(preview_resp["result"]["content"][0]["text"])
            self.assertTrue(preview_payload["is_dry_run"])
            self.assertTrue(preview_payload["needs_confirmation"])
            self.assertEqual(preview_payload["candidate_count"], 1)
            self.assertEqual(preview_payload["skipped_summary"]["skipped_secrets_count"], 1)
            self.assertTrue(os.path.exists(cache_dir))

            # 3. sea_otter_clean (dry_run=false 且 confirm=true -> 归档清理缓存，凭据未授权安全跳过)
            clean_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_clean",
                    "arguments": {"tools": ["mcp-demo"], "dry_run": False, "confirm": True},
                },
            })
            clean_payload = json.loads(clean_resp["result"]["content"][0]["text"])
            self.assertFalse(clean_payload["is_dry_run"])
            self.assertEqual(clean_payload["success_count"], 1)
            session_id = clean_payload["session_id"]
            self.assertIsNotNone(session_id)
            self.assertFalse(os.path.exists(cache_dir))
            self.assertTrue(os.path.exists(auth_file))

            # 4. sea_otter_rollback list & restore
            rb_list_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "sea_otter_rollback", "arguments": {"action": "list"}},
            })
            rb_list_payload = json.loads(rb_list_resp["result"]["content"][0]["text"])
            self.assertEqual(rb_list_payload["session_count"], 1)

            rb_restore_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_rollback",
                    "arguments": {"action": "restore", "session_id": session_id, "dry_run": False},
                },
            })
            rb_restore_payload = json.loads(rb_restore_resp["result"]["content"][0]["text"])
            self.assertTrue(rb_restore_payload["success"])
            self.assertEqual(rb_restore_payload["restored_count"], 1)
            self.assertTrue(os.path.isfile(os.path.join(cache_dir, "bundle.cache")))

    def test_mcp_stdio_stream_and_entrypoint(self):
        # 1. 测试内存 stdio 流处理（含非法 JSON 容错与 Content-Length 帧头支持）
        server = MCPStdioServer()
        bad_and_good = (
            "{bad_json\n"
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        )
        framed_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        framed_msg = f"Content-Length: {len(framed_req)}\r\n\r\n{framed_req}"

        in_buf = io.StringIO(bad_and_good + framed_msg)
        out_buf = io.StringIO()
        server.serve(stdin=in_buf, stdout=out_buf)

        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["id"], 1)
        self.assertEqual(lines[1]["result"], {})
        self.assertEqual(lines[2]["id"], 2)
        self.assertEqual(len(lines[2]["result"]["tools"]), 3)

        # 2. 测试 sea-otter-mcp 真实子进程入口
        mcp_cmd = shutil.which("sea-otter-mcp") or os.path.expanduser("~/.local/bin/sea-otter-mcp")
        cmd = [mcp_cmd] if os.path.exists(mcp_cmd) else ["python3", "-m", "sea_otter.mcp_server"]
        stdin_payload = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
        )
        proc = subprocess.run(cmd, input=stdin_payload, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0)
        out_lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(out_lines), 2)
        self.assertEqual(out_lines[0]["result"]["serverInfo"]["name"], "sea-otter-mcp")
        self.assertEqual(len(out_lines[1]["result"]["tools"]), 3)


class TestMCPBatch2Hardening(unittest.TestCase):
    """Batch 2: Content-Length 字节读取/长度防护 与 rollback overwrite 确认门禁"""

    def test_content_length_reads_utf8_bytes_binary_stream(self):
        server = MCPStdioServer()
        req = json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {"note": "中文参数测试"}},
            ensure_ascii=False,
        )
        body = req.encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8") + body
        out_buf = io.StringIO()
        server.serve(stdin=io.BytesIO(framed), stdout=out_buf)
        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["id"], 7)
        self.assertEqual(lines[0]["result"], {})

    def test_content_length_reads_utf8_bytes_text_stream(self):
        server = MCPStdioServer()
        req = json.dumps(
            {"jsonrpc": "2.0", "id": 8, "method": "ping", "params": {"note": "中文参数测试"}},
            ensure_ascii=False,
        )
        byte_len = len(req.encode("utf-8"))
        self.assertNotEqual(byte_len, len(req), "测试数据应包含多字节中文字符")
        framed = f"Content-Length: {byte_len}\r\n\r\n{req}"
        out_buf = io.StringIO()
        server.serve(stdin=io.StringIO(framed), stdout=out_buf)
        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["id"], 8)

    def test_negative_zero_and_oversized_content_length_rejected(self):
        for header in [
            b"Content-Length: -5\r\n\r\n",
            b"Content-Length: 0\r\n\r\n",
            b"Content-Length: 999999999\r\n\r\n",
        ]:
            server = MCPStdioServer()
            out_buf = io.StringIO()
            server.serve(stdin=io.BytesIO(header), stdout=out_buf)
            self.assertEqual(out_buf.getvalue(), "", f"非法长度 {header!r} 不应产生响应或读到 EOF 阻塞")

    def test_rollback_overwrite_requires_confirm(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            rules_dir = os.path.join(tmp_dir, "rules")
            trash_dir = os.path.join(tmp_dir, ".Trash")
            app_dir = os.path.join(tmp_dir, "Users", "tester", "Library", "Application Support", "McpRb")
            cache_dir = os.path.join(app_dir, "Cache")
            os.makedirs(rules_dir)
            os.makedirs(trash_dir)
            os.makedirs(cache_dir)
            cache_file = os.path.join(cache_dir, "bundle.cache")
            with open(cache_file, "wb") as f:
                f.write(b"original-bytes")
            fixtures.age_tree(app_dir, 30)  # 已卸载、长期未动的残留

            rule_yaml = {
                "id": "mcp-rb",
                "name": "MCP Rollback Demo",
                "category": "desktop-agent",
                "vendor": "Demo",
                "targets": {"caches": [{"path": cache_dir, "description": "cache"}]},
            }
            with open(os.path.join(rules_dir, "mcp-rb.yaml"), "w", encoding="utf-8") as f:
                yaml.safe_dump(rule_yaml, f, allow_unicode=True)

            service = SeaOtterMCPService(
                scanner_factory=lambda: RuleScanner(rules_dir=rules_dir),
                cleaner_factory=lambda: SafeCleaner(use_trash=True, use_quarantine=True, quarantine_base_dir=trash_dir),
                quarantine_factory=lambda: QuarantineManager(quarantine_base_dir=trash_dir),
            )
            server = MCPStdioServer(service=service)

            clean_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_clean",
                    "arguments": {"tools": ["mcp-rb"], "dry_run": False, "confirm": True},
                },
            })
            clean_payload = json.loads(clean_resp["result"]["content"][0]["text"])
            session_id = clean_payload["session_id"]
            self.assertIsNotNone(session_id)
            self.assertFalse(os.path.exists(cache_dir))

            # 原路径被新内容占用
            os.makedirs(cache_dir)
            with open(cache_file, "w", encoding="utf-8") as f:
                f.write("new-content")

            # 未确认：返回预览/提示，不覆盖删除
            gate_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_rollback",
                    "arguments": {
                        "action": "restore",
                        "session_id": session_id,
                        "dry_run": False,
                        "overwrite": True,
                    },
                },
            })
            gate_payload = json.loads(gate_resp["result"]["content"][0]["text"])
            self.assertTrue(gate_payload["needs_confirmation"])
            self.assertTrue(gate_payload["is_dry_run"])
            with open(cache_file, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "new-content")

            # 显式确认后覆盖恢复
            confirm_resp = server.handle_message({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {
                    "name": "sea_otter_rollback",
                    "arguments": {
                        "action": "restore",
                        "session_id": session_id,
                        "dry_run": False,
                        "overwrite": True,
                        "confirm": True,
                    },
                },
            })
            confirm_payload = json.loads(confirm_resp["result"]["content"][0]["text"])
            self.assertTrue(confirm_payload["success"])
            self.assertEqual(confirm_payload["restored_count"], 1)
            with open(cache_file, "rb") as f:
                self.assertEqual(f.read(), b"original-bytes")


class TestMCPSafetyGates(unittest.TestCase):
    """MCP 工具对 Agent 暴露的是“成功/失败”语义：拼错的工具 ID 不能伪装成“没有可清理目标”"""

    def _service(self):
        """独立临时目录中的一条已卸载工具规则 (残留做旧 30 天)，保证与真实 HOME 无关"""
        root = tempfile.mkdtemp(prefix="sea_otter_mcp_gate_")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        rules_dir = os.path.join(root, "rules")
        data_dir = os.path.join(root, "Users", "tester", "Library", "Application Support", "McpGate")
        os.makedirs(rules_dir)
        fixtures.write(os.path.join(data_dir, "cache.bin"), b"c" * 64)
        fixtures.age_tree(data_dir, 30)
        with open(os.path.join(rules_dir, "mcp-gate.yaml"), "w", encoding="utf-8") as f:
            yaml.safe_dump({
                "id": "mcp-gate", "name": "MCP Gate", "category": "desktop-agent",
                "targets": {"caches": [{"path": data_dir, "description": "cache"}]},
            }, f)
        return SeaOtterMCPService(scanner_factory=lambda: RuleScanner(rules_dir=rules_dir))

    def _call(self, service, name, arguments):
        resp = MCPStdioServer(service=service).handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        self.assertIn("result", resp, resp)
        return resp["result"]

    def test_unknown_tool_ids_are_reported_as_errors(self):
        service = self._service()
        for tool in ("sea_otter_scan", "sea_otter_clean"):
            result = self._call(service, tool, {"tools": ["mcp-gat"], "dry_run": True})
            self.assertTrue(result["isError"], f"{tool} 对拼错的 ID 必须返回 isError")
            self.assertIn("Unknown tool IDs: mcp-gat", result["content"][0]["text"])

        result = self._call(service, "sea_otter_scan", {"tools": "mcp-gate"})  # 类型非法
        self.assertTrue(result["isError"])

        result = self._call(service, "sea_otter_scan", {"tools": ["mcp-gate"]})
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual([t["id"] for t in payload["tools"]], ["mcp-gate"])

    def test_clean_still_requires_both_dry_run_false_and_confirm(self):
        service = self._service()
        result = self._call(service, "sea_otter_clean", {"tools": ["mcp-gate"], "dry_run": False})
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertTrue(payload["is_dry_run"], "缺少 confirm=true 时必须停留在预览")
        self.assertTrue(payload["needs_confirmation"])
        self.assertEqual(payload["candidate_count"], 1)
