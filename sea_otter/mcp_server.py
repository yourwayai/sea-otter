"""
Sea-Otter Agentic MCP Server (Model Context Protocol over stdio)
不依赖任何第三方 MCP SDK，仅用标准库实现 JSON-RPC 2.0 over stdio，向 Antigravity / Claude Code / Cursor 等 AI Agent
暴露 sea_otter_scan、sea_otter_clean、sea_otter_rollback 原生工具能力。
"""

import sys
import json
import contextlib
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from sea_otter import __version__
from sea_otter.scanner import RuleScanner, TargetMatch
from sea_otter.service import (
    VALID_CLEAN_MODES,
    VALID_SCAN_MODES,
    find_unknown_tool_ids,
    run_reports_for_mode,
    select_clean_candidates,
)
from sea_otter.cleaner import SafeCleaner, QuarantineManager
from sea_otter.ui import format_size

SERVER_NAME = "sea-otter-mcp"
SERVER_VERSION = __version__
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

def _serialize_target(t: TargetMatch) -> Dict[str, Any]:
    return {
        "tool_id": t.tool_id,
        "tool_name": t.tool_name,
        "category": t.category,
        "path": t.resolved_path,
        "description": t.description,
        "size_bytes": t.size_bytes,
        "size_human": format_size(t.size_bytes),
        "file_count": t.file_count,
        "risk_level": t.risk_level,
        "default_selected": t.default_selected,
        "is_safe": t.is_safe,
        "safety_reason": t.safety_reason,
        "contains_secrets": t.contains_secrets,
        "secret_severity": t.secret_severity,
        "secret_findings": list(t.secret_findings),
        "is_model_weight": t.is_model_weight,
        "model_name": t.model_name,
        "model_format": t.model_format,
        "prunable": t.prunable,
        "sub_target_of": t.sub_target_of,
        "ghost_type": t.ghost_type,
        "channel_name": t.channel_name,
        "inactive_days": t.inactive_days,
        "association_tier": t.association_tier,
        "association_method": t.association_method,
        "associated_app": t.associated_app,
        "associated_bundle_id": t.associated_bundle_id,
    }


class SeaOtterMCPService:
    """封装 Sea-Otter 核心 MCP 工具逻辑，支持依赖注入以便测试。"""

    def __init__(
        self,
        scanner_factory: Optional[Callable[[], RuleScanner]] = None,
        cleaner_factory: Optional[Callable[[], SafeCleaner]] = None,
        quarantine_factory: Optional[Callable[[], QuarantineManager]] = None,
    ):
        self.scanner_factory = scanner_factory or RuleScanner
        self.cleaner_factory = cleaner_factory or (lambda: SafeCleaner(use_trash=True, use_quarantine=True))
        self.quarantine_factory = quarantine_factory or QuarantineManager

    @staticmethod
    def get_tool_definitions() -> List[Dict[str, Any]]:
        return [
            {
                "name": "sea_otter_scan",
                "description": (
                    "Inspect macOS/Linux AI coding tools, Agent CLIs, on-device LLM weights, "
                    "decoupled orphan directories, stale preview channels, and plaintext secret leaks. "
                    "Read-only operation returning disk usage breakdown and L1-L4 risk classification."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tools": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional list of tool IDs to scan (e.g. ['cursor', 'cherry-studio']). Omit to scan all.",
                        },
                        "mode": {
                            "type": "string",
                            "enum": list(VALID_SCAN_MODES),
                            "default": "all",
                            "description": (
                                "Scan mode: 'all' (full), 'models' (on-device LLM weights), 'slim' (prunable attachments/vectors/caches), "
                                "'ghosts' (L1 root bugs/skeletons/locks), 'channels' (stale Canary/Dev/Beta), "
                                "'associations' (3-tier orphan reverse mapping), or 'secrets' (plaintext token/key privacy audit)."
                            ),
                        },
                        "include_clean": {
                            "type": "boolean",
                            "default": False,
                            "description": "Include tools that have zero residuals on disk.",
                        },
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "sea_otter_clean",
                "description": (
                    "Safely archive/slim redundant AI tool caches, models, attachments, or orphan directories into "
                    "~/.Trash/AppSupport_Cleanup_<timestamp>/ with manifest.json for lossless rollback. "
                    "ALWAYS defaults to dry_run=true; actual cleanup requires BOTH dry_run=false and confirm=true "
                    "after presenting disk savings and any secret warnings to the user."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tools": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional list of tool IDs to target.",
                        },
                        "mode": {
                            "type": "string",
                            "enum": list(VALID_CLEAN_MODES),
                            "default": "default",
                            "description": "Cleanup mode: 'default', 'models', 'slim', 'ghosts', 'channels', or 'associations'.",
                        },
                        "category": {
                            "type": "string",
                            "description": "Optional comma-separated target categories (e.g. 'caches,data_and_history').",
                        },
                        "dry_run": {
                            "type": "boolean",
                            "default": True,
                            "description": "Read-only preview mode (default true). Set to false only after user confirmation.",
                        },
                        "confirm": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicit user confirmation flag required when dry_run=false.",
                        },
                        "include_l3": {
                            "type": "boolean",
                            "default": False,
                            "description": "Allow cleaning L3 in-use bloatware/caches (auto-enabled for models/slim/channels).",
                        },
                        "include_secrets": {
                            "type": "boolean",
                            "default": False,
                            "description": "Allow archiving targets flagged with plaintext credentials/keys (always blocked unless true).",
                        },
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "sea_otter_rollback",
                "description": (
                    "List atomic quarantine cleanup sessions or losslessly restore archived files/directories "
                    "from ~/.Trash/AppSupport_Cleanup_<timestamp>/ back to their original paths."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["list", "restore"],
                            "default": "list",
                            "description": "'list' returns available quarantine sessions; 'restore' recovers a session.",
                        },
                        "session_id": {
                            "type": "string",
                            "description": "Quarantine session ID (e.g. 'cleanup_20261128_120000'). Omit or 'latest' for the newest session.",
                        },
                        "dry_run": {
                            "type": "boolean",
                            "default": True,
                            "description": "Preview restoration paths without modifying the filesystem (default true for restore).",
                        },
                        "overwrite": {
                            "type": "boolean",
                            "default": False,
                            "description": "Overwrite if a new file/directory now exists at the original path.",
                        },
                        "confirm": {
                            "type": "boolean",
                            "default": False,
                            "description": "Explicit user confirmation required when overwrite=true and dry_run=false.",
                        },
                    },
                    "additionalProperties": False,
                },
            },
        ]

    def handle_scan(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        tools = arguments.get("tools")
        mode = str(arguments.get("mode") or "all")
        include_clean = bool(arguments.get("include_clean", False))

        if mode not in VALID_SCAN_MODES:
            raise ValueError(f"Unsupported scan mode: {mode}. Expected one of {VALID_SCAN_MODES}")

        scanner = self.scanner_factory()
        self._reject_unknown_tools(scanner, tools)
        reports = run_reports_for_mode(scanner, tools=tools, mode=mode)
        visible = [r for r in reports if r.has_residuals or include_clean]

        total_bytes = sum(r.total_size_bytes for r in reports)
        safe_bytes = sum(r.safe_size_bytes for r in reports)
        model_bytes = sum(r.model_weight_size_bytes for r in reports)
        l1_bytes = sum(sum(t.size_bytes for t in r.l1_targets) for r in reports)
        l2_bytes = sum(sum(t.size_bytes for t in r.l2_targets) for r in reports)
        l3_bytes = sum(sum(t.size_bytes for t in r.l3_targets) for r in reports)
        l4_count = sum(len(r.l4_targets) for r in reports)
        secret_count = sum(r.secret_count for r in reports)

        return {
            "mode": mode,
            "summary": {
                "scanned_tools_count": len(reports),
                "visible_tools_count": len(visible),
                "total_size_bytes": total_bytes,
                "total_size_human": format_size(total_bytes),
                "safe_reclaimable_bytes": safe_bytes,
                "safe_reclaimable_human": format_size(safe_bytes),
                "model_weight_bytes": model_bytes,
                "model_weight_human": format_size(model_bytes),
                "secret_targets_count": secret_count,
                "risk_breakdown": {
                    "L1_SAFE_bytes": l1_bytes,
                    "L1_SAFE_human": format_size(l1_bytes),
                    "L2_ORPHAN_bytes": l2_bytes,
                    "L2_ORPHAN_human": format_size(l2_bytes),
                    "L3_IN_USE_bytes": l3_bytes,
                    "L3_IN_USE_human": format_size(l3_bytes),
                    "L4_DANGER_protected_count": l4_count,
                },
            },
            "tools": [
                {
                    "id": r.tool_id,
                    "name": r.name,
                    "category": r.category,
                    "vendor": r.vendor,
                    "status": r.status,
                    "total_size_bytes": r.total_size_bytes,
                    "total_size_human": format_size(r.total_size_bytes),
                    "safe_size_bytes": r.safe_size_bytes,
                    "model_weight_size_bytes": r.model_weight_size_bytes,
                    "secret_count": r.secret_count,
                    "running_processes": r.running_processes,
                    "targets": [_serialize_target(t) for t in r.targets],
                }
                for r in visible
            ],
        }

    def handle_clean(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        tools = arguments.get("tools")
        mode = str(arguments.get("mode") or "default")
        category = arguments.get("category")
        dry_run = bool(arguments.get("dry_run", True))
        confirm = bool(arguments.get("confirm", False))
        include_l3 = bool(arguments.get("include_l3", False))
        include_secrets = bool(arguments.get("include_secrets", False))

        if mode not in VALID_CLEAN_MODES:
            raise ValueError(f"Unsupported clean mode: {mode}. Expected one of {VALID_CLEAN_MODES}")

        categories_filter = None
        if category:
            categories_filter = [c.strip() for c in str(category).split(",") if c.strip()]

        scanner = self.scanner_factory()
        self._reject_unknown_tools(scanner, tools)
        scan_mode = "all" if mode == "default" else mode
        reports = run_reports_for_mode(scanner, tools=tools, mode=scan_mode)

        selection = select_clean_candidates(
            reports,
            mode=mode,
            categories_filter=categories_filter,
            include_l3=include_l3,
            include_secrets=include_secrets,
        )
        candidates: List[TargetMatch] = selection.candidates
        skipped_unsafe = selection.skipped_unsafe
        skipped_l3_count = selection.skipped_l3_count
        skipped_l3_bytes = selection.skipped_l3_bytes
        skipped_secrets_count = selection.skipped_secrets_count

        candidate_bytes = sum(t.size_bytes for t in candidates)
        secret_candidates = [t for t in candidates if t.contains_secrets]
        secret_warnings = [
            {
                "path": t.resolved_path,
                "severity": t.secret_severity,
                "findings": list(t.secret_findings),
                "advice": "清理前请确认已备份重要凭据；若为废弃软件残留，建议隔离后同步吊销旧 Token/Key。",
            }
            for t in secret_candidates
        ]

        # 交互确认保护：必须同时显式传 dry_run=false 与 confirm=true 才执行真实归档移动
        effective_dry_run = dry_run or (not confirm)
        needs_confirmation = (not dry_run) and (not confirm) and len(candidates) > 0

        if effective_dry_run:
            return {
                "mode": mode,
                "is_dry_run": True,
                "needs_confirmation": needs_confirmation,
                "message": (
                    "已生成预览清单，需要用户明确确认后传 dry_run=false 且 confirm=true 方可执行隔离清理。"
                    if needs_confirmation or candidates
                    else "未发现符合条件的可清理目标。"
                ),
                "estimated_reclaim_bytes": candidate_bytes,
                "estimated_reclaim_human": format_size(candidate_bytes),
                "candidate_count": len(candidates),
                "candidates": [_serialize_target(t) for t in candidates],
                "skipped_summary": {
                    "blocked_l4_unsafe_count": skipped_unsafe,
                    "skipped_l3_count": skipped_l3_count,
                    "skipped_l3_human": format_size(skipped_l3_bytes),
                    "skipped_secrets_count": skipped_secrets_count,
                },
                "secret_warnings": secret_warnings,
            }

        cleaner = self.cleaner_factory()
        results = cleaner.clean_targets(candidates, dry_run=False, force_secret=include_secrets)
        freed_bytes = sum(res.size_freed for res in results)
        success_count = sum(1 for res in results if res.success)

        return {
            "mode": mode,
            "is_dry_run": False,
            "needs_confirmation": False,
            "success_count": success_count,
            "total_count": len(candidates),
            "freed_bytes": freed_bytes,
            "freed_human": format_size(freed_bytes),
            "session_id": cleaner.last_session_id,
            "quarantine_dir": cleaner.last_quarantine_dir,
            "manifest_path": cleaner.last_manifest_path,
            "rollback_hint": (
                f"如需无损恢复，请调用 sea_otter_rollback (action='restore', session_id='{cleaner.last_session_id}', dry_run=false)"
                if cleaner.last_session_id else None
            ),
            "secret_warnings": secret_warnings,
            "results": [
                {
                    "path": res.target.resolved_path,
                    "success": res.success,
                    "size_freed": res.size_freed,
                    "method_used": res.method_used,
                    "message": res.message,
                    "quarantine_path": res.quarantine_path,
                }
                for res in results
            ],
        }

    @staticmethod
    def _reject_unknown_tools(scanner: RuleScanner, tools: Any) -> None:
        """
        调用方显式传入的工具 ID 必须全部可识别。拼错的 ID 若被静默忽略，Agent 会得到
        “没有可清理目标”的成功响应并误以为磁盘已经干净，因此这里必须以错误形式返回。
        """
        if tools is None:
            return
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise ValueError("Invalid 'tools': expected an array of tool ID strings.")
        unknown = find_unknown_tool_ids(scanner, tools)
        if unknown:
            raise ValueError(
                f"Unknown tool IDs: {', '.join(unknown)}. "
                f"Use IDs from `sea-otter rules list` (rules rejected by schema validation are not loaded)."
            )

    def handle_rollback(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        action = str(arguments.get("action") or "list")
        session_id = arguments.get("session_id")
        dry_run = bool(arguments.get("dry_run", True))
        overwrite = bool(arguments.get("overwrite", False))
        confirm = bool(arguments.get("confirm", False))

        qm = self.quarantine_factory()
        if action == "list":
            sessions = qm.list_sessions()
            return {
                "action": "list",
                "quarantine_base_dir": qm.base_dir,
                "session_count": len(sessions),
                "sessions": sessions,
            }

        if action != "restore":
            raise ValueError(f"Unsupported rollback action: {action}. Expected 'list' or 'restore'.")

        session = qm.find_session(session_id)
        if session is None:
            return {
                "action": "restore",
                "success": False,
                "error": f"未找到匹配的隔离会话: {session_id or 'latest'}",
                "quarantine_base_dir": qm.base_dir,
            }

        # overwrite=true 且 dry_run=false 会覆盖删除原路径已有文件，必须显式 confirm=true
        if overwrite and not dry_run and not confirm:
            preview = qm.rollback_session(
                session_id=session.get("session_id"),
                dry_run=True,
                overwrite=True,
            )
            return {
                "action": "restore",
                "success": False,
                "needs_confirmation": True,
                "is_dry_run": True,
                "message": (
                    "overwrite=true 且 dry_run=false 将覆盖删除原路径已有文件/目录，"
                    "需显式传 confirm=true 确认。以下为只读预览结果。"
                ),
                "session_id": preview.session_id,
                "quarantine_dir": preview.quarantine_dir,
                "manifest_path": preview.manifest_path,
                "restored_count": preview.restored_count,
                "restored_bytes": preview.restored_bytes,
                "restored_human": format_size(preview.restored_bytes),
                "failed_count": preview.failed_count,
                "results": [
                    {
                        "name": r.name,
                        "original_path": r.original_path,
                        "quarantine_path": r.quarantine_path,
                        "size_bytes": r.size_bytes,
                        "success": r.success,
                        "skipped": r.skipped,
                        "message": r.message,
                    }
                    for r in preview.results
                ],
            }

        report = qm.rollback_session(
            session_id=session.get("session_id"),
            dry_run=dry_run,
            overwrite=overwrite,
        )
        return {
            "action": "restore",
            "success": report.failed_count == 0,
            "needs_confirmation": False,
            "session_id": report.session_id,
            "quarantine_dir": report.quarantine_dir,
            "manifest_path": report.manifest_path,
            "is_dry_run": report.is_dry_run,
            "restored_count": report.restored_count,
            "restored_bytes": report.restored_bytes,
            "restored_human": format_size(report.restored_bytes),
            "failed_count": report.failed_count,
            "results": [
                {
                    "name": r.name,
                    "original_path": r.original_path,
                    "quarantine_path": r.quarantine_path,
                    "size_bytes": r.size_bytes,
                    "success": r.success,
                    "skipped": r.skipped,
                    "message": r.message,
                }
                for r in report.results
            ],
        }

    def dispatch_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}
        # 严禁工具执行过程中向 stdout 打印文本污染 JSON-RPC 流
        with contextlib.redirect_stdout(sys.stderr):
            if name == "sea_otter_scan":
                return self.handle_scan(args)
            if name == "sea_otter_clean":
                return self.handle_clean(args)
            if name == "sea_otter_rollback":
                return self.handle_rollback(args)
        raise KeyError(f"Unknown tool: {name}")


class MCPStdioServer:
    """标准 Model Context Protocol (JSON-RPC 2.0 over stdio) 消息循环"""

    def __init__(self, service: Optional[SeaOtterMCPService] = None):
        self.service = service or SeaOtterMCPService()
        self.initialized = False

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    @staticmethod
    def _ok_response(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return self._error_response(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")

        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # 通知类消息 (无 id) 不返回响应
        if not has_id:
            if method == "notifications/initialized":
                self.initialized = True
            return None

        if not isinstance(method, str) or not method:
            return self._error_response(req_id, -32600, "Invalid Request: missing method")

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return self._ok_response(req_id, {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
                "instructions": (
                    "Use sea_otter_scan to inspect AI tool disk usage and risks first. "
                    "Use sea_otter_clean with dry_run=true to preview cleanup candidates and secret warnings, "
                    "then set dry_run=false and confirm=true only after user confirmation. "
                    "Use sea_otter_rollback to list or restore archived items."
                ),
            })

        if method == "ping":
            return self._ok_response(req_id, {})

        if method == "tools/list":
            return self._ok_response(req_id, {
                "tools": self.service.get_tool_definitions(),
            })

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name:
                return self._error_response(req_id, -32602, "Invalid params: missing tool name")
            if tool_args is not None and not isinstance(tool_args, dict):
                return self._error_response(req_id, -32602, "Invalid params: arguments must be an object")

            try:
                payload = self.service.dispatch_tool(tool_name, tool_args or {})
                return self._ok_response(req_id, {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=False),
                        }
                    ],
                    "isError": False,
                })
            except KeyError as e:
                return self._error_response(req_id, -32602, str(e))
            except ValueError as e:
                return self._ok_response(req_id, {
                    "content": [{"type": "text", "text": json.dumps({"error": str(e)}, ensure_ascii=False)}],
                    "isError": True,
                })
            except Exception as e:
                return self._ok_response(req_id, {
                    "content": [{"type": "text", "text": json.dumps({"error": f"Tool execution failed: {e}"}, ensure_ascii=False)}],
                    "isError": True,
                })

        return self._error_response(req_id, -32601, f"Method not found: {method}")

    MAX_CONTENT_LENGTH = 16 * 1024 * 1024

    @staticmethod
    def _read_next_message(stdin: TextIO) -> Tuple[Optional[str], bool]:
        """
        支持换行分隔 JSON-RPC (标准 MCP stdio) 与 Content-Length 帧头两种输入格式。
        Content-Length 按 UTF-8 字节长度读取（兼容二进制流与文本流），并拒绝 <=0 或超上限的长度。
        返回 (raw_json_str, is_eof)
        """
        binary = getattr(stdin, "buffer", None)
        if binary is None:
            try:
                is_binary = isinstance(stdin.read(0), (bytes, bytearray))
            except Exception:
                is_binary = False
            stream = stdin if is_binary else None
        else:
            stream = binary

        if stream is not None:
            return MCPStdioServer._read_next_message_binary(stream)
        return MCPStdioServer._read_next_message_text(stdin)

    @classmethod
    def _drain_headers_binary(cls, stream) -> bool:
        """丢弃 Content-Length 帧的剩余头部行，返回是否提前遇到 EOF"""
        while True:
            hdr = stream.readline()
            if hdr == b"":
                return True
            if hdr.strip() == b"":
                return False

    @classmethod
    def _read_next_message_binary(cls, stream) -> Tuple[Optional[str], bool]:
        while True:
            line_bytes = stream.readline()
            if line_bytes == b"":
                return None, True
            stripped = line_bytes.strip()
            if not stripped:
                continue

            if stripped.lower().startswith(b"content-length:"):
                try:
                    content_length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    if cls._drain_headers_binary(stream):
                        return None, True
                    continue
                if cls._drain_headers_binary(stream):
                    return None, True
                if content_length <= 0 or content_length > cls.MAX_CONTENT_LENGTH:
                    # 拒绝负数/零/超上限长度，避免 read(-1) 读到 EOF 或超大内存分配
                    return None, False
                body = stream.read(content_length)
                if not body:
                    return None, True
                return body.decode("utf-8", errors="replace"), False

            return stripped.decode("utf-8", errors="replace"), False

    @staticmethod
    def _drain_headers_text(stream: TextIO) -> bool:
        while True:
            hdr = stream.readline()
            if hdr == "":
                return True
            if hdr.strip() == "":
                return False

    @staticmethod
    def _read_exact_text_bytes(stream: TextIO, content_length: int) -> str:
        """在文本流上按 UTF-8 字节长度精确读取完整消息体"""
        chunks: List[str] = []
        total = 0
        while total < content_length:
            ch = stream.read(1)
            if ch == "":
                break
            chunks.append(ch)
            total += len(ch.encode("utf-8"))
        return "".join(chunks)

    @classmethod
    def _read_next_message_text(cls, stream: TextIO) -> Tuple[Optional[str], bool]:
        while True:
            line = stream.readline()
            if line == "":
                return None, True
            stripped = line.strip()
            if not stripped:
                continue

            if stripped.lower().startswith("content-length:"):
                try:
                    content_length = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    if cls._drain_headers_text(stream):
                        return None, True
                    continue
                if cls._drain_headers_text(stream):
                    return None, True
                if content_length <= 0 or content_length > cls.MAX_CONTENT_LENGTH:
                    return None, False
                body = cls._read_exact_text_bytes(stream, content_length)
                if body == "":
                    return None, True
                return body, False

            return stripped, False

    def serve(self, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        while True:
            raw_msg, is_eof = self._read_next_message(in_stream)
            if is_eof:
                break
            if not raw_msg:
                continue

            try:
                parsed = json.loads(raw_msg)
            except json.JSONDecodeError as e:
                err = self._error_response(None, -32700, f"Parse error: {e}")
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue

            resp = self.handle_message(parsed)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()


def main() -> None:
    """CLI entrypoint for `sea-otter-mcp`."""
    MCPStdioServer().serve()


if __name__ == "__main__":
    main()
