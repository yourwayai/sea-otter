"""
端侧大模型专项识别引擎 (AIModelScanner)
嗅探 .gguf / .safetensors / .onnx / .bin 等本地大模型权重及 Chrome Optimization Guide 端侧模型。
"""

import os
import json
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from sea_otter.safety import normalize_path


@dataclass
class AIModelInspectionResult:
    is_model_weight: bool = False
    model_name: Optional[str] = None
    model_format: Optional[str] = None
    total_weight_bytes: int = 0
    model_files_count: int = 0
    detected_files: List[str] = field(default_factory=list)

class AIModelScanner:
    """
    AI-Native 端侧大模型与权重文件专项识别引擎 (AIModelScanner)
    负责嗅探 .gguf, .safetensors, .onnx, .bin 等大模型权重及端侧模型目录。
    """
    # 明确支持的大模型权重文件扩展名
    KNOWN_MODEL_EXTENSIONS = {
        ".gguf": "GGUF",
        ".safetensors": "SafeTensors",
        ".onnx": "ONNX",
        ".bin": "Binary Weights",
        ".pt": "PyTorch Checkpoint",
        ".pth": "PyTorch Checkpoint",
        ".tflite": "TensorFlow Lite",
        ".mlmodel": "CoreML",
        ".mlpackage": "CoreML Package",
    }

    # 已知典型权重文件名模式
    KNOWN_MODEL_FILENAMES = {
        "weights.bin",
        "model.bin",
        "pytorch_model.bin",
        "consolidated.00.pth",
    }

    # 已知非模型文件扩展名，跳过 GGUF Magic Bytes 文件打开探测以大幅降低 I/O
    NON_MODEL_EXTENSIONS = {
        ".json", ".js", ".ts", ".jsx", ".tsx", ".map", ".css", ".scss", ".html", ".htm",
        ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
        ".otf", ".eot", ".txt", ".md", ".rst", ".log", ".sqlite", ".sqlite3", ".db", ".vscdb",
        ".plist", ".xml", ".yaml", ".yml", ".toml", ".ini", ".conf", ".pak", ".dat", ".ldb",
        ".pyc", ".pyo", ".py", ".so", ".dylib", ".dll", ".exe", ".node", ".asar", ".zip",
        ".gz", ".tar", ".7z", ".pdf", ".lock", ".sh", ".zsh", ".fish", ".bash", ".wasm",
    }

    AI_MODEL_SKIP_DIRS = {
        ".git", "node_modules", "site-packages", "__pycache__", "dist-packages",
        "cache", "code cache", "gpucache", "dawngraphitecache", "dawnwebgpucache",
        "crashpad", "extensions", "logs",
    }

    @classmethod
    def is_model_file(cls, filepath: str, size_hint: Optional[int] = None) -> Tuple[bool, Optional[str]]:
        """判定单个文件是否为大模型权重文件 (通过扩展名、文件名或 Magic Bytes)"""
        basename = os.path.basename(filepath)
        lower_name = basename.lower()
        _, ext = os.path.splitext(lower_name)

        # 0. 明确非模型扩展名快速跳过，避免对大量源码/配置文件做 open() 嗅探
        if ext in cls.NON_MODEL_EXTENSIONS:
            return False, None

        # 1. 明确扩展名命中
        if ext in [".gguf", ".safetensors", ".onnx", ".tflite", ".mlmodel"]:
            return True, cls.KNOWN_MODEL_EXTENSIONS[ext]

        if ext == ".pt":
            return True, cls.KNOWN_MODEL_EXTENSIONS[ext]

        if ext == ".pth":
            # 排除 Python site-packages 中的 .pth 路径配置文件 (通常极小且为纯文本)
            if size_hint is None and not os.path.isfile(filepath):
                return False, None
            try:
                with open(filepath, "rb") as f:
                    magic = f.read(4)
                # PyTorch .pth 通常是 zip (b"PK\x03\x04") 或 pickle (b"\x80")
                if magic.startswith(b"PK") or magic.startswith(b"\x80"):
                    return True, cls.KNOWN_MODEL_EXTENSIONS[ext]
            except OSError:
                pass
            return False, None

        # 2. .bin 权重文件识别
        if lower_name in cls.KNOWN_MODEL_FILENAMES or lower_name.startswith("pytorch_model"):
            return True, "Binary Weights"

        if ext == ".bin":
            try:
                # 超过 10MB 的 .bin 文件或文件名包含 model/weight
                size = size_hint if size_hint is not None else os.path.getsize(filepath)
                if size >= 10 * 1024 * 1024 or "model" in lower_name or "weight" in lower_name:
                    return True, "Binary Weights"
            except OSError:
                pass

        # 仅对无扩展名大文件/blobs 或模型相关扩展名执行 GGUF Magic Header 嗅探，避免对数万源码/运行时小文件做 open()
        if ext not in ("", ".tmp", ".bin", ".model", ".weights") and not ext.startswith(".gg"):
            return False, None

        # 3. GGUF Magic Header 嗅探 (前 4 字节为 b"GGUF")
        try:
            fsize = size_hint if size_hint is not None else (os.path.getsize(filepath) if os.path.isfile(filepath) else 0)
            if fsize < 4:
                return False, None
            if ext == "" and fsize < 1024 * 1024 and "blobs" not in filepath.lower():
                return False, None
            with open(filepath, "rb") as f:
                header = f.read(4)
                if header == b"GGUF":
                    return True, "GGUF"
        except (OSError, PermissionError):
            pass

        return False, None

    @classmethod
    def _inspect_chrome_optguide(cls, dirpath: str) -> Optional[Tuple[str, str]]:
        """检测 Chrome Optimization Guide 端侧 Gemini Nano 模型"""
        if "optguideondevicemodel" in dirpath.lower():
            # 基于 os.scandir 浅层查找子目录中的 manifest.json
            try:
                stack = [dirpath]
                while stack:
                    current = stack.pop()
                    with os.scandir(current) as it:
                        for entry in it:
                            if entry.is_file(follow_symlinks=False) and entry.name == "manifest.json":
                                with open(entry.path, "r", encoding="utf-8") as f:
                                    data = json.load(f)
                                    spec_name = data.get("BaseModelSpec", {}).get("name")
                                    if spec_name:
                                        return f"Gemini Nano ({spec_name})", "Chrome On-Device Weights (.bin)"
                                    if "name" in data:
                                        return f"Gemini Nano ({data['name']})", "Chrome On-Device Weights (.bin)"
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
            except Exception:
                pass
            return "Gemini Nano", "Chrome On-Device Weights (.bin)"
        return None

    @classmethod
    def inspect_path(cls, path: str, max_files: int = 5000) -> AIModelInspectionResult:
        """
        全量探测指定路径自身或其内部是否包含大模型权重资产
        """
        normalized = normalize_path(path)
        if not os.path.exists(normalized):
            return AIModelInspectionResult()

        # 1. 目标本身为单文件
        if os.path.isfile(normalized) or os.path.islink(normalized):
            is_model, fmt = cls.is_model_file(normalized)
            if is_model:
                try:
                    fsize = os.path.getsize(normalized)
                except OSError:
                    fsize = 0
                model_name = os.path.splitext(os.path.basename(normalized))[0]
                return AIModelInspectionResult(
                    is_model_weight=True,
                    model_name=model_name,
                    model_format=fmt or "AI Model",
                    total_weight_bytes=fsize,
                    model_files_count=1,
                    detected_files=[normalized]
                )
            return AIModelInspectionResult()

        # 2. 目标为目录
        # 优先检测 Chrome Gemini Nano 特征
        chrome_info = cls._inspect_chrome_optguide(normalized)
        model_name = chrome_info[0] if chrome_info else None
        model_format = chrome_info[1] if chrome_info else None

        # 针对 Ollama 目录特定标记
        if ".ollama" in normalized and "models" in normalized:
            if not model_name:
                model_name = "Ollama Local LLM Library"
            if not model_format:
                model_format = "GGUF Blobs"

        # 针对 5ire / BGE-M3 目录特定标记
        if "5ire" in normalized and "transformers-models" in normalized:
            if not model_name:
                model_name = "BGE-M3 Embedding Model"
            if not model_format:
                model_format = "ONNX"

        # 针对 Cherry Studio 本地向量嵌入库与知识库
        if ("cherrystudio" in normalized.lower() or "cherry studio" in normalized.lower()):
            if "indexeddb" in normalized.lower():
                if not model_name:
                    model_name = "Vector Embeddings (IndexedDB)"
                if not model_format:
                    model_format = "IndexedDB Blob & LevelDB"
            elif "knowledgebase" in normalized.lower():
                if not model_name:
                    model_name = "KnowledgeBase Documents"
                if not model_format:
                    model_format = "Vector Knowledge Base"

        detected_files = []
        total_weight_bytes = 0
        formats_seen = set()
        scanned_count = 0

        stack = [normalized]
        try:
            while stack and scanned_count < max_files:
                current = stack.pop()
                try:
                    with os.scandir(current) as it:
                        for entry in it:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                d_low = entry.name.lower()
                                if (
                                    d_low in cls.AI_MODEL_SKIP_DIRS
                                    or "venv" in d_low
                                    or d_low.startswith(".env")
                                ):
                                    continue
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                scanned_count += 1
                                if scanned_count > max_files:
                                    break
                                try:
                                    fsize = entry.stat(follow_symlinks=False).st_size
                                except OSError:
                                    fsize = 0
                                is_model, fmt = cls.is_model_file(entry.path, size_hint=fsize)
                                if is_model:
                                    detected_files.append(entry.path)
                                    total_weight_bytes += fsize
                                    if fmt:
                                        formats_seen.add(fmt)
                except OSError:
                    continue
        except OSError:
            pass

        if detected_files:
            if not model_format and formats_seen:
                model_format = ", ".join(sorted(formats_seen))
            if not model_name:
                if len(detected_files) == 1:
                    model_name = os.path.splitext(os.path.basename(detected_files[0]))[0]
                else:
                    model_name = os.path.basename(normalized)

            return AIModelInspectionResult(
                is_model_weight=True,
                model_name=model_name,
                model_format=model_format or "AI Model",
                total_weight_bytes=total_weight_bytes,
                model_files_count=len(detected_files),
                detected_files=detected_files
            )

        # 如果目录命中了特定模型/向量库特征
        if model_name:
            return AIModelInspectionResult(
                is_model_weight=True,
                model_name=model_name,
                model_format=model_format or "Vector Embeddings",
                total_weight_bytes=total_weight_bytes,
                model_files_count=len(detected_files) or 1,
                detected_files=detected_files or [normalized]
            )

        return AIModelInspectionResult()
