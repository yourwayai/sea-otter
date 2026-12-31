"""
扫描引擎公共工具 (Scanner Common Utilities)
提供基于 os.scandir 与工作窃取并发模型的高速路径体积 / 文件数统计。
"""

import os
import re
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Set, Tuple

_PID_PREFIX_RE = re.compile(r"^\s*\d+\s+")
_APP_BUNDLE_RE = re.compile(r"(?:^|/)([^/\s][^/]*?)\.app(?:/|$|\s)")
_MACOS_EXE_RE = re.compile(r"/Contents/MacOS/(.+)$")
_SCRIPT_EXTS = (".py", ".sh", ".js", ".rb", ".pl", ".mjs", ".cjs")


def extract_process_identifiers(command_line: str) -> Set[str]:
    """提取进程命令行中可用于身份精确比对的标识集合（全部小写）。

    覆盖：.app bundle 名、/Contents/MacOS/<exe>、argv[0] basename，
    以及解释器/包装器启动的脚本或模块名（python3 foo.py、python3 -m pkg.mod、bash x.sh）。
    仅做完整标识相等比对，不做任意子串匹配，避免短名（jan/idea/lms/warp/zed/arc/dia/5ire/lark 等）误报。
    """
    if not command_line:
        return set()
    line = _PID_PREFIX_RE.sub("", command_line.strip(), count=1)
    ids: Set[str] = set()

    for m in _APP_BUNDLE_RE.finditer(line):
        stem = m.group(1).strip().lower()
        if stem:
            ids.add(stem)
    for m in _MACOS_EXE_RE.finditer(line):
        # 逐词累积生成可执行名前缀，支持带空格的可执行名（如 Code Helper / Jan Helper）；
        # 遇到以 - 开头的参数 token 即停止，避免把命令行参数误当可执行名。
        exe_rest = m.group(1).strip().lower()
        acc: List[str] = []
        for tok in exe_rest.split():
            if tok.startswith("-"):
                break
            acc.append(tok)
            ids.add(" ".join(acc))

    tokens = line.split()
    if not tokens:
        return ids

    base0 = os.path.basename(tokens[0].rstrip("/"))
    if base0:
        ids.add(base0.lower())

    # 解释器/包装器启动脚本：python3 script.py / python3 -m module / bash script.sh
    for i, tok in enumerate(tokens[1:], start=1):
        if tok == "-m" and i + 1 < len(tokens):
            mod = tokens[i + 1].strip().lower()
            if mod:
                ids.add(mod)
            continue
        if tok.startswith("-"):
            continue
        if tok.lower().endswith(_SCRIPT_EXTS):
            base = os.path.basename(tok.rstrip("/"))
            ids.add(base.lower())
            stem = os.path.splitext(base)[0]
            if stem:
                ids.add(stem.lower())
    return ids


def process_name_matches(process_name: str, command_line: str) -> bool:
    """判断进程名是否与给定命令行/comm 快照行对应的可执行身份精确匹配"""
    pname = (process_name or "").strip().lower()
    if not pname:
        return False
    return pname in extract_process_identifiers(command_line)


_BUNDLE_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sanitize_bundle_id_for_spotlight(bundle_id: str) -> Optional[str]:
    """校验 Bundle ID 字符集并转义 Spotlight 查询字面量；含非法字符（引号/反斜杠/空格等）时返回 None。"""
    if not bundle_id or not _BUNDLE_ID_SAFE_RE.match(bundle_id):
        return None
    return bundle_id.replace("\\", "\\\\").replace("'", "\\'")


def _scandir_subtree_size_and_count(
    root_dir: str,
    skip_dirs: Optional[Dict[str, Tuple[int, int]]] = None,
) -> Tuple[int, int]:
    """单线程 os.scandir 迭代统计子树体积与文件数（支持跳过已统计的子目录）"""
    if skip_dirs and root_dir in skip_dirs:
        return skip_dirs[root_dir]
    total_size = 0
    file_count = 0
    stack = [root_dir]
    while stack:
        current = stack.pop()
        if skip_dirs and current in skip_dirs:
            sz, cnt = skip_dirs[current]
            total_size += sz
            file_count += cnt
            continue
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if skip_dirs and entry.path in skip_dirs:
                                sz, cnt = skip_dirs[entry.path]
                                total_size += sz
                                file_count += cnt
                            else:
                                stack.append(entry.path)
                        else:
                            total_size += entry.stat(follow_symlinks=False).st_size
                            file_count += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return total_size, file_count


def compute_path_size_and_count(
    path: str,
    parallel: bool = True,
    known_subdir_stats: Optional[Dict[str, Tuple[int, int]]] = None,
) -> Tuple[int, int]:
    """基于工作窃取并发 os.scandir 的高速路径体积与文件数统计（符号链接仅计自身）"""
    if not os.path.lexists(path):
        return 0, 0
    if known_subdir_stats and path in known_subdir_stats:
        return known_subdir_stats[path]
    if os.path.islink(path) or os.path.isfile(path):
        try:
            return os.lstat(path).st_size, 1
        except OSError:
            return 0, 1

    # 展开根节点，若子目录较少或关闭并发则直接走单线程快速路径
    root_size = 0
    root_count = 0
    initial_dirs: List[str] = []
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if known_subdir_stats and entry.path in known_subdir_stats:
                            sz, cnt = known_subdir_stats[entry.path]
                            root_size += sz
                            root_count += cnt
                        else:
                            initial_dirs.append(entry.path)
                    else:
                        root_size += entry.stat(follow_symlinks=False).st_size
                        root_count += 1
                except OSError:
                    pass
    except OSError:
        return 0, 0

    if not initial_dirs:
        return root_size, root_count

    if not parallel:
        for sd in initial_dirs:
            sz, cnt = _scandir_subtree_size_and_count(sd, known_subdir_stats)
            root_size += sz
            root_count += cnt
        return root_size, root_count

    queue: deque = deque(initial_dirs)
    pending = len(initial_dirs)
    cond = threading.Condition()
    workers = min(8, max(4, (os.cpu_count() or 4)))

    def _worker() -> Tuple[int, int]:
        nonlocal pending
        local_size = 0
        local_count = 0
        while True:
            with cond:
                while not queue and pending > 0:
                    cond.wait()
                if not queue and pending == 0:
                    return local_size, local_count
                current = queue.popleft()

            # 沿首个子目录深度推进，同时将兄弟分支共享给空闲线程窃取
            while current is not None:
                if known_subdir_stats and current in known_subdir_stats:
                    sz, cnt = known_subdir_stats[current]
                    local_size += sz
                    local_count += cnt
                    current = None
                    continue

                subdirs: List[str] = []
                try:
                    with os.scandir(current) as it:
                        for entry in it:
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    if known_subdir_stats and entry.path in known_subdir_stats:
                                        sz, cnt = known_subdir_stats[entry.path]
                                        local_size += sz
                                        local_count += cnt
                                    else:
                                        subdirs.append(entry.path)
                                else:
                                    local_size += entry.stat(follow_symlinks=False).st_size
                                    local_count += 1
                            except OSError:
                                pass
                except OSError:
                    pass

                if subdirs:
                    if len(subdirs) > 1:
                        with cond:
                            queue.extend(subdirs[1:])
                            pending += len(subdirs) - 1
                            cond.notify_all()
                    current = subdirs[0]
                else:
                    current = None

            with cond:
                pending -= 1
                if pending == 0:
                    cond.notify_all()

    total_size = root_size
    file_count = root_count
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_worker) for _ in range(workers)]
        for fut in futures:
            sz, cnt = fut.result()
            total_size += sz
            file_count += cnt

    return total_size, file_count
