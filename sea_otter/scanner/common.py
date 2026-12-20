"""
扫描引擎公共工具 (Scanner Common Utilities)
提供基于 os.scandir 与工作窃取并发模型的高速路径体积 / 文件数统计。
"""

import os
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple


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
