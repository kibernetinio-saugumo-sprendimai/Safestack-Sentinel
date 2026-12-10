import errno
import json
import os
import stat
from collections import deque
from pathlib import Path
from typing import List
from .safeio import append_no_follow

def append(report: dict, path: str) -> None:
    target = Path(path).expanduser()
    append_no_follow(str(target), (json.dumps(report, sort_keys=True) + "\n").encode(), 0o600)

def load(path: str, limit: int = 20) -> List[dict]:
    target = Path(path).expanduser()
    if limit <= 0:
        return []
    if target.is_symlink():
        raise ValueError(f"refusing to read symlink history file: {target}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        return []
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing to read symlink history file: {target}") from exc
        raise
    fd_owned = True
    rows = deque(maxlen=limit)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"history path is not a regular file: {target}")
        stream = os.fdopen(fd, "r", encoding="utf-8", errors="replace")
        fd_owned = False
        with stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    rows.append(item)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    return list(rows)
