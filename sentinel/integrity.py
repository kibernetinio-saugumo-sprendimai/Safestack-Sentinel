import errno
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from .safeio import atomic_write

MAX_BASELINE_BYTES = 1024 * 1024
MAX_BASELINE_ENTRIES = 10000
MAX_DIGEST_BYTES = 1024 * 1024 * 1024


def _open_regular_file(path: Path, max_bytes: int):
    if path.is_symlink():
        raise ValueError(f"refusing to hash symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing to hash symlink: {path}") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"refusing to hash non-regular file: {path}")
        if info.st_size > max_bytes:
            raise ValueError(f"refusing to hash file larger than {max_bytes} bytes: {path}")
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def digest(path: str, max_bytes: int = MAX_DIGEST_BYTES) -> str:
    target = Path(path)
    h = hashlib.sha256()
    total = 0
    with _open_regular_file(target, max_bytes) as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"refusing to hash file larger than {max_bytes} bytes: {target}")
            h.update(chunk)
    return h.hexdigest()


def create(paths, output: str) -> None:
    paths = list(paths)
    destination = Path(output).expanduser().resolve()
    for path in paths:
        source = Path(path)
        if source.resolve() == destination or (destination.exists() and source.samefile(destination)):
            raise ValueError("baseline output must not be one of the tracked files")
    data = {str(Path(p)): digest(p) for p in paths}
    _validate(data)
    atomic_write(output, (json.dumps(data, indent=2) + "\n").encode(), 0o600)


def _unique_object(pairs):
    data = {}
    for path, expected in pairs:
        if path in data:
            raise ValueError(f"duplicate baseline path: {path}")
        data[path] = expected
    return data


def _validate(data):
    if not isinstance(data, dict) or not data:
        raise ValueError("baseline must be a non-empty JSON object")
    if len(data) > MAX_BASELINE_ENTRIES:
        raise ValueError(f"baseline contains more than {MAX_BASELINE_ENTRIES} entries")
    for path, expected in data.items():
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("baseline paths must be non-empty strings without NUL bytes")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("baseline digests must be 64 lowercase hexadecimal characters")


def verify(baseline: str):
    baseline_path = Path(baseline)
    with _open_regular_file(baseline_path, MAX_BASELINE_BYTES) as stream:
        raw = stream.read(MAX_BASELINE_BYTES + 1)
    if len(raw) > MAX_BASELINE_BYTES:
        raise ValueError(f"refusing to hash file larger than {MAX_BASELINE_BYTES} bytes: {baseline_path}")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    _validate(data)
    results = []
    for path, expected in data.items():
        try:
            ok = digest(path) == expected
        except OSError:
            ok = False
        results.append((path, ok))
    return results
