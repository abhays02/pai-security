"""Local, read-only file triage; indicators are not malware verdicts."""

import argparse
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

CHUNK_SIZE = 64 * 1024
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".lnk"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".zip"}
EXPECTED = {".pdf": "pdf", ".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".gif": "gif", ".zip": "zip", ".exe": "mz", ".dll": "mz", ".sys": "mz", ".scr": "mz"}
REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 32 * 1024 * 1024
    max_entries: int = 1000
    max_seconds: float = 30
    max_depth: int = 32

    def __post_init__(self):
        if not (0 < self.max_file_bytes <= 256 * 1024 * 1024 and
                0 < self.max_entries <= 100_000 and
                0 < self.max_seconds <= 300 and
                0 < self.max_depth <= 100):
            raise ValueError("limits must be positive and within supported bounds")


def header_type(data):
    for magic, name in ((b"MZ", "mz"), (b"%PDF-", "pdf"), (b"\xff\xd8\xff", "jpeg"),
                        (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF87a", "gif"),
                        (b"GIF89a", "gif"), (b"PK\x03\x04", "zip"),
                        (b"PK\x05\x06", "zip"), (b"PK\x07\x08", "zip")):
        if data.startswith(magic):
            return name
    return "unknown"


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE_POINT)


def result(path, status, reason, **fields):
    return {"path": str(path), "status": status, "reason": reason, "sha256": None,
            "size_bytes": None, "header": None, "indicators": [], **fields}


def safe_input(path):
    """Reject lexical parent traversal and non-local/device stream syntax."""
    if ".." in path.parts:
        return False
    if os.name == "nt":
        raw = str(path)
        if raw.startswith(("\\\\", "//", "\\??\\")):
            return False
        if path.drive and not path.root:
            return False
        if any(":" in component for component in path.parts if component != path.anchor):
            return False
    return True


def checked_stat(path):
    # No link/reparse-point ancestor traversal. Races in parent directories
    # remain possible; use only trusted, local and stable directory trees.
    for ancestor in reversed(path.parents):
        if is_link(ancestor.lstat()):
            return None
    st = path.lstat()
    return None if is_link(st) else st


def read_regular(path, st, limits, deadline):
    if st.st_size > limits.max_file_bytes:
        return result(path, "skipped", "file_size_limit", size_bytes=st.st_size)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb", closefd=False) as f:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                return result(path, "skipped", "path_changed")
            digest = hashlib.sha256()
            count = 0
            prefix = b""
            while True:
                if time.monotonic() >= deadline:
                    return result(path, "skipped", "time_limit")
                remaining = limits.max_file_bytes - count
                # A single sentinel byte detects growth without hashing it.
                data = f.read(min(CHUNK_SIZE, remaining + 1))
                if not data:
                    break
                if len(data) > remaining:
                    return result(path, "skipped", "file_size_limit")
                if count == 0:
                    prefix = data[:16]
                count += len(data)
                digest.update(data)
            end = os.fstat(fd)
            if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (end.st_size, end.st_mtime_ns, end.st_ctime_ns) or end.st_size != count:
                return result(path, "skipped", "file_changed")
    finally:
        os.close(fd)
    kind = header_type(prefix)
    suffixes = [s.lower() for s in path.suffixes]
    ext = path.suffix.lower()
    indicators = []
    if len(suffixes) >= 2 and ext in EXECUTABLE_EXTENSIONS and suffixes[-2] in DOCUMENT_EXTENSIONS:
        indicators.append("double_extension")
    if ((ext in EXPECTED and kind != EXPECTED[ext]) or
            (kind == "mz" and ext in DOCUMENT_EXTENSIONS)):
        indicators.append("extension_header_mismatch")
    return result(path, "review" if indicators else "no_indicators",
                  "indicators_present" if indicators else "no_supported_indicators_found",
                  sha256=digest.hexdigest(), size_bytes=count, header=kind, indicators=indicators)


def scan(path, limits=None):
    """Scan a local user-selected path; never execute, modify, or transmit contents."""
    limits = limits or Limits()
    path = Path(path)
    deadline = time.monotonic() + limits.max_seconds
    report = {"schema_version": 1, "complete": True, "entries": [],
              "limitations": "No indicators is not proof of safety. Time limits are cooperative; use stable local files."}
    if not safe_input(path):
        report["entries"].append(result(path, "skipped", "unsupported_path"))
        report["complete"] = False
        return report
    path = path.absolute()
    visits = 0

    def stop():
        if visits >= limits.max_entries or time.monotonic() >= deadline:
            report["complete"] = False
            return True
        return False

    def visit(p, depth):
        nonlocal visits
        if stop():
            return
        if depth:
            visits += 1
        try:
            st = checked_stat(p)
            if not depth and (st is None or not stat.S_ISDIR(st.st_mode)):
                visits += 1
            if st is None:
                report["entries"].append(result(p, "skipped", "link_or_reparse_point"))
            elif stat.S_ISDIR(st.st_mode):
                if depth >= limits.max_depth:
                    report["entries"].append(result(p, "skipped", "depth_limit"))
                else:
                    # Lazy iteration avoids loading a huge directory into memory.
                    with os.scandir(p) as entries:
                        for entry in entries:
                            if stop():
                                break
                            visit(Path(entry.path), depth + 1)
            else:
                if stat.S_ISREG(st.st_mode):
                    report["entries"].append(read_regular(p, st, limits, deadline))
                else:
                    report["entries"].append(result(p, "skipped", "not_regular_file"))
        except OSError:
            report["entries"].append(result(p, "error", "unreadable_or_missing"))
    visit(path, 0)
    if any(e["status"] in ("skipped", "error") for e in report["entries"]):
        report["complete"] = False
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="local file or directory selected for triage")
    parser.add_argument("--max-file-bytes", type=int, default=32 * 1024 * 1024)
    parser.add_argument("--max-entries", type=int, default=1000)
    parser.add_argument("--max-seconds", type=float, default=30)
    parser.add_argument("--max-depth", type=int, default=32)
    args = parser.parse_args(argv)
    try:
        limits = Limits(args.max_file_bytes, args.max_entries, args.max_seconds, args.max_depth)
    except ValueError as exc:
        parser.error(str(exc))
    report = scan(args.path, limits)
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
