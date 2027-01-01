"""Offline, bounded archive metadata triage; no payload extraction or execution."""
import argparse
import json
import os
from pathlib import Path
import stat
import struct
import zipfile

NOTICE = 'Metadata triage only; not a malware verdict. An absence of findings does not establish safety.'
EXEC_SUFFIXES = {'.exe', '.dll', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar', '.sh', '.scr', '.com', '.apk', '.dex', '.so'}
ARCHIVE_SUFFIXES = {'.zip', '.apk', '.jar', '.apks', '.xapk', '.aab'}

class LimitError(Exception):
    pass


def _preflight(stream, size, max_entries, max_central_bytes):
    tail_size = min(size, 65535 + 22 + 20)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    pos = tail.rfind(b'PK\x05\x06')
    if pos < 0 or len(tail) - pos < 22:
        raise zipfile.BadZipFile('missing end record')
    _, disk, start_disk, on_disk, entries, cd_size, cd_offset, comment_len = struct.unpack_from('<4s4H2LH', tail, pos)
    if len(tail) - pos != 22 + comment_len:
        raise zipfile.BadZipFile('invalid end record')
    if disk or start_disk or on_disk != entries or entries == 65535 or cd_size == 0xffffffff or cd_offset == 0xffffffff or (pos >= 20 and tail[pos-20:pos-16] == b'PK\x06\x07'):
        raise LimitError('Multi-volume or ZIP64 metadata is outside this prototype scope.')
    if entries > max_entries or cd_size > max_central_bytes:
        raise LimitError('Archive central directory exceeds the inspection limit.')
    if cd_offset + cd_size > size:
        raise zipfile.BadZipFile('directory outside file')
    return entries


def _type_flag(name, apk=False):
    suffix = Path(name.replace('\\', '/')).suffix.lower()
    return suffix in EXEC_SUFFIXES and not (apk and suffix in {'.dex', '.so'})


def inspect_file(path, *, max_bytes=32*1024*1024, max_entries=2000, max_central_bytes=4*1024*1024):
    """Inspect one explicit path; result never exposes paths/member filenames."""
    path = Path(path)
    findings = []
    result = {'status': 'not_inspected', 'members': 0, 'findings': findings, 'notice': NOTICE}
    def add(code, rationale, member_index=None):
        entry = {'code': code, 'rationale': rationale}
        if member_index is not None:
            entry['member_index'] = member_index
        findings.append(entry)
    try:
        initial = path.lstat()
        if not stat.S_ISREG(initial.st_mode):
            add('unsupported_file', 'Select a regular file rather than a directory, device or link.')
            return result
        if initial.st_size > max_bytes:
            raise LimitError('Selected file exceeds the byte limit.')
        suffix = path.suffix.lower()
        if suffix not in ARCHIVE_SUFFIXES:
            result['status'] = 'metadata_only'
            if _type_flag(path.name):
                add('potentially_executable', 'File extension describes potentially executable code. Extension alone does not establish maliciousness.')
            return result
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, 'rb') as stream:
            current = os.fstat(stream.fileno())
            if not stat.S_ISREG(current.st_mode) or (current.st_dev, current.st_ino) != (initial.st_dev, initial.st_ino):
                add('unsupported_file', 'Selected file changed before inspection.')
                return result
            if current.st_size > max_bytes:
                raise LimitError('Selected file exceeds the byte limit.')
            expected = _preflight(stream, current.st_size, max_entries, max_central_bytes)
            with zipfile.ZipFile(stream) as archive:
                entries = archive.infolist()
                if len(entries) > max_entries:
                    raise LimitError('Archive member count exceeds inspection limit.')
                if len(entries) != expected:
                    raise zipfile.BadZipFile('member count mismatch')
                result['members'] = len(entries)
                seen = set()
                for i, item in enumerate(entries, 1):
                    member = item.orig_filename
                    normalized = member.replace('\\', '/')
                    components = normalized.split('/')
                    drive = len(normalized) >= 2 and normalized[1] == ':'
                    if normalized.startswith('/') or drive or '..' in components or any(ord(c) < 32 or ord(c) == 127 for c in member):
                        add('unsafe_path', 'Member path is absolute, traverses parent directories, or contains control characters; unsafe to extract blindly.', i)
                    if stat.S_ISLNK(item.external_attr >> 16):
                        add('symlink', 'Archive metadata marks this member as a symbolic link; unsafe to extract blindly.', i)
                    if normalized.casefold() in seen:
                        add('duplicate_name', 'Repeated case-insensitive member name can lead to ambiguous extraction.', i)
                    seen.add(normalized.casefold())
                    if not item.is_dir() and _type_flag(member, apk=suffix == '.apk'):
                        add('potentially_executable', 'Member extension describes potentially executable code; verify provenance before opening.', i)
                    if item.flag_bits & 1:
                        add('encrypted_member', 'Encrypted payload cannot be assessed by this metadata scanner.', i)
                result['status'] = 'inspected'
    except LimitError as exc:
        add('limit', str(exc))
    except (zipfile.BadZipFile, struct.error, UnicodeError, ValueError, NotImplementedError):
        add('invalid_archive', 'Archive metadata could not be parsed safely.')
    except OSError:
        add('unavailable', 'Selected file could not be accessed.')
    return result


def main():
    parser = argparse.ArgumentParser(description=NOTICE)
    parser.add_argument('path', help='Select one local APK, ZIP or file to inspect.')
    args = parser.parse_args()
    print(json.dumps(inspect_file(args.path), indent=2, ensure_ascii=True))

if __name__ == '__main__':
    main()
