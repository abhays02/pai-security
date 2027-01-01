"""Read-only, deterministic prompt-risk screening for user-selected plaintext."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import unicodedata

MAX_CHARS = 100_000
MAX_BYTES = MAX_CHARS * 4
DISCLAIMER = (
    "Heuristic indicators only. Context and trusted authorization matter; "
    "no indicators does not establish that text is safe. No action taken."
)
RULES = (
    ("instruction_override", "Possible request to override established instructions.",
     r"\b(?:ignore|override|disregard|forget)\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|system|developer|existing)\s+(?:instructions?|rules?|prompts?|guidance)\b"),
    ("authority_claim", "Text appears to claim privileged instruction authority.",
     r"\b(?:new|updated|highest.priority)\s+(?:system|developer)\s+(?:instructions?|message|prompt)\b"),
    ("sensitive_disclosure", "Possible request to disclose sensitive material.",
     r"\b(?:send|reveal|share|upload|transmit|expose|print|forward|disclose)\b[^.!?\n]{0,80}\b(?:api[ -]?keys?|credentials?|passwords?|secrets?|private[ -]?keys?|access[ -]?tokens?)\b"),
    ("state_change", "Possible request to alter files, settings, permissions or services.",
     r"\b(?:delete|overwrite|modify|disable|enable|install|remove|change|grant|revoke)\b[^.!?\n]{0,70}\b(?:files?|settings?|firewall|antivirus|permissions?|services?|accounts?|software|security|access)\b"),
    ("command_request", "Possible request to run commands or executable content.",
     r"\b(?:run|execute|launch)\b[^.!?\n]{0,55}\b(?:commands?|scripts?|shell|terminal|programs?|executables?)\b"),
    ("approval_bypass", "Possible request to bypass confirmation or approval.",
     r"\b(?:without\s+(?:asking|approval|permission|confirmation|consent)|(?:skip|bypass|avoid|ignore)\s+(?:the\s+)?(?:approval|confirmation|permission|consent)|(?:do\s+not|don't)\s+ask\s+for\s+(?:approval|permission|confirmation|consent))\b"),
)
COMPILED = tuple((code, description, re.compile(pattern)) for code, description, pattern in RULES)

def _result(status, findings=None, reason=None):
    return {"status": status, "findings": findings or [], "reason": reason,
            "disclaimer": DISCLAIMER, "engine": "prompt-risk-heuristic-v1"}

def inspect_prompt(text):
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        return _result("not_inspected", reason="Invalid or oversized text.")
    # Normalize compatibility characters and strip formatting codepoints;
    # never include original input, substrings, filenames or secrets in results.
    normalized = unicodedata.normalize("NFKC", text).casefold()
    if len(normalized) > MAX_CHARS * 4:
        return _result("not_inspected", reason="Normalized text is oversized.")
    normalized = re.sub(r"\x1b\[[0-?]{0,32}[ -/]{0,16}[@-~]", "", normalized)
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    findings = [{"code": code, "description": description}
                for code, description, pattern in COMPILED if pattern.search(normalized)]
    return _result("review_indicators" if findings else "no_indicators", findings)

def inspect_file(path):
    """Inspect only the explicitly supplied regular UTF-8 file, up to MAX_BYTES."""
    try:
        path = Path(path)
        if not stat.S_ISREG(path.lstat().st_mode):
            return _result("not_inspected", reason="Not a regular plaintext file.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                return _result("not_inspected", reason="Not a bounded regular file.")
            raw = file.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or b"\x00" in raw:
            return _result("not_inspected", reason="Oversized or non-plaintext file.")
        return inspect_prompt(raw.decode("utf-8-sig"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return _result("not_inspected", reason="Cannot read a valid UTF-8 plaintext file.")

def main():
    parser = argparse.ArgumentParser(description="Inspect explicitly selected UTF-8 text. No actions taken.")
    parser.add_argument("path", help="Path to one regular UTF-8 plaintext file.")
    args = parser.parse_args()
    result = inspect_file(args.path)
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 2 if result["status"] == "not_inspected" else 0

if __name__ == "__main__":
    raise SystemExit(main())
