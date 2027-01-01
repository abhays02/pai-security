# Release 0.2 verification

Executed on the owner's existing Linux cloud computer, using Python 3.12.16
and Node.js 24.24.0, against the v0.1 source release with the v0.2 browser/UI
overlay. Only harmless synthetic fixtures were used, not actual malware or
user/device files.

## Results

- Python modules: 32 passing tests (Windows static scanner 12, Android archive
  metadata 7, agent-risk reviewer 13). No Python scanner changes in v0.2.
- Legacy quick-check JavaScript suite: passed all original checks (five
  reported scan/hash assertions and the CSP assertion), now evaluating the
  scanner separately from the DOM controller.
- New quick-check suite: eight synthetic scan cases, exact scanner-core
  SHA-256 parity with v0.1, hash correctness, CSP and static UI boundary checks
  passed.
- New controller regressions: ten checks passed for unavailable/rejected
  crypto, size cap before file read, read failure, serializing stale reads
  (success and failure) and pending hashes, report redaction and the warning
  about disclosing a file fingerprint, and actual controller image-report integration.
- Image metadata suite: 23 synthetic container fixtures passed, covering explicit generated and edited source claims, recognized editing software, unverified marker, unsupported/generic metadata, raw output exclusion, comment/quoted XMP negatives, malformed/truncated segments, compression skip, metadata cap, unsupported image hints and file cap.

## Reproduce on an existing cloud environment

Run from the extracted repository root with Python 3.10+ and an existing
current Node.js installation. No external Python or Node package is needed.

```sh
python3 -B -m unittest discover -v
node web/test_quick_check.cjs
node tests/web_quick_check.cjs
node tests/web_ui_controller.cjs
node tests/web_image_provenance.cjs
```

These tests ran on the owner's cloud computer only. No GitHub-hosted Actions,
new runner configuration, dependency installation or paid CI execution was
performed.

## Limitations and optional browser verification

The browser rendering and actual file-input, report-download, desktop/mobile
viewport and intro flows were **not** verified. The installed browser
automation library lacked its executable and the operating-system Chromium
launcher had no browser binary. The authorized cloud browser also could not
open the local file (file URL policy) or loopback site (connection refused).
The optional browser suite is supplied for a computer with an existing
working Playwright and Chromium installation:

```sh
python3 tests/web_quick_check_browser.py
```

If a Chromium executable is installed elsewhere, set
`PAI_CHROMIUM_EXECUTABLE` to that executable's path before running the command.
Do not install dependencies or change browser security settings just to run
these tests.

Native Windows and Android runtime, whole-device coverage, realtime process
monitoring, Play Protect/Defender integration, LLM inference, and phone-browser
rendering remain unverified. No finding means only that supported heuristic
signals were not observed; it is not a malware verdict. The Natasha feature
reference remains unidentified.

Image provenance inspection is limited to PNG tEXt and uncompressed iTXt,
restricted literal standard-prefix JPEG APP1 XMP recognition and PNG caBX marker presence.
Metadata/XML can be forged; no full namespace/structure validation, CRC, cryptographic
signature, decompression, EXIF, AI-model or pixel manipulation checks are performed.
The parser bounds are 16 MiB selected file, 128 structural chunks/segments and 64 KiB
metadata payload. Unsupported formats are selection hints only. Fixtures exercise container
metadata, not decoded images. No origin or edit verdict is established by missing evidence.

## Optional public report verifier

Three standalone Node tests passed on the same cloud environment:

```sh
cd verify
node --test test-verification-only.cjs
```

Only ephemeral generated test keys were used. The verifier accepts a separately trusted SPKI public key and fingerprint and distinguishes current nonce/time-window verification from archival signature integrity. No real signing key, deployed signing service, private detector rules, raw file upload or authenticity claim is included.
