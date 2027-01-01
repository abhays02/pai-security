# Release 0.1 verification

Tested on Linux cloud tooling with Python 3.12.16 and Node.js 24.24.0, using
only harmless synthetic fixtures, no user/device files.

- Python module test suite: 32 passing tests. Windows static scanner: 12;
  Android archive metadata: 7; agent risk: 13.
- Quick-check JavaScript logic: 5 passing assertions, including SHA-256,
  bounded input, harmless text, double-extension and instruction indicators.
- Windows and Android native runtime, whole-device coverage, realtime process
  monitoring, Play Protect/Defender integration, LLM model inference, and
  phone-browser rendering have **not** been verified.

Run: `python3 -B -m unittest discover -v` and
`node web/test_quick_check.cjs` (Node optional; needed only for JS tests).

No actual malware samples used. No finding means only that the supported
heuristic signals were not observed. Natasha feature reference still unknown.
