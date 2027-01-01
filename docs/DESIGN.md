# PAI Security: read-only first release

## Goal
A locally operated defensive toolkit for inspecting files exported from Windows and
Android, and reviewing untrusted text given to an AI agent, without sending data
outside the device or changing the inspected system.

## Scope
- Local file scanning: hashes and explainable static indicators; skips and
  inspection errors are explicit.
- APK/ZIP: bounded, metadata-only inspection; no unpacking or executing payloads.
- Agent prompt-risk review: bounded text analysis and explainable advisory
  findings; prompt text is never treated as a command.
- Each module emits machine-readable findings. Human review is required before
  any security response. This is not a replacement for Windows Defender,
  Google Play Protect or a professional incident-response workflow.

## Architecture and tradeoffs
A read-only, dependency-free Python CLI is the quickest auditable first release.
A native endpoint agent would enable live process and network telemetry, but
requires platform permissions, signing, installation, and device tests.
An external model or cloud file scanner would add privacy and trust concerns;
this release makes no API calls and does not claim LLM detection.

## Implementation plan
1. Build each scanner as a separately testable module with safe bounded input.
2. Verify using synthetic, non-sensitive fixtures, including malformed inputs.
3. Review shared limitations, run module and end-to-end CLI tests.
4. Package only source, tests and documentation. Never include user evidence,
   credentials, logs, system files or actual malicious samples.
5. Native Windows/Android acceptance, runtime telemetry and optional local-only
   model interpretation remain separate milestones. No automatic quarantine,
   persistence, network interception, root access or remote administration.
