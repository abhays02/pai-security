# PAI Security

Read-only defensive file inspection and AI-agent prompt-risk toolkit.

**Status:** experimental first release, not a full antivirus or a device
recovery solution. A finding is an indicator for review, not proof of malware
or hacking. No finding is not proof a device is clean.

## What it does
- Windows file inspection: local hashes and explainable static indicators.
- Android archive inspection: inspect user-selected APK/ZIP metadata safely.
- Agent-risk inspection: flag risky patterns in untrusted plaintext prompts.
  This is a rule-based reviewer, not an LLM or a malware classifier.

The toolkit does not upload, execute, extract, quarantine, or delete inspected
files. It does not root Android, bypass private application storage, install a
background service, monitor your network in real time, or change security
settings.

## Run
Requires Python 3.10 or later. No external Python dependencies.
Run from the extracted project directory:

```sh
python3 -m windows.scanner /path/to/selected-file-or-folder
python3 -m android.archive_scanner /path/to/selected-file.apk
python3 -m agent_guard.scanner /path/to/selected-text.txt
python3 -m unittest discover -v
```

Windows: use `py -3` instead of `python3` if that is your Python launcher.

For a zero-install quick-check interface, open `web/quick-check.html` in a local browser. It only checks one selected file, does not inspect archive members, and has no network connection. Android's ability to open a downloaded local HTML file varies.

See [release notes](docs/VERIFICATION.md) for actual tests and scope.

Use only files you own or are authorized to examine. Prefer a clean offline
analysis machine for suspicious files. Do not use a compromised computer for
password changes or install tools blindly to recover it. Keep built-in
protection enabled. For suspected infection, use Windows Defender and Google
Play Protect and seek qualified help if necessary.

## Roadmap
Native Windows and Android clients; consent-based telemetry; locally hosted
optional AI explanations isolated from command execution; calibrated detections
and reviewed threat intelligence. Device installation and field tests are
required before making protection claims.

See [design](docs/DESIGN.md) for boundaries and threat model.
