# PAI Security

Read-only defensive file inspection and AI-agent prompt-risk toolkit.

**Status:** experimental toolkit, not a full antivirus or a device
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

## Browser preview (v0.2)

Open `web/quick-check.html` in a current local browser. Select one file (16 MiB maximum), choose **Check file**, and review the supported indicators and SHA-256 hash when available. You can download the JSON report locally. The report does not include filenames or source text, but its SHA-256 fingerprint can identify the file. Share the report only with someone you trust.

The browser preview is a lightweight, responsive CSS/SVG interface with a short skippable entry animation, reduced-motion support and an original PAI mark. It has no framework, backend, upload, archive-member inspection, native antivirus engine or model inference. No supported indicators does not establish that a file is safe. Android's ability to open a downloaded local HTML file varies.

The original quick-check scanner is unchanged from v0.1; a separate bounded image-container metadata analyzer is included.

### Image provenance indicators

PNG and JPEG are supported for selected metadata fields. The report distinguishes literal AI-generated source claims, AI-edit/composite claims, recognized editing-tool metadata, and an unverified PNG provenance-container marker. Metadata labels do not establish authenticity, AI origin or editing. Generic XMP is not itself a flag. Unsupported image selection hints (e.g. GIF, WebP, HEIC) report origin unknown. No pixel-level, model-based, EXIF, compressed metadata, C2PA signature or complete structure validation is included. Only fixed descriptions are returned, never raw metadata, names, prompts or location. No network or additional installation. A dependency-free Node.js regression check uses synthetic files only:

```sh
node web/test_quick_check.cjs
node tests/web_quick_check.cjs
node tests/web_ui_controller.cjs
node tests/web_image_provenance.cjs
```

Optional browser tests can be run using an existing Playwright/Chromium setup:

```sh
python3 tests/web_quick_check_browser.py
```

See [release notes](docs/VERIFICATION.md) for actual tests and scope.

### Optional signed-report verification

The independent [offline report verifier](verify/README-VERIFICATION.md) verifies Ed25519 report integrity with an independently trusted public key and fingerprint. It does not perform signing, contain private detector rules or establish file authenticity. The private assessment service is separate and is not deployed; this utility requires a legitimately signed report and trusted public key. The local browser scanner does not contact it.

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
