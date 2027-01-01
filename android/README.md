# Android file metadata triage

Run from the project directory with Python 3.10+; no additional packages are required:

```sh
python3 -m android.archive_scanner /path/to/selected-file.apk
python3 -m unittest discover -v -s android
```

The component is **not an Android antivirus app**. It is an optional offline scanner for an explicitly selected, authorized APK/ZIP/file exported or downloaded by the phone owner. It does not access the phone, scan installed apps, read private application data, request elevated Android privileges, execute or extract members, install software, contact any service, or upload any file. No app manifest parsing, signature or reputation validation, DEX/ELF analysis, recursive archive scanning, ML classification, or real-time protection is provided. Ordinary APK DEX and native library filenames are supported without labeling them suspicious by themselves. The output uses one-based member indices instead of printing personal archive filenames.

By default the scanner limits selected files to 32 MiB, the ZIP central-directory metadata to 4 MiB, and archive entries to 2,000. ZIP64, multi-volume, non-regular, malformed, unreadable, or oversized files may be reported as not inspected. Other files are evaluated only by their extension. Flags identify unsafe extraction paths, symlinks, duplicate names, executable extensions, or encrypted metadata. Findings are explainable and heuristic: legitimate archives may have flags, and unflagged archives may still be unsafe. Do not extract or install an unknown APK to investigate it.

On Android, use Google Play Protect in the Google Play Store for device-native app safety checks, where available. Keep the phone and apps up to date. For separate offline triage, the user may explicitly select a file they own or are authorized to examine using the system's file picker, then copy that file to the computer running this script. Never bypass Android's application sandbox to retrieve private app files. This prototype does not replace Play Protect or an established endpoint-security product.
