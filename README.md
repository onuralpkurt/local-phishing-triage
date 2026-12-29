# Local Phishing Triage

An offline `.eml` triage tool that inspects sender/header consistency, external URLs, risky attachment extensions, and display-name mismatches. Addresses are redacted in reports by default. It never fetches URLs or executes attachments.

## Requirements

Python 3.10 or newer; standard library only.

## Install

```sh
python -m pip install .
```

## Safety

This utility works locally and has no network or upload functionality. Review output before taking action. See [SECURITY.md](SECURITY.md).
