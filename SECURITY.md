# Security

## Threat model

SENTINEL assumes a local operator on a trusted workstation. The relevant threats are a malicious or unexpected file submitted for analysis, tampering with baselines or audit history, credential material leaking into a report, and a scanner parser being exercised by hostile input.

The platform is not a boundary against a hostile operator who controls the host, the database, and the HMAC keys. An attacker in that position can forge a checkpoint if they also have the key.

## Controls

- Argon2id password hashes, HTTP-only session cookies, CSRF on mutations, login rate limiting, and roles enforced in the API.
- Localhost binds for the API, PostgreSQL, and the UI dev server.
- Uploads are size-limited. Filenames containing a slash, a null, or `..` are rejected. Evidence bytes are stored under a random directory, not the original name.
- Secrets are redacted before findings, reports, logs, and AI prompts are stored. Correlation fingerprints are HMAC values, not the secret.
- Archives are inspected from the central directory. Entries that escape the archive, and archives over the file-count, size, or ratio limits, are rejected and not extracted.
- Submitted files are not executed. Static indicators are described as indicators.
- Sandbox preflight failure blocks untrusted analysis.
- Reports are escaped for HTML and authenticated with HMAC-SHA256.
- The audit chain and checkpoint are verified together.

## Credential handling

No production credential is hard-coded. The admin password and the HMAC keys come from the environment or from files created under `data/keys` on a development machine. Production startup refuses to invent missing keys. Detected credential patterns are not sent to an external service and are not used.

## Isolation limitations

The VM configuration is the isolation design. It has not been executed end to end on this workstation yet, because the `sentinel-analysis` VM has not been provisioned and isolated. Until `scripts/isolate-sandbox.ps1` records a clean snapshot and preflight returns pass, the UI shows the failed or untested controls and upload remains blocked.

Guest control is a host-initiated channel. It is not exposed to the guest as a listening management interface, but it is still a privileged host operation and is used only after preflight and only for a single JSON file.

## Static analysis is not a verdict

A YARA or ClamAV match is a signature hit. A string or AST match is a potential indicator. Correlation raises investigation priority. None of these prove that a file is malware, and the absence of a match does not prove that it is safe.

## Reporting a vulnerability

Report security issues privately to the project maintainer. Include the version, the affected control, and enough detail to reproduce it without including live credentials.
