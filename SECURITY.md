# Security Policy

## Supported Versions

Only the latest tagged release (`v0.1.x`) is supported with security updates.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities in `agvet`.
Report vulnerabilities privately via GitHub Security Advisories on `github.com/ossamartinaaron09-ui/agvet`.

Include:

- Affected version and operating system
- Minimal reproduction input or repository fixture
- Expected versus actual behavior

## Design Guarantees

- `agvet scan` and `agvet verify` perform read-only filesystem operations on the target path.
- `agvet lock` stores SHA-256 digests and declared environment variable keys only, never secret values.
- Reported evidence strings redact known credential token patterns.
