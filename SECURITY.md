# Security Policy

## Supported Versions

Supabash is in active development (Beta). Security fixes target the latest code on `main`. There is no maintained backport branch or security-response service-level agreement; users of older releases should update once a fix is available.

## Reporting a Vulnerability

Do not publish vulnerability details, credentials, customer data, or a working exploit in a public issue.

When GitHub private vulnerability reporting is enabled, use **Security → Report a vulnerability** in this repository. If that option is unavailable, open an issue requesting a private contact channel **without disclosing the vulnerability**.

Include privately:

- A description of the issue and impact.
- Minimal steps to reproduce and the affected version/commit.
- Sanitized logs or screenshots that help verify the issue.
- Any scope assumptions needed to reproduce safely.

## Response expectations

Reports are handled on a best-effort basis. This project does not promise a fixed acknowledgment or resolution time, continuous monitoring, or 24/7 incident response.

For an accepted report, the maintainers aim to coordinate a fix and disclosure with the reporter. Do not use production customer systems to demonstrate an issue without their explicit authorization.

See [release scope and known limitations](docs/release-scope.md) before relying on Supabash in a security or compliance engagement.
