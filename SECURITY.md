# Security Policy

## Supported versions

AegisNova is an academic MVP under active development. Security fixes are applied to the latest code on the default branch; older snapshots are not maintained.

| Version | Supported |
|---|---|
| Latest `main` | ✅ |
| Older commits/tags | ❌ |

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report privately using one of these channels:

1. **GitHub private vulnerability reporting** (preferred, if enabled): go to the repository's **Security** tab → **Report a vulnerability**.
2. If that is unavailable, contact the maintainer through the contact method listed on the repository owner's GitHub profile, with the subject line `AegisNova security report`.

<!-- TODO (maintainer): replace/add a dedicated security contact email here if you create one.
     Do not publish a personal email unless you intend it to be public. -->

Please include, where possible:

- A clear description of the issue and its impact
- Steps to reproduce (a minimal proof of concept is ideal)
- Affected component (backend API, frontend, analyzer, auth, etc.) and version/commit
- Any suggested fix

## What to expect

- We will acknowledge your report and investigate. As a small volunteer/academic project, response times may vary — please allow reasonable time before any public disclosure.
- We ask for coordinated disclosure: please don't publish details until a fix is available or we've agreed on a timeline.
- With your permission, we'll credit you in the changelog/release notes.

## Scope & safe-harbor expectations

- Only test against **your own local instance** of AegisNova. Do not test against deployments you don't own or have explicit written permission to test.
- The analyzers are intentionally passive (no URL fetching, no file execution, no port scanning). Reports that a heuristic result differs from another tool's verdict are generally **not** vulnerabilities — results are indicators, not guarantees.
- Known limitations already documented in the README (no MFA/password reset/email verification yet, per-process rate limiter, SQLite for local dev) are roadmap items, not undisclosed vulnerabilities — though concrete exploit paths beyond those limitations are welcome reports.

## Deployment reminder

AegisNova is not production-hardened. Before exposing any instance publicly: use HTTPS, strong unique secrets via a secret store, PostgreSQL, remove `BOOTSTRAP_ADMIN_EMAIL`, restrict `CORS_ORIGINS`, and add monitoring, backups, and dependency scanning.
