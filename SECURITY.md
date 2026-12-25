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
- Known limitations already documented in the README and
  `docs/AUDIT-2026-12-25.md` (round 1: no MFA/password reset/email
  verification — reset + MFA are round 2, in progress; per-process rate
  limiter without Redis; SQLite for local dev; registration reveals
  whether an email is already registered; account-lockout can be abused
  to keep a known account locked) are roadmap items, not undisclosed
  vulnerabilities — though concrete exploit paths beyond those
  limitations are welcome reports.

## Optional integrations (round 2)

SMTP (password reset), threat-intel providers, and AI assistant mode are
**off unless explicitly configured** with their env keys (see README).
When enabled:

- Their credentials (`SMTP_PASSWORD`, threat-intel/AI API keys) are
  high-value secrets: least-privilege keys, secret store, never in git,
  never returned by any API (status/health endpoints report only
  configured/enabled booleans).
- Threat-intel lookup sends the queried indicator to the provider, and
  AI mode sends the user's message to the provider. Both must stay
  explicit, documented, and honestly labelled (`mode` in assistant
  responses); rule-based fallback must not be presented as AI output.
- Password-reset tokens must be single-use, expiring, stored hashed, and
  reset must revoke existing sessions. MFA secrets/backup codes must be
  protected at rest (backup codes hashed), and MFA disable requires
  re-authentication.

Reports of secret leakage through status/health/error responses, or of
third-party data sending that bypasses these rules, are in scope.

## Dependency security

Dependabot watches pip, npm, and GitHub Actions weekly. CI runs
`pip-audit` and `npm audit --audit-level=high` in an advisory
(non-blocking) job until the baseline is triaged — findings appear in
the CI log and should be fixed via updates, not ignored. Please report
a vulnerable dependency privately as above if no fix is available yet.

## Deployment reminder

AegisNova is not production-hardened. Before exposing any instance publicly: use HTTPS, strong unique secrets via a secret store, PostgreSQL, Redis-backed rate limits for multi-worker setups, remove `BOOTSTRAP_ADMIN_EMAIL`, restrict `CORS_ORIGINS`/`ALLOWED_HOSTS`, and add monitoring, backups with tested restores, and dependency scanning. See `docs/DEPLOYMENT.md` for the full checklist.
