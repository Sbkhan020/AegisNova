# Changelog

All notable changes to AegisNova will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

This archive includes the completed round 3 source changes plus a client-side
refresh-token integration and documentation corrections prepared in this
finalization pass. No GitHub push or release has been performed.

### Added
- Analyzers/AI/threat-intel round 3: explainable `finding_details`
  (weight + category per finding) on every scan; URL normalisation,
  punycode/homograph (mixed-script + confusable skeleton), obfuscated-IP
  (`0x7f.1`, `2130706433`) and path/query signals; phishing anchor-text
  mismatch, defanged-link, sender-lookalike/freemail and
  SPF/DKIM/DMARC summary checks; file HTML/SVG phishing-page, filename
  bidi-spoofing, archive traversal/encrypted/nested and OOXML
  external-relationship checks; opt-in hash reputation
  (`check_reputation=true`, hash only, never the file). Nova AI:
  startup-validated HTTPS provider config, no-redirect calls,
  `AI_MAX_TOKENS`/`AI_MAX_INPUT_CHARS`/DB-backed per-user
  `AI_DAILY_REQUEST_LIMIT`, honest `fallback_reason`. Threat intel:
  fixed-host no-redirect lookups with `error_code`, `attribution`,
  `provider_timestamp` and richer VirusTotal/URLhaus/PhishTank parsing.
- Frontend unit tests (`frontend/src/lib.test.ts`, Node built-in runner,
  `npm test`) for the pure helpers extracted to `frontend/src/lib.ts`;
  CI frontend job now runs lint (strict tsc) + tests + build.
- Profile page (server account details + real activity counts), email
  verification UI (incl. resend and labelled development token), admin
  role/active actions with search + load-more, history search/risk
  filter + per-scan delete, clickable high-risk notifications, inline
  analyzer results, mobile "More" menu reaching every page (scanners,
  Nova, admin, profile), homepage feature list with working CTAs.
- `docs/INSTALL.md` step-by-step installation guide.

### Fixed
- Frontend API client now rotates the backend refresh token after an
  authenticated request receives 401, retries the original request once,
  shares concurrent refresh attempts, and clears the local session when
  refresh is rejected. Tokens remain memory-only; a full page reload still
  requires signing in again.
- README now accurately documents the active-tab refresh behaviour and the
  historical audit report is clearly labelled as a prior snapshot.
- MFA setup now reads the backend's `otpauth_url` field (the
  authenticator URI/copy button never appeared before).
- Registering with `REQUIRE_EMAIL_VERIFICATION=true` no longer drops
  the user into a broken signed-in shell with no token; unverified
  login routes to the verification screen.
- Dashboard "recent by type" counts (array values were normalised to
  NaN and dropped; the `phishing`/`email` alias double-counted).
- Notifications no longer pretend to have read/unread state; the badge
  counts recent high-risk alerts and each opens its report.
- Admin panel loading/error/retry states (previously stuck on
  "Loading…" after an error), structured health view, real DB counts.
- Settings: live MFA status sync, session issue/expiry times and the
  stateless-JWT note, sign-out-everywhere uses the revoke-all endpoint.
- Report page empty state instead of a blank screen; assistant prompt
  chips disabled while a reply is in flight.

### Changed
- Docs (README, API, ARCHITECTURE, SECURITY, DEPLOYMENT, CONTRIBUTING,
  PR template) updated for merged round 2 — no more "in progress"
  claims; screenshots remain an honest TODO (none in repo yet).

## Round 2 (merged)

### Added
- Password reset + email verification via SMTP, TOTP MFA with recovery
  codes, session listing/revoke-all, optional threat-intel
  status/lookup (VirusTotal/URLhaus/PhishTank), server-side report
  export (JSON/PDF), server-side learning progress, admin health
  endpoint, and honest assistant mode reporting (`mode="ai"` vs
  `mode="fallback"`).
- Documentation set: `docs/AUDIT-2026-12-25.md` (honest repo audit),
  `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/DEPLOYMENT.md`.
- Dependabot (weekly pip/npm/GitHub Actions) and CI dependency audits
  (`pip-audit`, `npm audit --audit-level=high`, advisory/non-blocking
  until the baseline is triaged); backend ruff lint gate.
- Open-source readiness: expanded README, CONTRIBUTING, SECURITY
  policy, Code of Conduct, issue/PR templates, CI workflow.

<!-- Maintainer: move items below into a dated release section when you tag a release,
     e.g. ## [1.0.0] - YYYY-MM-DD -->

## [1.0.0] - MVP

Initial functional MVP:

### Added
- React + TypeScript + Vite dashboard.
- FastAPI backend with SQLAlchemy ORM; SQLite by default, PostgreSQL via `DATABASE_URL`.
- Registration/login with Argon2 password hashing, signed JWT access tokens, and role-based access (`user` / `admin`), including one-time `BOOTSTRAP_ADMIN_EMAIL` admin promotion.
- Passive analyzers: URL risk heuristics (no fetching), phishing email text analysis, file metadata + SHA-256 hashing (streamed, never executed/saved), authorized network scope/CIDR validation with passive IP-range summary (no scanning).
- Scan history, JSON reports, dashboard statistics, admin user overview.
- Security headers, CORS allowlist, request-size limits, validation, and login/scan rate limits.
- Rule-based Nova explanations (no fake AI claims).
- Analyzer unit tests (`backend/tests/`).
