# Changelog

All notable changes to AegisNova will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Round 2 (in progress). Items are listed as they land; anything not yet
merged/verified is marked as such — see `docs/API.md` for the round-2
endpoint contract and its verification status.

### Added
- Documentation set: `docs/AUDIT-2026-12-25.md` (honest repo audit),
  `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/DEPLOYMENT.md`
  (production build, database, env, pre-launch checklist,
  backup/recovery).
- Dependabot configuration (`.github/dependabot.yml`): weekly pip
  (`/backend`), npm (`/frontend`), and GitHub Actions updates.
- CI: backend lint gate with ruff; dependency-audit job running
  `pip-audit` and `npm audit --audit-level=high`. The audit job is
  **advisory (non-blocking)** until the baseline is triaged — findings
  are printed in the CI log.
- Round-2 features (in progress in the working tree, documented in
  `docs/API.md`): password reset + email verification via SMTP, TOTP
  MFA with recovery codes, session listing/revoke-all, optional
  threat-intel status/lookup (VirusTotal/URLhaus/PhishTank),
  server-side report export (JSON/PDF), server-side learning progress,
  admin health endpoint, and honest assistant mode reporting
  (`mode="ai"` vs `mode="fallback"`).
- Open-source readiness documentation: expanded README, CONTRIBUTING, SECURITY policy, Code of Conduct, issue/PR templates, and CI workflow (frontend build + backend tests).

### Changed
- README upgraded: features, tech stack, architecture, installation,
  full env table (including round-2 AI/SMTP/threat-intel keys),
  screenshots placeholder (none in repo yet), API/security/limitations/
  roadmap/contribution sections. Fixed stale round-1 claims: MIT license
  is present, `SECRET_KEY` minimum is 32 chars, tests run with pytest.
- CONTRIBUTING/SECURITY updated for ruff, dependency audits, Dependabot,
  and round-2 integration risks (SMTP/AI/threat-intel secrets and
  third-party data sharing).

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
