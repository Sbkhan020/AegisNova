# Changelog

All notable changes to AegisNova will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Open-source readiness documentation: expanded README, CONTRIBUTING, SECURITY policy, Code of Conduct, issue/PR templates, and CI workflow (frontend build + backend tests).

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
