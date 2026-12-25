# AegisNova — Cyber Defense Platform

A lightweight, locally runnable full-stack cybersecurity awareness and
defensive analysis platform. AegisNova helps you check suspicious URLs,
phishing-style email text, file metadata, and authorized network scope —
using safe, passive, heuristic analysis.

> **Status:** Functional academic MVP (rounds 1–2 merged; round 3
> frontend/CI/docs polish in the working tree). It is **not** a certified or
> production-hardened security product, and results are heuristic
> indicators — not a guarantee that a resource is safe or malicious.
> An honest assessment of the codebase is in
> [docs/AUDIT-2026-12-25.md](docs/AUDIT-2026-12-25.md).

## Features

**Analyzers (passive/offline by design)**

- **URL risk heuristics** — analyses the URL string only; it does **not**
  visit or fetch submitted URLs (SSRF-safe by design). Credentials,
  fragments, and sensitive query values are redacted before storage.
- **Phishing email text analysis** — flags common phishing indicators in
  pasted text (including Roman Urdu lures), structurally analyses
  embedded links, and can parse pasted headers (`Authentication-Results`
  is reported as-is; DKIM/SPF/DMARC are not cryptographically verified).
- **File metadata + SHA-256 hashing** — magic-byte type detection,
  extension/content mismatch, double extensions, PDF JavaScript markers,
  archive listing (never extracted), entropy. Files are processed in
  memory, never executed, saved, or uploaded to third parties.
- **Authorized network scope validation** — validates CIDR/scope and
  gives a passive IP-range summary; **no port scanning or host probing**.

**Platform**

- **Accounts & roles** — registration/login, Argon2id password hashing,
  signed JWT access tokens (30 min default), role-based access
  (`user` / `admin`), login lockout, and session revocation on logout /
  admin disable / role change.
- **Dashboard, scan history, reports** — per-user statistics from the
  database (by risk, by type, 14-day trend, average score), owner-scoped
  searchable history, server-side JSON/PDF report download, per-scan delete.
- **Learning Center** — 4 static lessons (phishing, URL safety,
  passwords & MFA, file safety) with quizzes; completion syncs to your
  account server-side (browser cache as fallback).
- **Nova Assistant** — replies labelled honestly: `mode="ai"` with the
  provider name only when a configured AI provider actually answers,
  otherwise `mode="fallback"` rule-based. No fake AI claims.
- **Admin panel** — user/scan overview, role and active-account
  management with last-admin/self-demotion guards, audit logging.
- **Hardening basics** — security headers (CSP, HSTS in production),
  CORS allowlist, trusted-host checks, request-size limits, strict input
  validation, per-IP rate limits (Redis-backed when configured),
  production config guards that refuse unsafe settings at startup.

**Account security & integrations (round 2, merged — contract in
[docs/API.md](docs/API.md))**

Password reset and email verification via SMTP, TOTP MFA with recovery
codes, session listing/revoke-all, optional threat-intel status/lookup
(off without provider keys; the only feature that sends an indicator to
a third party, and only on explicit lookup), server-side report export
(JSON/PDF), server-side learning progress, admin health endpoint, and
the honest assistant mode labelling above. Each optional integration
stays off until configured (see Configuration).

## Screenshots

<!-- TODO (maintainer): add real screenshots here, e.g. docs/screenshots/dashboard.png
     Do not add stock/mock images presented as the real UI. -->
_Screenshots coming soon — add real captures of the dashboard, URL analyzer, and report view under `docs/screenshots/` and link them here. No screenshots exist in the repo yet._

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React 18, TypeScript, Vite 5, lucide-react |
| Backend | Python 3.10+, FastAPI, Uvicorn, Pydantic v2 |
| Database | SQLAlchemy 2 — SQLite (dev default), PostgreSQL via `DATABASE_URL` (required in production) |
| Auth | Argon2id (`pwdlib`), PyJWT (HS256) |
| Rate limiting | slowapi — in-memory (dev) or Redis via `REDIS_URL` |
| Tests / CI | pytest (backend), frontend unit tests (Node test runner) + strict `tsc` lint + Vite build, ruff lint, pip-audit + npm audit (advisory), Dependabot |

## Architecture

```
┌─────────────────────────┐        HTTPS / JSON        ┌─────────────────────────┐
│  Frontend               │  ───────────────────────▶  │  Backend                │
│  React + TypeScript     │  Bearer JWT                │  FastAPI (Python)       │
│  Vite dev server :5173  │  ◀───────────────────────  │  Uvicorn :8000          │
└─────────────────────────┘                            └───────────┬─────────────┘
                                                                   │ SQLAlchemy ORM
                                                       ┌───────────▼─────────────┐
                                                       │  SQLite (default)       │
                                                       │  or PostgreSQL via      │
                                                       │  DATABASE_URL           │
                                                       └─────────────────────────┘
        Optional (only if configured): SMTP · threat-intel · AI APIs · Redis
```

- **Frontend** (`frontend/`): React + TypeScript + Vite SPA (brand
  `#05080F` / `#00FF88`, responsive with a mobile nav). Access and rotating
  refresh tokens are held in browser memory (not `localStorage`); expired
  access tokens are refreshed automatically during the active tab session.
  A full page reload intentionally requires signing in again. Pure helpers
  live in `frontend/src/lib.ts` with unit tests in `frontend/src/lib.test.ts`.
- **Backend** (`backend/app/`): FastAPI API — auth, models, schemas,
  passive analyzers (`analyzers.py`), rule-based assistant
  (`assistant.py`).
- **Database**: SQLite by default for easy local setup; PostgreSQL
  required in production.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/API.md](docs/API.md) · [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) ·
[docs/FINALIZATION-2026-12-25.md](docs/FINALIZATION-2026-12-25.md)

## Requirements

- Python 3.10+
- Node.js 20+
- Windows, Linux, or macOS

## Installation & running locally

### Backend

```bash
cd backend
python -m venv .venv
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
# Linux/macOS:          source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # Windows: Copy-Item .env.example .env
# Edit .env: set SECRET_KEY to a long random value, e.g.
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
uvicorn app.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>. Interactive API docs:
<http://127.0.0.1:8000/docs> (development only).

To point the frontend at a different API origin, set `VITE_API_URL`
before `npm run dev` / `npm run build` (default
`http://127.0.0.1:8000`); it is baked in at build time.

### First admin account

1. Register normally in the app.
2. Stop the backend.
3. In `backend/.env`, set `BOOTSTRAP_ADMIN_EMAIL` to the exact email you
   registered with.
4. Start the backend again — that account is promoted to `admin` at
   startup (only if no admin exists yet).
5. Remove `BOOTSTRAP_ADMIN_EMAIL` from `.env` and restart. **Never leave
   bootstrap enabled on a public deployment.**

## Configuration

Backend settings are read from `backend/.env` (see
`backend/app/config.py` and `backend/.env.example`). Never commit real
secrets; use placeholders in examples only.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | _(required, ≥32 chars)_ | Signing secret for JWTs. Long random value; placeholder/weak values are rejected in production. |
| `DATABASE_URL` | `sqlite:///./aegisnova.db` | SQLAlchemy URL. PostgreSQL example: `postgresql+psycopg://user:pass@host:5432/aegisnova`. SQLite is rejected in production. |
| `ENVIRONMENT` | `development` | `development` or `production` (anything else fails startup). Production enables HSTS/trusted-host and disables API docs. |
| `CORS_ORIGINS` | `http://localhost:5173` | Comma-separated allowlist of frontend origins. Wildcard rejected in production. |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated hostnames the API is served on (production trusted-host check). |
| `ACCESS_TOKEN_MINUTES` | `30` | JWT access-token lifetime in minutes (1–1440). |
| `MAX_UPLOAD_BYTES` | `5242880` (5 MiB) | Maximum accepted upload size for file analysis. |
| `BOOTSTRAP_ADMIN_EMAIL` | _(empty)_ | One-time admin promotion at startup (see above). Remove after use. |
| `REDIS_URL` | _(empty = in-memory)_ | Shared rate-limit storage, e.g. `redis://localhost:6379/0`. Required for multi-worker deployments. |
| `RATE_LIMIT_ENABLED` | `true` | Enables per-IP rate limits. Keep enabled outside tests. |
| `APP_NAME` | `AegisNova` | Application name. |

**Optional integrations** (each feature stays off
until configured). Names below match `backend/app/config.py` (and
`backend/.env.example`, except `AI_TIMEOUT_SECONDS`):

| Variable | Default | Description |
|---|---|---|
| `APP_BASE_URL` | `http://localhost:5173` | Public frontend base URL used to build links in outgoing email. |
| `SMTP_HOST` / `SMTP_PORT` | _(empty)_ / `587` | Mail server for password-reset / verification email. Port 465 = implicit TLS, otherwise STARTTLS. No host = no mail sent (development responses carry a dev-only token instead). |
| `SMTP_USER` / `SMTP_PASSWORD` | _(empty)_ | SMTP credentials. Secret — never commit. |
| `SMTP_FROM` | _(empty)_ | From address for outgoing email. |
| `REQUIRE_EMAIL_VERIFICATION` | `false` | When `true`, unverified accounts cannot log in. Leave off unless SMTP works. |
| `VIRUSTOTAL_API_KEY` | _(empty = provider unavailable)_ | VirusTotal threat-intel key. Secret. Lookups send the indicator to the provider. |
| `URLHAUS_AUTH_KEY` | _(empty = provider unavailable)_ | URLhaus threat-intel auth key. Secret. |
| `PHISHTANK_API_KEY` | _(empty = provider unavailable)_ | PhishTank threat-intel key. Secret. |
| `AI_PROVIDER` | _(empty)_ | Assistant AI provider label (OpenAI-compatible API). |
| `AI_API_KEY` | _(empty = rule-based fallback)_ | AI provider API key. Secret. In AI mode the user's message/history are sent to the provider; responses are labelled `mode="ai"`, otherwise `mode="fallback"`. |
| `AI_MODEL` | `gpt-4o-mini` | AI model name. |
| `AI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible endpoint base URL. Must be HTTPS (plain HTTP only for a loopback model server); validated at startup. |
| `AI_TIMEOUT_SECONDS` | `15` | AI request timeout (1–60s); on failure the rule-based fallback answers. |
| `AI_MAX_TOKENS` | `600` | Max provider reply tokens per assistant call. |
| `AI_DAILY_REQUEST_LIMIT` | `50` | Per-user provider attempts per UTC day (DB-backed; `0` disables provider calls, fallback answers). |
| `AI_MAX_INPUT_CHARS` | `6000` | Max message+history characters sent to the provider (oldest history dropped first). |
| `THREAT_INTEL_TIMEOUT_SECONDS` | `8` | Threat-intel provider request timeout (1–30s). |

Frontend: `VITE_API_URL` (build-time, default `http://127.0.0.1:8000`).

## API documentation

Full reference: [docs/API.md](docs/API.md). Step-by-step setup:
[docs/INSTALL.md](docs/INSTALL.md).

FastAPI also generates interactive OpenAPI docs in development:

- **Swagger UI:** <http://127.0.0.1:8000/docs>
- **ReDoc:** <http://127.0.0.1:8000/redoc>
- **OpenAPI schema:** <http://127.0.0.1:8000/openapi.json>

Use the Swagger UI "Authorize" button with a JWT from the login endpoint
to try authenticated endpoints. Docs endpoints are disabled in
production.

## Running tests & checks

```bash
# Backend tests + lint
cd backend
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest tests -q
ruff check --select E9,F app tests   # pip install ruff (CI lint scope)

# Frontend lint (strict tsc) + unit tests + production build
cd frontend
npm ci
npm run lint
npm test
npm run build
```

CI (`.github/workflows/ci.yml`) runs backend lint + tests, frontend
lint + unit tests + build, and dependency audits (`pip-audit`, `npm audit --audit-level=high`).
The audit job is currently **advisory (non-blocking)** — findings are
printed in the CI log and must be reviewed; it is not yet a passing
security gate. Dependabot proposes weekly pip/npm/GitHub-Actions updates.

## Security

- Analyzers are deliberately safe and passive: no outbound requests to
  submitted URLs, no file execution, no host/port probing. **Do not scan
  systems without explicit written authorization.** Threat-intel
  lookup is the single, explicit exception (indicator sent to the
  configured provider only when the user runs a lookup).
- Before any public deployment you still need: HTTPS reverse proxy, a
  managed secret store, PostgreSQL, Redis-backed rate limits,
  centralized logs, backups with tested restores, monitoring, and a
  reviewed deployment configuration — see
  [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- Known limitations are listed below and in
  [docs/AUDIT-2026-12-25.md](docs/AUDIT-2026-12-25.md). Heuristic scores
  are indicators, not verdicts; a LOW score does not mean "safe".
- Found a vulnerability? Please follow [SECURITY.md](SECURITY.md) — do
  not open a public issue for security reports.

## Limitations (honest list)

- Academic MVP; not certified, not penetration-tested, no load testing,
  no uptime/support guarantees.
- Refresh tokens exist in the API (rotation + reuse detection, hashed at
  rest) but the web UI does not use them yet: access tokens are held in
  browser memory and a page refresh still logs the UI out. No external
  identity providers.
  Password reset / email verification need SMTP configured (development
  returns a dev-only token instead); without SMTP there is no mail.
- Assistant is rule-based fallback unless an AI provider is configured
  and actually answers; fallback replies are labelled as such.
- Alembic migrations live in `backend/alembic/` (`alembic upgrade head`,
  idempotent baseline for pre-Alembic installs); `ensure_schema()` remains
  an additive startup safety net, not a substitute for reviewed revisions.
- Python dependencies are version ranges without a lockfile; installs
  are not fully reproducible.
- In-memory rate limiting is per-process without `REDIS_URL`; SQLite is
  for local development only.
- Frontend tests cover pure helpers (`src/lib.ts`) only — no component
  or E2E tests yet; lint is strict TypeScript (no ESLint config yet).
  The UI is still one large component file without routing/deep links,
  and profile name/email editing is not offered by the API.
- No account deletion/data-export or privacy/retention policy built in;
  scan subjects/findings are stored until deleted per-scan.
- Screenshots/demo: none in the repo yet (placeholder above).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
and our [Code of Conduct](CODE_OF_CONDUCT.md) first. Good first steps:
run the app locally, run the tests, then pick an open issue or open one
to discuss your idea before large changes. Defensive-only and
no-fake-claims rules apply (see CONTRIBUTING).

## Roadmap

Planned / under consideration (no dates promised; not started unless
noted):

- [x] Round 2: password reset + email verification (SMTP), TOTP MFA,
      threat-intel status/lookup, report JSON/PDF export, server-side
      learning progress, admin health, honest assistant mode
- [x] Refresh-token rotation (API; web UI wiring still pending)
- [x] Database migrations (Alembic baseline)
- [ ] Python dependency lockfile
- [ ] Split backend routes into routers; split `App.tsx` into components
      with routing; component/E2E tests + ESLint
- [ ] More analyzer rules with unit-test coverage for each rule
- [ ] Screenshots and a short demo walkthrough in this README
- [ ] Accessibility and internationalization improvements
- [ ] Account deletion / data export and a privacy policy

## License

MIT — see [LICENSE](LICENSE).
