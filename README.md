# AegisNova — Cyber Defense Platform

A lightweight, locally runnable full-stack cybersecurity awareness and defensive analysis platform. AegisNova helps you check suspicious URLs, phishing-style email text, file metadata, and authorized network scope — using safe, passive, heuristic analysis only.

> **Status:** Functional academic MVP. It is **not** a certified or production-hardened security product, and results are heuristic indicators — not a guarantee that a resource is safe or malicious.

## Features

- **URL risk heuristics** — analyses the URL string only; it does **not** visit or fetch submitted URLs (SSRF-safe by design).
- **Phishing email text analysis** — flags common phishing indicators in pasted text.
- **File metadata + SHA-256 hashing** — files are streamed, never executed, saved, or uploaded to third parties.
- **Authorized network scope validation** — validates CIDR/scope and gives a passive IP-range summary; **no port scanning or host probing**.
- **Accounts & roles** — registration/login, Argon2 password hashing, signed JWT access tokens, role-based access (`user` / `admin`).
- **Scan history, JSON reports, dashboard statistics**, and an admin user overview.
- **Hardening basics** — security headers, CORS allowlist, request-size limits, input validation, login/scan rate limits.
- **Rule-based "Nova" explanations** — transparent rules, no fake AI claims or invented evidence.

## Screenshots

<!-- TODO (maintainer): add real screenshots here, e.g. docs/screenshots/dashboard.png
     Do not add stock/mock images presented as the real UI. -->
_Screenshots coming soon — add real captures of the dashboard, URL analyzer, and report view under `docs/screenshots/` and link them here._

## Architecture

```
┌─────────────────────────┐        HTTPS / JSON        ┌─────────────────────────┐
│  Frontend               │  ───────────────────────▶  │  Backend                │
│  React + TypeScript     │                            │  FastAPI (Python)       │
│  Vite dev server :5173  │  ◀───────────────────────  │  Uvicorn :8000          │
└─────────────────────────┘                            └───────────┬─────────────┘
                                                                   │ SQLAlchemy ORM
                                                       ┌───────────▼─────────────┐
                                                       │  SQLite (default)       │
                                                       │  or PostgreSQL via      │
                                                       │  DATABASE_URL           │
                                                       └─────────────────────────┘
```

- **Frontend** (`frontend/`): React 18 + TypeScript + Vite single-page dashboard. JWTs are held in browser memory (not `localStorage`).
- **Backend** (`backend/app/`): FastAPI API — auth, models, schemas, and the passive analyzers (`analyzers.py`).
- **Database**: SQLite by default for easy local setup; PostgreSQL supported through `DATABASE_URL`.

## Requirements

- Python 3.10+
- Node.js 20+
- Windows, Linux, or macOS

## Installation & Running Locally

### Backend

```bash
cd backend
python -m venv .venv
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
# Linux/macOS:          source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # Windows: Copy-Item .env.example .env
uvicorn app.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>. Interactive API docs: <http://127.0.0.1:8000/docs>

### First admin account

1. Register normally in the app.
2. Stop the backend.
3. In `backend/.env`, set `BOOTSTRAP_ADMIN_EMAIL` to the exact email you registered with.
4. Start the backend again — that account is promoted to `admin` at startup.
5. Remove `BOOTSTRAP_ADMIN_EMAIL` from `.env` and restart. **Never leave bootstrap enabled on a public deployment.**

## Configuration

Backend settings are read from `backend/.env` (see `backend/app/config.py`):

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | _(required, ≥24 chars)_ | Signing secret for JWTs. Use a long random value; never commit it. |
| `DATABASE_URL` | `sqlite:///./aegisnova.db` | SQLAlchemy database URL. For PostgreSQL, install a driver (e.g. `psycopg[binary]`) and set a PostgreSQL URL. |
| `CORS_ORIGINS` | `http://localhost:5173` | Comma-separated allowlist of frontend origins. |
| `ACCESS_TOKEN_MINUTES` | `30` | JWT access-token lifetime in minutes. |
| `MAX_UPLOAD_BYTES` | `5242880` (5 MiB) | Maximum accepted upload size for file analysis. |
| `BOOTSTRAP_ADMIN_EMAIL` | _(empty)_ | One-time admin promotion at startup (see above). Remove after use. |
| `ENVIRONMENT` | `development` | Deployment environment label. |
| `APP_NAME` | `AegisNova` | Application name. |

> Note: if `backend/.env.example` is missing in your checkout, create `backend/.env` with at least `SECRET_KEY=<a-long-random-string>`.

## API Documentation

FastAPI generates interactive OpenAPI docs automatically:

- **Swagger UI:** <http://127.0.0.1:8000/docs>
- **ReDoc:** <http://127.0.0.1:8000/redoc>
- **OpenAPI schema:** <http://127.0.0.1:8000/openapi.json>

Use the Swagger UI "Authorize" button with a JWT obtained from the login endpoint to try authenticated endpoints.

## Running Tests

```bash
cd backend
python -m unittest discover -s tests
```

Frontend production build check:

```bash
cd frontend
npm run build
```

## Security

- Analyzers are deliberately safe and passive: no outbound requests to submitted URLs, no file execution, no host/port probing. **Do not scan systems without explicit written authorization.**
- Before any public deployment you still need: HTTPS, a managed secret store, PostgreSQL with migrations, centralized logs, backups, monitoring, dependency scanning, penetration testing, and a reviewed deployment configuration.
- Not yet implemented: refresh-token rotation, email verification, password reset, MFA, external identity providers. The in-memory rate limiter is per-process and is not a substitute for a reverse-proxy/WAF limiter. SQLite is for local development.
- Found a vulnerability? Please follow [SECURITY.md](SECURITY.md) — do not open a public issue for security reports.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) first. Good first steps: run the app locally, run the tests, then pick an open issue or open one to discuss your idea before large changes.

## Roadmap

Planned / under consideration (not yet implemented — no dates promised):

- [ ] Email verification and password reset
- [ ] Refresh-token rotation and optional MFA
- [ ] Database migrations (Alembic) and a documented PostgreSQL deployment guide
- [ ] More analyzer rules with unit-test coverage for each rule
- [ ] Exportable report formats beyond JSON
- [ ] Screenshots and a short demo walkthrough in this README
- [ ] Accessibility and internationalization improvements for the dashboard

## License

<!-- TODO (maintainer): choose and add a LICENSE file, then update this section. -->
No license file has been added yet. Until a license is chosen and a `LICENSE` file is committed, default copyright applies and reuse/redistribution rights are not granted. See the repository issues/discussions for the license decision.
