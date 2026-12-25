# AegisNova — Installation Guide

Local development setup. For production, see [DEPLOYMENT.md](DEPLOYMENT.md)
instead — do not expose a dev instance publicly.

## Requirements

- Python 3.10+
- Node.js 20+
- Windows, Linux, or macOS

## 1. Backend

```bash
cd backend
python -m venv .venv
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
# Linux/macOS:          source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # Windows: Copy-Item .env.example .env
```

Edit `backend/.env` and set `SECRET_KEY` to a long random value (≥32
chars), for example:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Then start the API:

```bash
uvicorn app.main:app --reload
```

- API: <http://127.0.0.1:8000>
- Interactive docs (development only): <http://127.0.0.1:8000/docs>
- Health: <http://127.0.0.1:8000/api/health>

SQLite is used by default (`DATABASE_URL`); no database setup is needed
locally. Optional integrations (SMTP, threat intel, AI) stay off until
their env keys are set — see the Configuration table in the
[README](../README.md). Without SMTP, password-reset/verification tokens
are returned in the API response in development only (`dev_*_token`
fields) and the UI shows them clearly labelled as development tokens.

## 2. Frontend

In a second terminal:

```bash
cd frontend
npm ci        # or: npm install
npm run dev
```

Open <http://localhost:5173>. To point the frontend at a different API
origin, set `VITE_API_URL` before `npm run dev` / `npm run build`
(default `http://127.0.0.1:8000`); it is baked in at build time.

Production build:

```bash
npm run lint    # strict TypeScript check
npm test        # unit tests (Node built-in runner)
npm run build   # outputs frontend/dist/
```

## 3. First admin account

1. Register normally in the app.
2. Stop the backend.
3. In `backend/.env`, set `BOOTSTRAP_ADMIN_EMAIL` to the exact email you
   registered with.
4. Start the backend again — that account is promoted to `admin` at
   startup (only if no admin exists yet).
5. Remove `BOOTSTRAP_ADMIN_EMAIL` from `.env` and restart. **Never leave
   bootstrap enabled on a public deployment.**

## Troubleshooting

- **“Cannot reach the AegisNova API”** — the backend is not running, or
  `VITE_API_URL` points somewhere else. Check `/api/health`.
- **CORS errors in the browser console** — add your frontend origin to
  `CORS_ORIGINS` in `backend/.env` and restart the backend.
- **Startup refuses your config** — production guards reject weak/
  placeholder `SECRET_KEY`, wildcard CORS, and SQLite in production;
  the error message names the setting.
- **Logged out on refresh** — expected: JWTs live in browser memory
  only, never `localStorage`.
- **Password reset email never arrives** — SMTP is not configured; in
  development use the labelled dev token shown by the UI/API.
