# AegisNova — Deployment Guide

> AegisNova is an academic MVP, **not a certified production security
> product**. This guide describes how to deploy it as safely as the
> current code allows. It does not make the result production-hardened:
> you still need your own threat model, monitoring, backups, and review
> before exposing an instance to untrusted users.

## Topology

```
Internet ──HTTPS──▶ Reverse proxy (nginx/Caddy/…) ──▶ Uvicorn/FastAPI :8000
                          │                                │
                          └── serves frontend/dist/        ├── PostgreSQL
                              (static build)               ├── Redis (rate limits)
                                                           └── SMTP / threat-intel /
                                                               AI APIs (optional)
```

- Terminate TLS at the proxy; never expose Uvicorn directly to the
  internet. Set `ENVIRONMENT=production` (enables HSTS + trusted-host
  checks, disables `/docs`, and turns on startup config guards).
- Run Uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy IP>`
  **only** trusting your proxy, so per-IP rate limits bucket real
  clients. Never trust forwarded headers from arbitrary clients.
- Multiple workers require shared rate-limit storage (`REDIS_URL`);
  in-memory limits are per-process.

## 1. Build the frontend (production)

```bash
cd frontend
npm ci
VITE_API_URL=https://api.example.com npm run build   # tsc + vite build
```

- `VITE_API_URL` is baked in at build time; rebuild to change it.
  Serve `frontend/dist/` as static files from your proxy/host.
- Add the frontend's exact origin (scheme + host + port) to the
  backend's `CORS_ORIGINS`. Wildcard CORS is rejected in production.

## 2. Prepare the backend

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then edit — see env table in README.md
```

Production `.env` essentials (full table in [README.md](../README.md)):

```ini
ENVIRONMENT=production
SECRET_KEY=<32+ random bytes: python -c "import secrets; print(secrets.token_urlsafe(48))">
DATABASE_URL=postgresql+psycopg://aegisnova:<password>@db-host:5432/aegisnova
CORS_ORIGINS=https://app.example.com
ALLOWED_HOSTS=api.example.com
REDIS_URL=redis://redis-host:6379/0
# BOOTSTRAP_ADMIN_EMAIL: set only for first admin promotion, then REMOVE
```

Startup will refuse: placeholder/weak `SECRET_KEY`, wildcard CORS,
wildcard/missing `ALLOWED_HOSTS`, and SQLite in production. Prefer a
secret store / platform env injection over a file on disk; if you use
`.env`, restrict its permissions (`chmod 600`) and never commit it.

Optional round-2 integrations (all off when unset — see README):
`SMTP_*` (password-reset email), threat-intel provider keys, and
`AI_*` (assistant AI mode). Each sends data to a third party; enable
only with a documented privacy decision.

## 3. Database

- **Production: PostgreSQL** (SQLite is rejected when
  `ENVIRONMENT=production`). Create a dedicated DB user with rights only
  on the AegisNova database.
- Schema: run Alembic before starting a new release —
  `cd backend && alembic upgrade head` (reads `DATABASE_URL`; `SECRET_KEY`
  must be set as for the app). The baseline revision is idempotent, so it
  also upgrades pre-Alembic installs in place without dropping data.
  `ensure_schema()` still runs at startup as an additive safety net
  (missing tables/columns/indexes), which keeps SQLite dev installs and
  not-yet-migrated deployments working, but Alembic is authoritative —
  especially on PostgreSQL. `postgres://`/`postgresql://` URLs from
  managed providers are normalized to the installed psycopg 3 driver.
- First admin: register in the UI, set `BOOTSTRAP_ADMIN_EMAIL` to that
  exact email, restart (promotes only if no admin exists), then
  **remove the variable and restart again**.

## 4. Run

```bash
# example — adapt workers/host/port to your platform; put a proxy in front
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 2 \
  --proxy-headers --forwarded-allow-ips=127.0.0.1
```

Use your platform's process manager (systemd, container, PaaS) for
restart-on-failure and log capture. There is no Dockerfile in the repo
yet; if you add one, run as a non-root user and keep `.env` out of the
image.

Health checks: `GET /api/health` is a shallow liveness probe (does not
touch the DB). `GET /api/admin/health` (admin-only) gives a deeper
snapshot (DB check, counts, failed logins) — do not expose it publicly.

## 5. Pre-launch checklist

- [ ] `ENVIRONMENT=production`; app starts without config-guard errors.
- [ ] Unique, random `SECRET_KEY` from a secret store; not in git/history.
- [ ] HTTPS everywhere; HTTP redirects to HTTPS; HSTS header present.
- [ ] `CORS_ORIGINS` = exact frontend origin(s); `ALLOWED_HOSTS` = exact
      API hostname(s). No wildcards.
- [ ] PostgreSQL with least-privilege user; `REDIS_URL` set if >1 worker.
- [ ] `BOOTSTRAP_ADMIN_EMAIL` removed after first admin promotion.
- [ ] Reverse proxy sets/trusts forwarded headers correctly; request-size
      limits at the proxy ≥ `MAX_UPLOAD_BYTES` + overhead.
- [ ] `/docs`, `/redoc`, `/openapi.json` return 404 in production.
- [ ] Optional integrations (SMTP / threat-intel / AI) either configured
      with least-privilege keys or deliberately left unset; privacy
      implications documented for your users.
- [ ] Backups scheduled **and a restore tested** (below).
- [ ] Logs shipped somewhere retained; alerting on 5xx / lockout spikes /
      admin actions. Audit-log review process decided (no UI/API reader
      yet — query the `audit_log` table).
- [ ] Dependency updates: Dependabot enabled; CI audit findings triaged.
- [ ] Privacy/retention notice for your users (scan subjects/findings are
      stored; there is no built-in account deletion yet).

## 6. Backup & recovery

What to back up: the PostgreSQL database (users, scans, audit log,
round-2 reset/MFA/learning data) and your deployment config/secrets
(stored separately, encrypted). Uploaded files are **not** stored, so
there is no file store to back up.

```bash
# Backup (example)
pg_dump --format=custom --file=aegisnova-$(date +%F).dump "$DATABASE_URL_PLAIN"
# Restore into an empty database (example — test this before you need it)
pg_restore --dbname=aegisnova_restore aegisnova-YYYY-MM-DD.dump
```

- Schedule automated dumps (e.g. daily) with off-host, encrypted
  retention; keep at least one copy the app server cannot delete.
- **Test restores** on a schedule: restore to a scratch DB, start the
  backend against it, log in, open a scan report. An untested backup is
  a hope, not a backup.
- Recovery order: provision DB → restore dump → set env (same
  `SECRET_KEY` if you want existing sessions/MFA to survive; a new key
  invalidates all JWTs) → start backend (schema check runs) → verify
  `/api/health`, login, dashboard, admin overview → re-enable traffic.
- SQLite (development only): stop the backend, copy the `.db` file
  (plus `-wal`/`-shm` if present), or use `sqlite3 .backup`.

## 7. Upgrades

1. Read [CHANGELOG.md](../CHANGELOG.md); note schema/config changes.
2. Back up the database and test the restore path.
3. Deploy new code; run `alembic upgrade head` in `backend/` before
   starting it (`ensure_schema()` remains an additive startup safety net).
4. Rebuild the frontend if `VITE_API_URL` or UI changed.
5. Smoke-test: health, register/login, one scan of each type, report
   open/export, admin overview, password reset + MFA if enabled.
6. Rollback = previous code + restored DB backup. Because schema changes
   are additive-only today, old code usually runs against the new schema,
   but do not rely on that without testing.

## 8. Known deployment limitations

- No Docker/compose, Helm, or IaC in-repo yet.
- No metrics/tracing or structured JSON logs. Alembic baseline exists;
  future schema changes need new revisions (autogenerate + review).
- No built-in account deletion/data-export; handle erasure requests
  manually in the DB (delete user → scans cascade; audit log actor is
  set to NULL).
- Rate limiting/lockout trade-offs and other security limitations are
  listed in [SECURITY.md](../SECURITY.md) and the audit report.
