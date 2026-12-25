# AegisNova — Architecture

AegisNova is a small full-stack application: a React single-page dashboard
talking JSON over HTTP to a FastAPI backend backed by SQLAlchemy
(SQLite locally, PostgreSQL in production). Analysis is **passive and
offline by design**; optional, explicitly configured integrations
(SMTP, threat intel, AI assistant mode) are off unless their keys are set. See
[AUDIT-2026-12-25.md](AUDIT-2026-12-25.md) for an honest assessment of
strengths and debt, and [API.md](API.md) for the endpoint contract.

## System diagram

```
┌──────────────────────────────┐   HTTPS / JSON    ┌──────────────────────────────┐
│  Frontend (frontend/)        │ ────────────────▶ │  Backend (backend/app/)      │
│  React 18 + TypeScript       │  Bearer JWT       │  FastAPI + Uvicorn           │
│  Vite dev :5173 / static     │ ◀──────────────── │  :8000                       │
│  build served by any host    │                   └───────┬──────────────┬───────┘
└──────────────────────────────┘                           │              │
                                              SQLAlchemy   │              │ optional,
                                                           ▼              ▼ optional,
                                              ┌──────────────────┐  ┌──────────────────┐
                                              │ SQLite (dev) /   │  │ SMTP · Threat-   │
                                              │ PostgreSQL (prod)│  │ intel · AI APIs  │
                                              └──────────────────┘  │ (only if keys    │
                                                                    │  configured)     │
                                              ┌──────────────────┐  └──────────────────┘
                                              │ Redis (optional) │
                                              │ shared rate-limit│
                                              │ storage          │
                                              └──────────────────┘
```

Analyzers make **no outbound network calls**. Every outbound call
(SMTP, threat intel, AI) is behind explicit configuration, time-bounded, and
documented as sending data to a third party (see
[SECURITY.md](../SECURITY.md)).

## Frontend

| File | Role |
|---|---|
| `frontend/src/App.tsx` | Entire UI: homepage/login/register/verify/reset, dashboard, 4 analyzers, threat intel, history/report, Learning Center, Nova Assistant, profile, settings (MFA/sessions), notifications, Admin Panel. Page switching is local state (no router); responsive with a mobile “More” menu. Brand: `#05080F` background, `#00FF88` accent. |
| `frontend/src/lib.ts` | Pure helpers (count/trend normalisation, redaction, formatting) shared by UI and tests. |
| `frontend/src/lib.test.ts` | Unit tests (Node built-in runner; `npm test`). |
| `frontend/src/api.ts` | Fetch wrapper. Base URL from `VITE_API_URL` (default `http://127.0.0.1:8000`). JWT held in a module variable (browser memory only — a refresh logs you out). |
| `frontend/src/style.css` | All styling (dark dashboard theme). |
| `frontend/src/main.tsx` | React entry point. |
| `frontend/vite.config.ts` | Vite + React plugin, `base: './'`, dev port 5173. |

Notes / known limitations:

- The in-UI assistant calls `POST /api/assistant` and labels each reply
  from the returned `mode` (`ai` + provider, or rule-based `fallback`);
  if the server is unreachable it answers with clearly-labelled local
  rules. Learning progress syncs server-side with a browser cache
  fallback. Reports download server-side as JSON/PDF (plus a local JSON
  export of the loaded report).
- Checks: `npm run lint` (strict tsc incl. unused checks; no ESLint yet),
  `npm test` (unit tests for `lib.ts`), `npm run build` (`tsc -b && vite build`).

## Backend

| Module | Role |
|---|---|
| `backend/app/main.py` | FastAPI app, security-headers middleware, CORS, trusted-host (prod), rate limiter, auth dependencies, all routes, dashboard aggregation, admin endpoints, bootstrap-admin promotion. |
| `backend/app/analyzers.py` | Deterministic, offline heuristic analyzers: URL structure, email text/headers, network scope, file metadata/hash. No network I/O, no file execution. |
| `backend/app/assistant.py` | Rule-based "Nova Assist": intent rules + the asking user's own latest scan. Returns `mode="rule-based"`; no LLM in round 1. |
| `backend/app/security.py` | Argon2id password hashing (`pwdlib`), dummy-hash timing defence, HS256 JWT issue/verify (`iss`/`aud`/`exp`/`jti`/`tv` required). |
| `backend/app/schemas.py` | Strict Pydantic input models (`extra="forbid"`), password policy + common-password denylist. |
| `backend/app/models.py` | SQLAlchemy models: `User`, `Scan`, `AuditLog`. |
| `backend/app/db.py` | Engine/session, SQLite pragmas (FK on, WAL, busy timeout), `ensure_schema()` additive upgrades. |
| `backend/app/config.py` | Typed settings from `backend/.env`; production guards (secret strength, CORS/host allowlists, no SQLite). |

### Request flow (typical scan)

1. SPA sends `POST /api/scans/url` with `Authorization: Bearer <JWT>`.
2. Middleware adds security headers + request ID; CORS and (in prod)
   trusted-host checks apply; `slowapi` enforces the per-IP rate limit.
3. `current_user` verifies the JWT, re-reads the user from the DB, and
   rejects disabled accounts / stale `token_version`.
4. The analyzer runs purely in memory; the result
   (`type, subject, score 0–100, risk LOW/MEDIUM/HIGH, findings, summary,
   metadata`) is stored as a `Scan` row (`findings_json` holds the full
   result) and returned to the client.

### Data model

- **users** — id, unique email, name, Argon2 `password_hash`, `role`
  (`user`/`admin`), `is_active`, `is_verified`, `token_version` (session
  revocation), `failed_logins`, `locked_until`, `last_login_at`,
  `created_at`, MFA fields (secret, pending secret, hashed recovery codes).
- **auth_tokens** — hashed, single-use, expiring password-reset /
  email-verification tokens. **learning_progress** — per-user lesson
  completion/score. **threat_intel_checks** — provider check metadata
  (never the indicator).
- **scans** — id, `user_id` FK (cascade delete), `scan_type`, `subject`
  (redacted for URLs), `risk`, `score`, `findings_json`, `created_at`;
  indexes on `(user_id, created_at|risk|type)`.
- **audit_log** — append-only: actor, action, target, detail, timestamp.
  Written for bootstrap promotion, lockout, logout, scan deletion, admin
  user changes. Never store secrets in `detail`.

### Schema evolution

`ensure_schema()` runs at startup: `create_all()` plus an idempotent,
hardcoded list of additive `users` columns and scan indexes. It never
drops or rewrites data, but it is **not** a migration system. Alembic is
in `requirements.txt` but not yet configured — adopting it is the
recommended next step before further schema changes (see
[AUDIT-2026-12-25.md](AUDIT-2026-12-25.md) §2/§7).

## Cross-cutting concerns

- **AuthN/Z**: short-lived JWT access tokens (default 30 min), no refresh
  tokens yet; role checked per request; owner-scoped scan queries
  (other users' scans return 404, not 403).
- **Rate limiting / lockout**: per-IP limits per endpoint (see
  [API.md](API.md)); account lockout after 10 failed logins for 15 min.
  In-memory limiter by default; set `REDIS_URL` for multi-worker.
  Behind a proxy, run Uvicorn with `--proxy-headers
  --forwarded-allow-ips=<proxy>` so buckets are per real client.
- **Headers/CORS**: CSP `default-src 'none'` on API responses, HSTS in
  production, CORS allowlist without credentials, OpenAPI docs disabled
  in production.
- **Logging**: stdout, `method path status duration request-id`; query
  strings and secrets are not logged. No metrics/tracing yet.
- **Config**: environment variables only (see README env table and
  [DEPLOYMENT.md](DEPLOYMENT.md)); production guards fail startup on
  unsafe values rather than degrading silently.

## Testing & CI

- Backend: pytest — analyzer rules, auth flows (incl. reset/verify/MFA),
  lockout, IDOR, pagination/dashboard, admin guards, schema upgrade.
- Frontend: unit tests for pure helpers (`npm test`), strict-tsc lint,
  production build. No component/E2E tests yet.
- CI (`.github/workflows/ci.yml`): backend lint (ruff) + tests, frontend
  lint + tests + build, and a dependency-audit job (`pip-audit`,
  `npm audit --audit-level=high`, advisory/non-blocking until the
  baseline is triaged). Dependabot watches pip, npm, and GitHub Actions.

## Design principles (keep these)

1. **Passive by default** — never fetch submitted URLs, execute files, or
   probe hosts. Any future live-fetch feature needs a dedicated SSRF
   guard and its own security review.
2. **Honest labelling** — heuristic scores are indicators, not verdicts;
   the assistant reports its real `mode`; no "AI-powered" claim without
   a configured model actually answering.
3. **Fail closed in production** — unsafe config stops startup.
4. **Least data** — redact before storing, store the minimum, never log
   secrets or query strings.
