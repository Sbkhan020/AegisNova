# AegisNova — API Reference

Base URL (local): `http://127.0.0.1:8000`. All endpoints are under `/api`.
Interactive docs (development only; disabled in production):
`/docs` (Swagger UI), `/redoc`, `/openapi.json`.

> **Status:** rounds 1–2 are merged; every endpoint below exists in the
> code. Optional integrations (SMTP, threat intel, AI) stay off until
> configured. When in doubt, `/openapi.json` (development) is ground truth.

## Conventions

- **Auth**: `Authorization: Bearer <access_token>` from register/login.
  Access tokens are HS256 JWTs (default 30 min, `ACCESS_TOKEN_MINUTES`,
  `typ=access`, bound to a session family via `sid`). Register/login also
  return an opaque `refresh_token` (stored server-side as a SHA-256 hash,
  absolute family lifetime `REFRESH_TOKEN_DAYS`, default 30 days).
  `POST /api/auth/refresh` rotates it; replaying a rotated token revokes
  the whole session family. Logout with a refresh token revokes only that
  session; logout with no body, password reset, and admin
  disable/role-change revoke everything (`token_version` + all families).
  The web UI does not use refresh tokens yet (access token in memory only),
  so a page refresh still logs the UI out.
- **Errors**: FastAPI style — `{"detail": "..."}` for HTTP errors,
  `422` with a validation list for schema violations. Unknown JSON fields
  are rejected (`extra="forbid"`).
- **Rate limits** are per client IP (`slowapi`); exceeding one returns
  `429`. Behind a proxy, see [DEPLOYMENT.md](DEPLOYMENT.md).
- **Scores** are heuristic indicator scores (0–100; LOW < 25 ≤ MEDIUM <
  60 ≤ HIGH), **not** probabilities or safety guarantees.

## Core endpoints

### Health & auth

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `GET /api/health` | — | — | `{"status":"ok","app":"AegisNova"}`. Shallow liveness; does not check the DB. |
| `POST /api/auth/register` | — | 5/min | Body `{name, email, password}` (name 2–80, password 10–128, common passwords rejected). Returns `{access_token, token_type:"bearer", user:{id,email,name,role,is_active}}`. `409` if email already registered. |
| `POST /api/auth/login` | — | 8/min | Body `{email, password}`. Same response shape as register. `401` generic message for wrong password/unknown email/disabled account; `429` while locked out (10 failures → 15 min). |
| `POST /api/auth/refresh` | — | 10/min | Body `{refresh_token}`. Rotates the token, returns a fresh `{access_token, refresh_token, ...}` pair in the same session family. Replaying an already-rotated token revokes the family (theft detection) → `401`. |
| `POST /api/auth/logout` | user | — | Body `{refresh_token}` revokes only that session (`scope:"session"`); no body revokes **all** sessions (`scope:"all"`, historical behaviour). |
| `GET /api/auth/sessions` | user | — | Live session families `{sessions:[{id,current,user_agent,ip_address,created_at,last_used_at,expires_at}]}`. |
| `DELETE /api/auth/sessions/{family_id}` | user | — | Revokes one of the callers sessions; another accounts id → `404`. |
| `POST /api/auth/sessions/revoke-all` | user | — | Revokes every session including the current one. |
| `GET /api/auth/me` | user | — | Current user object. |

### Dashboard & scans

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `GET /api/dashboard` | user | — | Real DB aggregates for the caller only: `{total_scans, high_risk, medium_risk, low_risk, recent[5], by_risk, by_type, recent_by_type{type:[scans]}, last_30_days[{date,scans,high_risk}], trends_14d[{date,scans,high_risk}] (zero-filled), avg_score, notifications[]}` (recent high-risk alerts; no read/unread state). |
| `POST /api/scans/url` | user | 20/min | Body `{url}` (4–2048 chars). Structural heuristics only — the URL is **never fetched**. Stored subject has credentials/fragment/sensitive query values redacted. `422` for non-http(s)/malformed URLs. |
| `POST /api/scans/email` | user | 15/min | Body `{content, headers?}` (each ≤ 20,000 chars). Phishing-indicator rules incl. Roman Urdu lures; embedded links analysed structurally; pasted `Authentication-Results` parsed but **not** cryptographically verified. |
| `POST /api/scans/network` | user | 10/min | Body `{scope}` — IP or CIDR, max 65,536 addresses. Passive validation only; no packets sent. Multicast/unspecified rejected (`422`). |
| `POST /api/scans/file` | user | 10/min | `multipart/form-data` field `file`, optional form field `check_reputation` (default `false`). Streamed with hard cap (`MAX_UPLOAD_BYTES`, default 5 MiB → `413`); empty file `400`. SHA-256 + magic-byte/extension/archive checks in memory; file never saved or executed. Only with explicit `check_reputation=true` is the SHA-256 hash (never the file) sent to configured threat-intel providers; result lands in `metadata.hash_reputation`. |
| `GET /api/scans?limit=&offset=` | user | — | Caller's scans, newest first. `limit` 1–100 (default 100), `offset` ≥ 0. Items: `{id,type,subject,risk,score,created_at}`. |
| `GET /api/scans/{scan_id}` | user (owner) | — | Full stored report incl. `findings`, `summary`, `metadata`. `404` if not found **or owned by someone else**. |
| `DELETE /api/scans/{scan_id}` | user (owner) | — | `204` on success; audit-logged. `404` as above. |

Scan creation returns the full result object:
`{id, type, subject, score, risk, findings[], finding_details[{finding,weight,category}], summary, metadata{}, created_at}` (`finding_details` is the explainable layer: each finding's score weight and category; weights may sum above the capped score). URL metadata includes `normalized_url`, `decoded_host`, `registrable_domain_approx`, `is_ip`, `query_param_names` and `threat_intel:{checked:false,…}` — threat intel is never queried automatically on scan. Email metadata includes `auth_results{spf,dkim,dmarc}`, redacted `links[]`, `sender_domain`, `link_domains`, `attachment_refs`.

### Assistant & admin

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `POST /api/assistant` | user | 10/min | Body `{message, history?}`. See “Assistant mode” below — the web UI calls this endpoint and labels replies from `mode`. |
| `GET /api/admin/overview?limit=&offset=` | admin | — | `{users, scans, high_risk_scans, accounts[{id,email,name,role,is_active,created_at,last_login_at}], limit, offset}`. `limit` 1–200 (default 50). |
| `PATCH /api/admin/users/{user_id}` | admin | — | Body `{role?: "user"\|"admin", is_active?: bool}`. Revokes target's tokens on change; audit-logged. `400` when disabling/demoting yourself or the last active admin; `404` unknown user. Non-admins get `403`. |

## Account security & integrations (round 2, merged)

### Password reset & email verification (SMTP; see README env table)

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `POST /api/auth/password-reset/request` | — | 5/min | Body `{email}`. Always returns generic `200 {"status":"ok","message":"If an account exists…"}` (no enumeration). Single-use expiring token, stored hashed, emailed via SMTP when configured. In `development` only, the response also carries `dev_reset_token` for local testing — never in production. |
| `POST /api/auth/password-reset/confirm` | — | 5/min | Body `{token, new_password}` (register password policy). On success all sessions are revoked and lockout cleared. Invalid/expired/used token → `400`. |
| `POST /api/auth/verify-email/request` | — | 5/min | Body `{email}`. Generic `200`; emails a verification token if an unverified account exists (`dev_verification_token` in development only). |
| `POST /api/auth/verify-email` | — | 10/min | Body `{token}`. Marks the account verified. Login only enforces verification when `REQUIRE_EMAIL_VERIFICATION=true` (`403 email_not_verified`). |

Without SMTP configured no mail is sent; outside development that means
reset/verification links cannot reach users — configure SMTP before
relying on these flows.

### MFA (TOTP) & sessions

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `GET /api/auth/mfa` | user | — | `{enabled, setup_pending}`. |
| `POST /api/auth/mfa/setup` | user | 5/min | Returns `{secret, otpauth_url}` once; MFA activates only after enable. `400` if already enabled. |
| `POST /api/auth/mfa/enable` | user | 10/min | Body `{code}` (current TOTP). Returns one-time `recovery_codes` (stored hashed; each works once). |
| `POST /api/auth/mfa/disable` | user | 10/min | Body `{password, code}` (TOTP or recovery code; re-authentication required). |
| `POST /api/auth/login` (MFA accounts) | — | 8/min | Include `mfa_code` (TOTP or recovery code) in the login body. Correct password without a code → `401 mfa_required`; wrong code → `401`. There is no separate verify endpoint. |
Sessions are server-side refresh-token families — see the auth table above
(list / delete-one / revoke-all). TOTP secrets are stored encrypted
(Fernet, key derived from `SECRET_KEY`); accepted TOTP codes cannot be
replayed, and failed MFA attempts count toward account lockout.

### Threat intelligence (optional; off without provider keys)

Providers: VirusTotal (`VIRUSTOTAL_API_KEY`), URLhaus
(`URLHAUS_AUTH_KEY`), PhishTank (`PHISHTANK_API_KEY`).

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `GET /api/threat-intel/status` | user | — | Per-provider `{configured, available, status, source, attribution, env_var, last_checked_at, last_status}` — never keys, and providers are **not probed** (configuration status only; no indicator is sent). Unconfigured providers report `unavailable`. |
| `POST /api/threat-intel/lookup` | user | 10/min | Body `{kind: "domain"\|"url"\|"hash", value}`. Queries configured providers (fixed official hosts only, redirects refused) and returns per-provider `{provider, configured, status, verdict, detail, source, attribution, error_code, provider_timestamp, checked_at}` (`error_code`: `not_configured|auth|rate_limited|provider_error|timeout|network|bad_response|unsupported_kind`). This sends the indicator to third parties — explicit user action only, never automatic on scan. Invalid kind/value → `422`. Check metadata (provider/kind/status, not the indicator) is logged for status reporting. |

### Report export

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/scans/{scan_id}/report.json` | owner **or admin** | JSON report envelope `{report, generated_at, scan, disclaimer}`. |
| `GET /api/scans/{scan_id}/report.pdf` | owner **or admin** | PDF download (`attachment; filename="aegisnova-scan-{id}.pdf"`) rendering the same stored report with the heuristic disclaimer. No new analysis at export time. |

Note: unlike scan detail/delete (owner-only), report export also allows
admins — a deliberate support/audit choice to be aware of for privacy.

### Learning progress

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/learning/progress` | user | `{progress:[{lesson_slug, completed, score, updated_at}], completed_count, tracked_count}` for the caller. |
| `POST /api/learning/progress` | user | Body `{lesson_slug, completed, score?}` (score 0–100). Idempotent upsert for the caller; returns the stored row. Lesson slugs match the Learning Center (`phishing`, `url`, `passwords`, `files`). |

### Admin health & assistant mode

| Method & path | Auth | Rate limit | Description |
|---|---|---|---|
| `GET /api/admin/health` | admin | — | `{status: ok\|degraded, database:{ok,dialect}, rate_limit:{enabled,storage,shared_across_workers}, environment, providers_configured:{ai,smtp,virustotal,urlhaus,phishtank} (booleans only), counts{users,admins,scans,high_risk_scans,mfa_enabled_users,unverified_users}, failed_logins_24h, failed_logins_recent[]}`. |
| `POST /api/assistant` (updated) | user | 10/min | Body `{message, history?}` (≤20 prior turns). Response `mode` is `"ai"` (with provider name) only when a configured OpenAI-compatible provider (`AI_API_KEY` etc.) actually answered; otherwise — no key, daily cap reached, or provider failure — the rule-based helper answers with `mode="fallback"` and `fallback_reason` (`not_configured|daily_limit|provider_error`). Provider calls are capped by `AI_MAX_TOKENS`, `AI_MAX_INPUT_CHARS` (oldest history dropped first) and a DB-backed per-user `AI_DAILY_REQUEST_LIMIT` (attempts per UTC day; `usage{ai_requests_today, ai_daily_limit}` is returned when configured). `AI_BASE_URL` must be HTTPS (plain HTTP only for loopback) and is validated at startup; the key exists only in backend env. In AI mode the message/history are sent to the provider. There is no separate mode endpoint; clients must label from the response `mode`. |

## Versioning & compatibility

There is no API version prefix beyond `/api`; the app version is reported
by FastAPI (`1.1.0` at audit time). Additive fields are preferred;
breaking changes should be called out in [CHANGELOG.md](../CHANGELOG.md).
Clients should tolerate unknown response fields.
