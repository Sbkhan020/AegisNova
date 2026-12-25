# AegisNova — Finalization Notes (2026-12-25)

This note records the finalization edits applied to the supplied ZIP archive.
It does not claim an independent security audit or production certification.

## Changes applied

- Connected the frontend API client to the backend refresh-token rotation
  endpoint. Authenticated API calls that receive HTTP 401 now attempt one
  refresh, share concurrent refresh attempts, and retry the original request
  once.
- Kept access and refresh tokens in JavaScript memory only. A full browser
  reload intentionally requires a new sign-in; tokens are not persisted in
  localStorage or sessionStorage.
- Clear the frontend session if refresh is rejected.
- Updated the README to describe the actual refresh behaviour.
- Clarified that `docs/AUDIT-2026-12-25.md` is a historical snapshot, not a
  statement that its old findings still describe the current source archive.
- Updated the Unreleased changelog with these finalization changes.

## Verification performed

- Full backend test suite: **98 passed** (2026-12-25, isolated copy).
- Frontend unit tests: **10 passed**; lint (TypeScript strict, no unused)
  passed after fixing one `string | null` type error in the token-change
  handler; production build passed.
- Secret scan: no real credentials found (only `.env.example` placeholders
  and dummy test values).

## Remaining work before production use

- Review and resolve dependency audit findings; the current CI dependency
  audit remains advisory/non-blocking.
- Perform deployment-specific configuration, backup, privacy, and security
  reviews. No penetration test or independent security audit has been run.
- Add genuine screenshots after running the application locally.
