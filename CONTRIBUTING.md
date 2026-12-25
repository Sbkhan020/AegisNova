# Contributing to AegisNova

Thanks for your interest in contributing! AegisNova is a defensive, educational cybersecurity platform. Contributions that keep it safe, honest, and easy to run locally are especially welcome.

## Ground rules

- **Defensive only.** No exploit code, credential theft, bypass tooling, or features that probe/scan third-party systems. Analyzers must stay passive (no fetching submitted URLs, no executing files, no port scanning).
- **No fake claims.** Don't add marketing language, invented metrics, certifications, or "AI-powered" claims that the code doesn't back up.
- **No secrets in commits.** Never commit `.env` files, API keys, tokens, or real user data. Use `.env.example` with placeholder values.
- Be kind — see our [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting started

Requirements: Python 3.10+, Node.js 20+.

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env             # set a long random SECRET_KEY
uvicorn app.main:app --reload

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

App: <http://localhost:5173> · API docs: <http://127.0.0.1:8000/docs>

## Making changes

1. Fork the repo and create a branch: `git checkout -b fix/short-description` (or `feat/...`, `docs/...`).
2. For anything beyond a small fix, open an issue first to discuss the approach.
3. Keep changes focused — one logical change per pull request.
4. Match the existing style:
   - Backend: typed Python, FastAPI + Pydantic schemas, SQLAlchemy models. Validate all input; keep security headers/CORS/rate limits intact.
   - Frontend: React + TypeScript function components; no tokens in `localStorage`.
5. Add or update tests for analyzer logic and bug fixes. New endpoints
   need tests (auth, owner-scoping/IDOR, validation, rate limits where
   applicable).
6. Update the README/docs if behavior or configuration changes —
   including `docs/API.md` for endpoint changes and the README env table
   (+ `backend/.env.example` placeholders) for new settings. If a feature
   sends data to a third party (SMTP, threat intel, AI), document
   exactly what is sent, keep it off by default, and label its mode
   honestly in the UI/API.

## Running tests & checks

```bash
# Backend: tests + lint (ruff E9,F scope, same as CI; no config file yet)
cd backend
pip install -r requirements.txt -r requirements-dev.txt
pip install ruff
python -m pytest tests -q
ruff check --select E9,F app tests

# Frontend: lint (strict tsc) + unit tests + production build
cd frontend
npm ci
npm run lint
npm test
npm run build
```

All of the above must pass before you open a PR (CI runs the same
checks). CI also runs dependency audits (`pip-audit`,
`npm audit --audit-level=high`) in an **advisory (non-blocking)** job —
check its log output on your PR and fix or flag anything your change
introduces. Dependabot opens weekly pip/npm/GitHub-Actions update PRs;
please don't bundle unrelated dependency bumps into feature PRs.

## Commit messages

Use short, imperative summaries, e.g.:

```
fix: reject URLs with embedded credentials in analyzer
feat: add report export as JSON download
docs: document BOOTSTRAP_ADMIN_EMAIL flow
```

## Pull requests

- Fill in the PR template, link the related issue, and describe how you tested.
- Include screenshots for UI changes (real captures of your local build).
- Be ready for review feedback; small, well-tested PRs merge fastest.

## Reporting bugs & requesting features

Use the issue templates. For **security vulnerabilities**, do not open a public issue — follow [SECURITY.md](SECURITY.md).

## License note

AegisNova is MIT-licensed (see [LICENSE](LICENSE)). By contributing, you
agree your contribution is distributed under the same license.
