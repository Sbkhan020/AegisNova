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
5. Add or update tests for analyzer logic and bug fixes.
6. Update the README/docs if behavior or configuration changes.

## Running tests & checks

```bash
cd backend && python -m unittest discover -s tests
cd frontend && npm run build
```

Both must pass before you open a PR (CI runs the same checks).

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

A project license is being decided by the maintainer. By contributing, you agree your contribution may be distributed under the license ultimately adopted for the project; if that doesn't work for you, please raise it in your PR before merging.
