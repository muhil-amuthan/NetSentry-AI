# Contributing to NetSentry-AI

Thank you for considering a contribution. NetSentry-AI is a telecom network incident-triage prototype, and contributions should preserve its focus on explainable, evidence-backed decisions.

## Before you start

1. Check the existing issues and pull requests to avoid duplicating work.
2. For a significant change, open an issue first to discuss the proposed approach.
3. Never commit API keys, credentials, personal data, or production network details.

## Local setup

Use Python 3.11 or a compatible version.

```bash
git clone https://github.com/muhil-amuthan/NetSentry-AI.git
cd NetSentry-AI
python -m venv .venv
```

Activate the virtual environment:

- Windows PowerShell: `.venv\Scripts\Activate.ps1`
- macOS/Linux: `source .venv/bin/activate`

Install the project dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create a local `.env` file from `.env.example` if you need optional Gemini integration. Keep real secrets local.

## Run the application

```bash
python app.py
```

Open the API documentation at [http://localhost:8000/docs](http://localhost:8000/docs).

## Run tests

Run the complete test suite before submitting a change:

```bash
python -m pytest -q
```

The GitHub Actions workflow also runs the tests for pushes and pull requests targeting `main`.

## Contribution guidelines

- Keep alert normalization, deduplication, correlation, incident grouping, and priority calculations deterministic.
- Keep AI-generated explanations grounded in retrieved runbook evidence.
- Preserve safe escalation behavior when evidence is missing or insufficient.
- Add or update tests for behavior changes and regression fixes.
- Keep API responses backward-compatible unless a change explicitly requires otherwise.
- Use clear names and small, focused changes.
- Update the README or relevant documentation when setup, configuration, or behavior changes.

## Pull request checklist

- [ ] The change has a clear description and scope.
- [ ] Tests were added or updated where appropriate.
- [ ] `python -m pytest -q` passes locally.
- [ ] No secrets or sensitive network information are included.
- [ ] Documentation is updated when needed.
- [ ] The pull request explains any compatibility impact.

## Reporting security issues

Do not publish credentials, exploitable details, or sensitive network information in a public issue. Remove secrets from logs before sharing them and use a private disclosure channel where one is available.
