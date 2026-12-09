# NetSentry-AI Architecture

## Runtime flow

```text
Browser dashboard
  └── FastAPI routes (src/api.py)
        ├── State store (src/database.py)
        ├── Alert validation and deduplication (src/processor.py)
        ├── Incident correlation and candidate construction (src/scorer.py)
        ├── Priority scoring (src/priority.py)
        ├── Runbook retrieval and grounded recommendations (src/runbook_engine.py)
        ├── Natural-language incident questions (src/nlp_handler.py)
        ├── Escalation decisions (src/escalation.py)
        └── Network graph (src/topology.py)
```

## Module ownership

| Module | Responsibility |
|---|---|
| `src/models.py` | Validated alert and network data models |
| `src/generator.py` | Deterministic sample scenarios and feed conversion |
| `src/processor.py` | Alert validation, normalization and deduplication |
| `src/scorer.py` | Correlation and candidate incident grouping |
| `src/priority.py` | Explainable incident priority scoring |
| `src/runbook_engine.py` | Local runbook indexing, retrieval and recommendations |
| `src/escalation.py` | Human escalation policy and payloads |
| `src/database.py` | In-memory snapshot/state store for the current demo |
| `src/nlp_handler.py` | Grounded natural-language questions over current state |
| `src/api.py` | HTTP schemas, validation and route orchestration |
| `src/config.py` | Central paths and environment-backed configuration |

## Important runtime characteristics

- The current `StateStore` is **in-memory**, not a persistent database. A process restart reloads the configured sample scenario.
- The checked-in FAISS index and metadata are project assets. Local keyword retrieval remains the fallback when optional AI services are unavailable.
- Gemini is optional. Never commit `.env` or API keys.
- `POST /api/process` changes the active in-memory scenario. Read-only GET routes must not mutate that global state.
- Incident grouping and priority are deterministic; generated AI text is explanatory and must remain grounded in retrieved runbook evidence.

## Local development

1. Create a virtual environment.
2. Install `requirements.txt`.
3. Copy `.env.example` to `.env` and optionally add a Gemini key.
4. Run `python app.py`.
5. Run tests with `python -m pytest -q`.
