# secret-scanner-ci

[English](README.md) · [Українська](README.uk.md)

Regex and Shannon-entropy secret scanner library and **FastAPI** service for scanning raw text, unified Git diffs, and directories.

---

## Architecture & Endpoints

- **Scanner Engine (`scanner/engine.py`, `scanner/git_scanner.py`, `scanner/rules.py`)**: Python library matching API keys/tokens via regex patterns and entropy thresholds.
- **HTTP API (`scanner/api.py`)**:
  - `GET /healthz`
  - `POST /api/v1/scan`
  - `POST /api/v1/scan/diff`
  - `GET /api/v1/rules`

## Quick Start

```bash
pip install -r requirements.txt
uvicorn scanner.api:app --reload --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## Testing & Linting

```bash
ruff check .
pytest -v tests/
```

## License

[MIT](LICENSE)
