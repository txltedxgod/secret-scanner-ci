# secret-scanner-ci

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/secret-scanner-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/secret-scanner-ci/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

Regex and Shannon-entropy secret scanner library and **FastAPI** service for scanning raw text, unified Git diffs, and directories.

## Highlights

- **Focused Python codebase** — structured around `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Automated verification** — includes local checks and GitHub Actions CI.
- **HTTP API** — exposes `4` documented route(s) including `GET /healthz`.

---

## Architecture

```mermaid
flowchart LR
    CLI[Client / HTTP] --> API[FastAPI / App Entrypoint]
    API --> SVC[Core Logic & Storage]
```

## Project layout

```text
.ruff_cache/ (0.17.5, CACHEDIR.TAG)
CONTRIBUTING.md
Dockerfile
Makefile
SECURITY.md
assets/ (demo.gif, demo.mp4)
docker-compose.yml
pyproject.toml
requirements.txt
scanner/ (__init__.py, api.py, engine.py, git_scanner.py...)
tests/ (test_api.py, test_git_scanner.py, test_scanner.py)
```

## Quick start

```bash
pip install -r requirements.txt
uvicorn scanner.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## API endpoints

- `GET /healthz`
- `POST /api/v1/scan`
- `POST /api/v1/scan/diff`
- `GET /api/v1/rules`

## Testing

```bash
ruff check .
pytest -v tests/
```

## License

[MIT](LICENSE)
