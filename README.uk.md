# secret-scanner-ci

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/secret-scanner-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/secret-scanner-ci/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

Бібліотека та **FastAPI**-сервіс для виявлення секретів у тексті, Git-дифах і директоріях за допомогою регулярних виразів та ентропії Шеннона.

## Ключові особливості

- **Чітка структура на Python** — основні компоненти зосереджені в `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Автоматична перевірка** — локальні тести та GitHub Actions CI.
- **HTTP API** — надає `4` маршрутів, зокрема `GET /healthz`.

---

## Архітектура

```mermaid
flowchart LR
    CLI[Клієнт / HTTP] --> API[FastAPI / Точка входу]
    API --> SVC[Основна логіка та сховище]
```

## Структура проєкту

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

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn scanner.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## Ендпоїнти API

- `GET /healthz`
- `POST /api/v1/scan`
- `POST /api/v1/scan/diff`
- `GET /api/v1/rules`

## Тестування

```bash
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
