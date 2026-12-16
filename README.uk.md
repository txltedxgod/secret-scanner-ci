# secret-scanner-ci

[English](README.md) · [Українська](README.uk.md)

Бібліотека та **FastAPI**-сервіс для виявлення секретів у тексті, Git-дифах і директоріях за допомогою регулярних виразів та ентропії Шеннона.

---

## Архітектура та ендпоїнти

- **Рушій сканування (`scanner/engine.py`, `scanner/git_scanner.py`, `scanner/rules.py`)**: Python-модулі для пошуку токенів і ключів за правилами та порогом ентропії.
- **HTTP API (`scanner/api.py`)**:
  - `GET /healthz`
  - `POST /api/v1/scan`
  - `POST /api/v1/scan/diff`
  - `GET /api/v1/rules`

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn scanner.api:app --reload --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## Тестування та лінтинг

```bash
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
