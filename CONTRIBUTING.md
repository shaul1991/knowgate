# Contributing to KnowGate

Thank you for your interest in contributing to **KnowGate**!

## Local Setup

```bash
uv sync --extra dev
```

## Running Tests

### 1. Unit & API Test Suite
```bash
uv run pytest -q
```

### 2. Live PostgreSQL 16 (`pgvector`) Forced-RLS Suite
```bash
docker run --rm -d --name kg-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=kgtest_ephemeral pgvector/pgvector:pg16

KNOWGATE_LIVE_PG_ADMIN_URL="postgresql://postgres:kgtest_ephemeral@127.0.0.1:55432/postgres" \
  uv run pytest -q
```

### 3. 80-Case RAG Quality Benchmark
```bash
uv run python -m knowgate.eval.runner --suite eng_ops
```

## Pull Request Guidelines

- Keep changes focused and include deterministic unit tests (and live PostgreSQL tests when touching SQL migrations, RLS policies, or storage repositories).
- Never commit real credentials, tokens, private emails, or internal URLs. Use synthetic fixtures (`example.com`, `httpx.MockTransport`, ephemeral RSA keys).
- Preserve backward compatibility for existing migrations (`db/migrations/*.sql` are append-only and immutable once merged).
