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

This suite also backs up and restores a disposable database with `deploy/backup.sh` and `deploy/restore-check.sh`, which needs Docker. It starts and removes its own containers.

### 3. 80-Case RAG Quality Benchmark
```bash
uv run python -m knowgate.eval.runner --suite eng_ops
```

## Pull Request Guidelines

- Keep changes focused and include deterministic unit tests (and live PostgreSQL tests when touching SQL migrations, RLS policies, or storage repositories).
- Never commit real credentials, tokens, private emails, or internal URLs. Use synthetic fixtures (`example.com`, `httpx.MockTransport`, ephemeral RSA keys).
- Preserve backward compatibility for existing migrations (`db/migrations/*.sql` are append-only and immutable once merged).

## Migrations Must Keep the Previous Version Working

Deployments apply new migrations and never undo them, so going back to the previous image only works if that version still runs on the new schema. On a pull request, CI runs `tools/check_new_migrations.py` on the migration files it adds and fails on statements such as dropping or renaming a table or column, changing a column type, adding a required column without a default, or adding a constraint. Tables created in the same pull request are exempt. Run it locally on your committed changes with:

```bash
tools/check_new_migrations.py origin/main
```

Prefer two releases: stop using the column first, drop it later. If a statement cannot wait, give the reason in a comment right before it. CI then passes with a warning, and the owner must confirm the statement right before merging:

```sql
-- breaks-previous-version: the column has been unused since the last release
ALTER TABLE documents DROP COLUMN old_name;
```

The check reads statements without running them. It looks inside `DO` blocks, where it can miss SQL assembled from variables, but not inside function bodies. It does not judge changed policies, triggers, revoked privileges, the `CHECK` of a new column, or edits to existing files.

## Optional: Stop a Push That Contains Private Words

`tools/check_private_words.py` looks for words from your own list (names, email addresses, hostnames, home directory paths) in the commits you are about to push: added lines, new file names, commit messages, and branch and tag names. It is not enabled for anyone by default.

1. Create `~/.config/knowgate/private-words.txt` with one word or phrase per line, or point `KNOWGATE_PRIVATE_WORDS` at another file. Keep it outside the repository. A missing or empty list stops the push.
2. Install the check as this clone's pre-push hook, which covers all of its worktrees. If the first command prints a path, you already have a hook; call the script from that hook instead of copying over it. If you set `core.hooksPath`, the hook also runs in every other repository that uses that directory.
   ```bash
   ls "$(git rev-parse --git-path hooks)/pre-push"
   cp tools/check_private_words.py "$(git rev-parse --git-path hooks)/pre-push"
   ```
   Copy it again when the script changes.
3. Check a pull request title and body before posting them:
   ```bash
   tools/check_private_words.py --text title.txt body.md
   ```

The check only finds words on your list, written on a single line of UTF-8 text. It does not look at commit author names and emails, or inside images and compressed files, and `git push --no-verify` skips it. Commits recorded locally as already on that remote are skipped, so if you point a remote at a different repository, add it under a new remote name instead. Moving a file that contains a listed word counts as adding it.
