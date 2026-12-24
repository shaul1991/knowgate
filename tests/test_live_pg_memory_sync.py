"""The GitHub checks of save_memory on PostgreSQL, where the comparison runs inside the save transaction."""

from collections.abc import Callable

import pytest

from test_live_pg_hardening import ADMIN_URL, LiveEnv, _admin, _apply_all_twice, live  # noqa: F401 - pytest fixture
from test_memory_github_sync import (
    Env,
    FakeGitHub,
    check_classifier_failure_holds_commits_until_reviewed,
    check_conflict_writes_nothing_and_can_be_accepted,
    github,  # noqa: F401 - pytest fixture
)

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Requires disposable PostgreSQL")


@pytest.mark.parametrize(
    "check", [check_conflict_writes_nothing_and_can_be_accepted, check_classifier_failure_holds_commits_until_reviewed]
)
def test_github_checks_on_postgres(live: LiveEnv, github: FakeGitHub, check: Callable[[Env], None]) -> None:  # noqa: F811
    with _admin(live.plain_db) as conn:
        _apply_all_twice(conn)
        conn.execute("DELETE FROM documents")  # each check starts without earlier notes
    with PostgresKnowledgeRepository(live.app_url(live.plain_db)) as repo:
        check(Env(repo, github))
