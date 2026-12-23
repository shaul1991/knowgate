import json
from datetime import datetime, timezone

import pytest

from knowgate.status.weekly import latest, parse_report


def test_sunday_kst_release_and_iso_rollover():
    before = datetime(2021, 1, 3, 13, 59, tzinfo=timezone.utc)
    release = before.replace(hour=14, minute=0)
    assert latest(before).isoformat() == "2020-12-21"
    assert latest(release).isoformat() == "2020-12-28"
    assert latest(release.replace(hour=15)) == latest(release)
    raw = b'{"week":"2020-W53","execution":"completed"}'
    with pytest.raises(ValueError):
        parse_report("work", raw, before)
    assert parse_report("work", raw, release)[0] == latest(release)


@pytest.mark.parametrize("week", ["2021-W53", "2020-W00", "2020-W1", "9999-W52", 1, None])
def test_bad_week(week):
    with pytest.raises(ValueError):
        parse_report(
            "family", json.dumps(dict(week=week, execution="failed")).encode(), datetime.now(timezone.utc)
        )


def test_duplicate_status():
    with pytest.raises(ValueError):
        parse_report(
            "work", b'{"week":"2020-W53","execution":"failed","execution":"completed"}', datetime.now(timezone.utc)
        )


def test_report_routes_fail_closed():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from fastapi import FastAPI
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
    from knowgate.config import Settings
    from knowgate.status.weekly import register_weekly

    cfg = Settings(
        _env_file=None,
        knowgate_auth_mode="token",
        knowgate_jev_profile="personal",
        knowgate_weekly_owner="owner@example.org",
        knowgate_status_allowed_emails="owner@example.org",
        knowgate_weekly_tenant="personal",
        knowgate_default_tenant="personal",
    )
    service = SimpleNamespace(repo=Mock(spec=PostgresKnowledgeRepository))
    for override in [
        {"knowgate_weekly_owner": ""},
        {"knowgate_jev_profile": "company"},
        {"knowgate_weekly_tenant": "other"},
        {"knowgate_weekly_writers": {"personal": "a" * 64, "work": "a" * 64}},
        {"knowgate_weekly_writers": {"other": "a" * 64}},
    ]:
        service.cfg = cfg.model_copy(update=override)
        app = FastAPI()
        assert register_weekly(app, service, Mock(), {}) is None
        assert not any("weekly" in route.path for route in app.routes)
