import json
import re
import sqlite3

from fastapi.testclient import TestClient

from knowgate.eval.review_web import create_review_app


def test_review_is_scoped_to_an_observation_and_survives_restart(tmp_path):
    cases = tmp_path / "cases.jsonl"
    cases.write_text(json.dumps({
        "id": "case-01", "category": "repository_identification", "user_id": "synthetic",
        "query": "어느 저장소인가요?", "expect_abstain": True, "target_repository": "sample/repo",
        "expected_outcome": "대상을 확인한다.",
        "observations": [
            {"id": "mcp", "label": "MCP", "summary": "답변을 유보했다.", "baseline": "pass"},
            {"id": "client", "label": "Client", "summary": "<script>not markup</script>", "baseline": "fail"},
        ],
    }, ensure_ascii=False), encoding="utf-8")
    database = tmp_path / "private" / "reviews.sqlite3"
    client = TestClient(create_review_app(cases, database), base_url="http://127.0.0.1")
    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert "&lt;script&gt;not markup&lt;/script&gt;" in page.text
    assert client.get("/", headers={"host": "remote.example"}).status_code == 400
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    data = {"csrf": csrf, "verdict": "fail", "issue": "wrong_target", "note": "검토 메모"}
    route = "/cases/case-01/observations/client"
    assert client.post(route, data={**data, "csrf": "invalid"}).status_code == 403
    assert client.post(route, data={**data, "issue": "invalid"}).status_code == 422
    assert client.post("/cases/case-01/observations/unknown", data=data).status_code == 404
    assert client.post(route, data=data, follow_redirects=False).status_code == 303
    response = client.post(route, data={**data, "note": "수정한 메모"})
    assert "판정을 저장했습니다." in response.text
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT observation_id, note FROM reviews").fetchall() == [("client", "수정한 메모")]
    restarted = TestClient(create_review_app(cases, database), base_url="http://127.0.0.1")
    reopened = restarted.get("/")
    assert "수정한 메모" in reopened.text
    assert "내 판정 · 실패" in reopened.text
    assert "내 판정 · 미평가" in reopened.text
