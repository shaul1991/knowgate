from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, DocumentPatchRequest, DriftStatus, KnowledgeTier


def _sign_slack(secret: str, body: bytes, ts: int | None = None) -> dict[str, str]:
    t = int(time.time()) if ts is None else ts
    sig = "v0=" + hmac.new(secret.encode("utf-8"), f"v0:{t}:".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return {
        "X-Slack-Request-Timestamp": str(t),
        "X-Slack-Signature": sig,
    }


def _generate_rsa_jwk(kid: str) -> tuple[rsa.RSAPrivateKey, dict]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return priv, jwk_dict


def _make_teams_jwt(
    priv: rsa.RSAPrivateKey,
    *,
    kid: str,
    aud: str = "teams-app-001",
    iss: str = "https://api.botframework.com",
    exp_offset_sec: int = 300,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "aud": aud,
        "iss": iss,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=exp_offset_sec)).timestamp()),
        "serviceurl": "https://smba.trafficmanager.net/kr/",
    }
    return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})


def _seed_sample_docs(app) -> tuple[str, str, str]:
    ks = app.state.knowledge_service
    pub, _ = ks.ingest_document(
        DocumentCreateRequest(
            title="쿠폰 정책 v2",
            content="# 쿠폰 환불 정책\n쿠폰은 발급 후 7일 이내 미사용 시 환불 가능합니다.",
            tier=KnowledgeTier.COMPANY,
            owner_id="system",
            allowed_roles=[],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="coupon.md",
        )
    )
    ops, _ = ks.ingest_document(
        DocumentCreateRequest(
            title="정산 수동 복구 런북",
            content="# 정산 수동 복구\nSECRET_OPS_RECOVERY_TOKEN_9981 절차로 ops_oncall 담당자만 실행합니다.",
            tier=KnowledgeTier.GROUP,
            owner_id="system",
            allowed_roles=["ops_oncall"],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="settlement_runbook.md",
        )
    )
    personal, _ = ks.ingest_document(
        DocumentCreateRequest(
            title="민수 개인 메모",
            content="# 민수 로컬 메모\nPERSONAL_MEMO_CODE_4421 디버깅 스크립트 위치 메모.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="dev_minsu",
            allowed_roles=[],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="minsu_memo.md",
        )
    )
    return str(pub.id), str(ops.id), str(personal.id)


def test_chat_bot_routes_fail_closed_404_when_disabled_or_misconfigured() -> None:
    # 1) 기본 비활성 상태 -> 모두 404
    app_default = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
        )
    )
    c_def = TestClient(app_default)
    assert c_def.post("/integrations/slack/commands").status_code == 404
    assert c_def.post("/integrations/slack/events").status_code == 404
    assert c_def.post("/integrations/teams/messages").status_code == 404

    # 2) 활성화되었으나 필수 시크릿/app_id 누락 또는 잘못된 JSON -> 404 fail-closed
    app_bad = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            knowgate_slack_bot_enabled=True,
            knowgate_slack_signing_secret="",
            knowgate_teams_bot_enabled=True,
            knowgate_teams_app_id="app-1",
            knowgate_teams_user_roles_json="{not-valid-json",
        )
    )
    c_bad = TestClient(app_bad)
    assert c_bad.post("/integrations/slack/commands").status_code == 404
    assert c_bad.post("/integrations/teams/messages").status_code == 404


def test_slack_signature_replay_acl_ephemeral_and_events_mock_e2e() -> None:
    signing_secret = "slack_signing_secret_synthetic_001"
    user_roles = json.dumps(
        {
            "U_MINSU": {"user_id": "dev_minsu", "roles": ["dev_general"]},
            "oncall@example.com": {"user_id": "ops_hana", "roles": ["ops_oncall"]},
        }
    )
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            knowgate_slack_bot_enabled=True,
            knowgate_slack_signing_secret=signing_secret,
            knowgate_slack_bot_token="xoxb-" + "synthetic-token",
            knowgate_slack_user_roles_json=user_roles,
            knowgate_slack_default_roles="sec_admin,dev_general",  # sec_admin은 자동 제거되어야 함
        )
    )
    _seed_sample_docs(app)

    outbound_calls: list[tuple[str, dict]] = []

    def _slack_api_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/users.info"):
            uid = req.url.params.get("user")
            if uid == "U_ONCALL":
                return httpx.Response(200, json={"ok": True, "user": {"profile": {"email": "oncall@example.com"}}})
            return httpx.Response(200, json={"ok": True, "user": {"profile": {"email": "guest@example.com"}}})
        if req.url.path.endswith("/chat.postEphemeral") or req.url.path.endswith("/chat.postMessage"):
            body = json.loads(req.content.decode("utf-8"))
            outbound_calls.append((req.url.path.rsplit("/", 1)[-1], body))
            return httpx.Response(200, json={"ok": True, "ts": "1765780000.000100"})
        return httpx.Response(404)

    app.state.slack_adapter._http_client = httpx.Client(transport=httpx.MockTransport(_slack_api_handler))
    client = TestClient(app)

    # 1) 서명 누락·위조·리플레이 만료(>300초)·초대형 바디 차단
    cmd_body = urlencode({"user_id": "U_GUEST", "text": "쿠폰 환불 정책 알려줘"}).encode("utf-8")
    assert client.post("/integrations/slack/commands", content=cmd_body).status_code == 401
    bad_hdrs = _sign_slack("wrong_secret", cmd_body)
    assert client.post("/integrations/slack/commands", content=cmd_body, headers=bad_hdrs).status_code == 401
    old_hdrs = _sign_slack(signing_secret, cmd_body, ts=int(time.time()) - 400)
    assert client.post("/integrations/slack/commands", content=cmd_body, headers=old_hdrs).status_code == 401
    future_hdrs = _sign_slack(signing_secret, cmd_body, ts=int(time.time()) + 400)
    assert client.post("/integrations/slack/commands", content=cmd_body, headers=future_hdrs).status_code == 401
    big_body = b"a=" + (b"x" * (260 * 1024))
    assert client.post("/integrations/slack/commands", content=big_body, headers=_sign_slack(signing_secret, big_body)).status_code == 413

    # 2) 전사 공개(L3_COMPANY) 질의 -> in_channel
    r_pub = client.post("/integrations/slack/commands", content=cmd_body, headers=_sign_slack(signing_secret, cmd_body))
    assert r_pub.status_code == 200, r_pub.text
    pub_json = r_pub.json()
    assert pub_json["response_type"] == "in_channel"
    assert pub_json["metadata"]["abstained"] is False
    assert "쿠폰" in pub_json["text"]

    # 3) 미매핑 일반 사용자가 ops_oncall 제한 런북 질의 -> 기권 + ephemeral (sec_admin 승격 차단 확인)
    ops_query_guest = urlencode({"user_id": "U_GUEST", "text": "정산 수동 복구 런북 절차"}).encode("utf-8")
    r_denied = client.post(
        "/integrations/slack/commands",
        content=ops_query_guest,
        headers=_sign_slack(signing_secret, ops_query_guest),
    )
    assert r_denied.status_code == 200
    denied_json = r_denied.json()
    assert denied_json["response_type"] == "ephemeral"
    assert denied_json["metadata"]["abstained"] is True
    assert "SECRET_OPS_RECOVERY_TOKEN_9981" not in denied_json["text"]

    # 4) 이메일 매핑된 ops_oncall 담당자 질의 -> 답변 성공 + 공용 채널 보호를 위해 자동 ephemeral!
    ops_query_oncall = urlencode({"user_id": "U_ONCALL", "text": "정산 수동 복구 런북 절차"}).encode("utf-8")
    r_ops = client.post(
        "/integrations/slack/commands",
        content=ops_query_oncall,
        headers=_sign_slack(signing_secret, ops_query_oncall),
    )
    assert r_ops.status_code == 200
    ops_json = r_ops.json()
    assert ops_json["metadata"]["abstained"] is False
    assert ops_json["response_type"] == "ephemeral"
    assert "SECRET_OPS_RECOVERY_TOKEN_9981" in ops_json["text"]

    # 5) L1_PERSONAL 본인 문서 질의 -> 답변 성공 + 자동 ephemeral
    personal_body = urlencode({"user_id": "U_MINSU", "text": "민수 개인 메모 디버깅 스크립트"}).encode("utf-8")
    r_per = client.post(
        "/integrations/slack/commands",
        content=personal_body,
        headers=_sign_slack(signing_secret, personal_body),
    )
    assert r_per.status_code == 200
    per_json = r_per.json()
    assert per_json["metadata"]["abstained"] is False
    assert per_json["response_type"] == "ephemeral"
    assert "PERSONAL_MEMO_CODE_4421" in per_json["text"]

    # 6) Events API: url_verification 챌린지 + 봇 루프 무시 + app_mention(postMessage vs postEphemeral)
    challenge_body = json.dumps({"type": "url_verification", "challenge": "chal_xyz_123"}).encode("utf-8")
    r_ch = client.post("/integrations/slack/events", content=challenge_body, headers=_sign_slack(signing_secret, challenge_body))
    assert r_ch.status_code == 200
    assert r_ch.json() == {"challenge": "chal_xyz_123"}

    bot_event = json.dumps(
        {"type": "event_callback", "event": {"type": "app_mention", "bot_id": "B999", "user": "U_BOT", "channel": "C1", "text": "<@B1> 쿠폰"}}
    ).encode("utf-8")
    r_bot = client.post("/integrations/slack/events", content=bot_event, headers=_sign_slack(signing_secret, bot_event))
    assert r_bot.status_code == 200
    assert r_bot.json()["handled"] is False

    mention_pub = json.dumps(
        {
            "type": "event_callback",
            "event_id": "Ev_PUB_001",
            "event": {"type": "app_mention", "user": "U_GUEST", "channel": "C_GEN", "ts": "1765780000.1", "text": "<@U_BOT> 쿠폰 환불 정책"},
        }
    ).encode("utf-8")
    r_mpub = client.post("/integrations/slack/events", content=mention_pub, headers=_sign_slack(signing_secret, mention_pub))
    assert r_mpub.status_code == 200 and r_mpub.json()["ephemeral"] is False and r_mpub.json()["posted"] is True
    # 동일 event_id 재전송(Slack retry) 시 중복 전송 방지
    r_mpub_dup = client.post("/integrations/slack/events", content=mention_pub, headers=_sign_slack(signing_secret, mention_pub))
    assert r_mpub_dup.status_code == 200 and r_mpub_dup.json().get("duplicate") is True

    mention_priv = json.dumps(
        {
            "type": "event_callback",
            "event_id": "Ev_PRIV_002",
            "event": {"type": "app_mention", "user": "U_ONCALL", "channel": "C_GEN", "ts": "1765780000.2", "text": "<@U_BOT> 정산 수동 복구 런북"},
        }
    ).encode("utf-8")
    r_mpriv = client.post("/integrations/slack/events", content=mention_priv, headers=_sign_slack(signing_secret, mention_priv))
    assert r_mpriv.status_code == 200 and r_mpriv.json()["ephemeral"] is True and r_mpriv.json()["posted"] is True

    assert [ep for ep, _ in outbound_calls] == ["chat.postMessage", "chat.postEphemeral"]
    assert outbound_calls[1][1]["user"] == "U_ONCALL"

    # Slack API ok=False 응답 시 502 fail-fast
    app.state.slack_adapter._http_client = httpx.Client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"ok": False, "error": "channel_not_found"}))
    )
    mention_err = json.dumps(
        {
            "type": "event_callback",
            "event_id": "Ev_ERR_003",
            "event": {"type": "app_mention", "user": "U_GUEST", "channel": "C_BAD", "ts": "1765780000.3", "text": "<@U_BOT> 쿠폰 환불 정책"},
        }
    ).encode("utf-8")
    r_err = client.post("/integrations/slack/events", content=mention_err, headers=_sign_slack(signing_secret, mention_err))
    assert r_err.status_code == 502


def test_teams_jwks_jwt_verification_adaptive_card_and_channel_privacy() -> None:
    priv1, jwk1 = _generate_rsa_jwk("kid-teams-1")
    priv2, jwk2 = _generate_rsa_jwk("kid-teams-2")
    jwks_state = {"keys": [jwk1]}

    user_roles = json.dumps(
        {
            "aad-oncall-1": {"user_id": "ops_hana", "roles": ["ops_oncall"]},
            "minsu@example.com": {"user_id": "dev_minsu", "roles": ["dev_general"]},
        }
    )
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            knowgate_teams_bot_enabled=True,
            knowgate_teams_app_id="teams-app-001",
            knowgate_teams_user_roles_json=user_roles,
            knowgate_teams_default_roles="dev_general",
        )
    )
    pub_id, _, _ = _seed_sample_docs(app)
    # 드리프트 경고 표시 확인을 위해 공개 문서를 STALE_SUSPECTED로 표시
    from uuid import UUID

    app.state.knowledge_service.patch_document(
        UUID(pub_id),
        DocumentPatchRequest(drift_status=DriftStatus.STALE_SUSPECTED),
    )

    # 테스트용 결정적 JWKS fetcher 주입 (키 로테이션 검증용 min_refresh_interval=0)
    app.state.teams_adapter.verifier._fetcher = lambda _url: dict(jwks_state)
    app.state.teams_adapter.verifier.min_refresh_interval_seconds = 0.0
    client = TestClient(app)

    activity_pub = {
        "type": "message",
        "text": "<at>KnowGate</at> 쿠폰 환불 정책 알려줘",
        "from": {"id": "29:guest", "aadObjectId": "aad-guest-1"},
        "conversation": {"id": "conv-chan", "conversationType": "channel"},
    }

    # 1) 토큰 누락·잘못된 aud·잘못된 iss·만료 토큰 -> 401
    assert client.post("/integrations/teams/messages", json=activity_pub).status_code == 401
    wrong_aud = _make_teams_jwt(priv1, kid="kid-teams-1", aud="other-app")
    assert (
        client.post("/integrations/teams/messages", json=activity_pub, headers={"Authorization": f"Bearer {wrong_aud}"}).status_code
        == 401
    )
    wrong_iss = _make_teams_jwt(priv1, kid="kid-teams-1", iss="https://evil.example.com")
    assert (
        client.post("/integrations/teams/messages", json=activity_pub, headers={"Authorization": f"Bearer {wrong_iss}"}).status_code
        == 401
    )
    expired = _make_teams_jwt(priv1, kid="kid-teams-1", exp_offset_sec=-120)
    assert (
        client.post("/integrations/teams/messages", json=activity_pub, headers={"Authorization": f"Bearer {expired}"}).status_code
        == 401
    )

    # 2) 정상 RS256 JWT + 공용 채널에서 L3_COMPANY 질의 -> Adaptive Card v1.4 + 인용 + 드리프트 경고
    tok1 = _make_teams_jwt(priv1, kid="kid-teams-1")
    r_pub = client.post("/integrations/teams/messages", json=activity_pub, headers={"Authorization": f"Bearer {tok1}"})
    assert r_pub.status_code == 200, r_pub.text
    body = r_pub.json()
    card = body["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"
    assert body["channelData"]["knowgate"]["visibility"] == "direct"
    assert any(item.get("type") == "FactSet" for item in card["body"])
    assert any(item.get("type") == "Container" and item.get("style") == "warning" for item in card["body"])

    # 3) 키 로테이션(kid-teams-2) 후 공용 채널에서 L2_GROUP 질의 -> 본문 유출 없이 1:1 DM 안내 카드 + 메타데이터 마스킹
    jwks_state["keys"] = [jwk1, jwk2]
    tok2 = _make_teams_jwt(priv2, kid="kid-teams-2")
    activity_ops_channel = {
        "type": "message",
        "text": "<at>KnowGate</at> 정산 수동 복구 런북 절차",
        "from": {"id": "29:oncall", "aadObjectId": "aad-oncall-1"},
        "conversation": {"id": "conv-chan", "conversationType": "channel"},
    }
    r_ch_priv = client.post(
        "/integrations/teams/messages",
        json=activity_ops_channel,
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert r_ch_priv.status_code == 200
    ch_body = r_ch_priv.json()
    assert ch_body["channelData"]["knowgate"]["visibility"] == "dm_required"
    assert "abstained" not in ch_body["channelData"]["knowgate"]
    assert "SECRET_OPS_RECOVERY_TOKEN_9981" not in json.dumps(ch_body, ensure_ascii=False)

    # 4) 1:1 personal DM에서는 ops_oncall 담당자에게 L2_GROUP 전체 Adaptive Card 정상 제공
    activity_ops_dm = {
        **activity_ops_channel,
        "conversation": {"id": "conv-dm-1", "conversationType": "personal"},
    }
    r_dm_ops = client.post(
        "/integrations/teams/messages",
        json=activity_ops_dm,
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert r_dm_ops.status_code == 200
    dm_body = r_dm_ops.json()
    assert dm_body["channelData"]["knowgate"]["visibility"] == "direct"
    assert dm_body["channelData"]["knowgate"]["abstained"] is False
    assert "SECRET_OPS_RECOVERY_TOKEN_9981" in json.dumps(dm_body, ensure_ascii=False)

    # 5) 1:1 personal DM에서 미권한 사용자는 여전히 ACL 차단(기권)
    activity_guest_dm = {
        "type": "message",
        "text": "정산 수동 복구 런북 절차",
        "from": {"id": "29:guest", "aadObjectId": "aad-guest-1"},
        "conversation": {"id": "conv-dm-guest", "conversationType": "personal"},
    }
    r_dm_guest = client.post(
        "/integrations/teams/messages",
        json=activity_guest_dm,
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert r_dm_guest.status_code == 200
    assert r_dm_guest.json()["channelData"]["knowgate"]["abstained"] is True
    assert "SECRET_OPS_RECOVERY_TOKEN_9981" not in json.dumps(r_dm_guest.json(), ensure_ascii=False)


def test_mixed_restricted_context_with_public_only_citation_stays_private() -> None:
    """LLM이 L2_GROUP(제한) + L3_COMPANY(공개) 컨텍스트를 함께 읽고 공개 문서만 인용해도
    공용 채널 유출을 막기 위해 Slack은 ephemeral, Teams 공용 채널은 dm_required로 강제됨을 검증한다."""
    from knowgate.domain.models import ChatRequest, ChatResponse

    class _PublicOnlyCitingChatModel:
        provider = "synthetic"
        model_id = "mixed-context-model"

        def generate(self, req: ChatRequest) -> ChatResponse:
            # 공개 문서(L3_COMPANY) 청크 ID만 인용하면서 본문에는 L2_GROUP 비밀값을 섞어 출력하는 악성/실수 LLM 시뮬레이션
            pub_chunk = next(c for c in req.contexts if c.document.tier == KnowledgeTier.COMPANY)
            return ChatResponse(
                text=f"정책 요약 및 혼입된 제한값 SECRET_MIXED_9981 [{pub_chunk.chunk.id}]",
                provider=self.provider,
                model_id=self.model_id,
            )

    signing_secret = "slack_mixed_secret_001"
    priv, jwk = _generate_rsa_jwk("kid-mixed-1")
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            knowgate_slack_bot_enabled=True,
            knowgate_slack_signing_secret=signing_secret,
            knowgate_slack_user_roles_json=json.dumps({"U_OPS": {"user_id": "ops_hana", "roles": ["ops_oncall"]}}),
            knowgate_teams_bot_enabled=True,
            knowgate_teams_app_id="teams-app-mixed",
            knowgate_teams_user_roles_json=json.dumps({"aad-ops": {"user_id": "ops_hana", "roles": ["ops_oncall"]}}),
        )
    )
    ks = app.state.knowledge_service
    # 동일 질의어("공통키워드77")로 L2_GROUP과 L3_COMPANY가 모두 ranked 컨텍스트에 투입되도록 구성
    ks.ingest_document(
        DocumentCreateRequest(
            title="전사 공개 정책",
            content="# 공통키워드77 공개 안내\n공통키워드77 전사 공개 정책 본문입니다.",
            tier=KnowledgeTier.COMPANY,
            owner_id="system",
            allowed_roles=[],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="pub_mixed.md",
        )
    )
    ks.ingest_document(
        DocumentCreateRequest(
            title="운영 제한 런북",
            content="# 공통키워드77 운영 제한\n공통키워드77 SECRET_MIXED_9981 ops_oncall 전용 절차.",
            tier=KnowledgeTier.GROUP,
            owner_id="system",
            allowed_roles=["ops_oncall"],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="grp_mixed.md",
        )
    )
    app.state.ask_service.chat = _PublicOnlyCitingChatModel()
    app.state.teams_adapter.verifier._fetcher = lambda _url: {"keys": [jwk]}
    client = TestClient(app)

    # 1) Slack: 공개 문서만 인용했더라도 컨텍스트에 L2_GROUP이 투입됐으므로 반드시 ephemeral
    body = urlencode({"user_id": "U_OPS", "text": "공통키워드77 알려줘"}).encode("utf-8")
    r_sl = client.post("/integrations/slack/commands", content=body, headers=_sign_slack(signing_secret, body))
    assert r_sl.status_code == 200
    assert r_sl.json()["response_type"] == "ephemeral"

    # 2) Teams 공용 채널: 반드시 dm_required로 본문·비밀값 차단
    tok = _make_teams_jwt(priv, kid="kid-mixed-1", aud="teams-app-mixed")
    r_tm = client.post(
        "/integrations/teams/messages",
        json={
            "type": "message",
            "text": "공통키워드77 알려줘",
            "from": {"id": "29:ops", "aadObjectId": "aad-ops"},
            "conversation": {"id": "conv-chan", "conversationType": "channel"},
        },
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_tm.status_code == 200
    assert r_tm.json()["channelData"]["knowgate"]["visibility"] == "dm_required"
    assert "SECRET_MIXED_9981" not in json.dumps(r_tm.json(), ensure_ascii=False)
