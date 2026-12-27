"""RustSSO 콘솔 RP 어댑터 테스트. 키는 매번 새로 만들고, 네트워크는 MockTransport로만 흉내 낸다."""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import FrozenInstanceError, replace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from knowgate.auth import rustsso_oidc as rp
from knowgate.auth.oidc import pkce_s256_challenge

ISSUER = "https://idp.example.com/realms/test"
CLIENT_ID = "console-client"
BASE_URL = "https://console.example.com"
SUB = "3f0c8a52-6a0e-4b57-9d0b-0d6f5f1f2a11"
OTHER_SUB = "7f1c8a52-6a0e-4b57-9d0b-0d6f5f1f2a22"
NOW = 1_800_000_000
NONCE = "nonce-value"
ROW = {
    **{"iss": ISSUER, "sub": SUB, "tenant_id": "tenant-a", "user_id": "owner"},
    **{"local_email": "owner@example.com", "permissions": ["status.read"], "version": 1},
}


class Key:
    """임시 서명 키 하나와 그 공개 JWK."""

    def __init__(self, kid: str, alg: str = "EdDSA") -> None:
        self.kid, self.alg = kid, alg
        if alg == "EdDSA":
            self.private = ed25519.Ed25519PrivateKey.generate()
            jwk = jwt.algorithms.OKPAlgorithm.to_jwk(self.private.public_key())
        elif alg == "ES256":
            self.private = ec.generate_private_key(ec.SECP256R1())
            jwk = jwt.algorithms.ECAlgorithm.to_jwk(self.private.public_key())
        else:
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key())
        self.jwk = {**json.loads(jwk), "kid": kid, "alg": alg, "use": "sig"}

    def sign(self, claims: dict, **headers: object) -> str:
        return jwt.encode(claims, self.private, algorithm=self.alg, headers={"kid": self.kid, **headers})


class Issuer:
    """가짜 RustSSO. 받은 요청을 기록하고, 응답은 테스트가 바꿀 수 있다."""

    def __init__(self, *keys: Key) -> None:
        self.keys = list(keys)
        self.discovery = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/oauth2/authorize",
            "token_endpoint": f"{ISSUER}/oauth2/token",
            "revocation_endpoint": f"{ISSUER}/oauth2/revoke",
            "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        }
        self.token_response: dict = {}
        self.overrides: dict[str, httpx.Response | Exception] = {}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        name = request.url.path.rsplit("/", 1)[-1]
        override = self.overrides.get(name)
        if isinstance(override, Exception):
            raise override
        if override is not None:
            return override
        body = {
            "openid-configuration": self.discovery,
            "jwks.json": {"keys": [key.jwk for key in self.keys]},
            "token": self.token_response,
            "revoke": {},
        }[name]
        return httpx.Response(200, json=body)

    def forms(self, name: str) -> list[dict[str, list[str]]]:
        return [parse_qs(r.content.decode()) for r in self.requests if r.url.path.endswith(f"/{name}")]

    def count(self, name: str) -> int:
        return sum(r.url.path.endswith(f"/{name}") for r in self.requests)


class Env:
    def __init__(self, *keys: Key, rows: list[dict] | None = None) -> None:
        self.now, self.ticks = float(NOW), 1000.0
        self.issuer = Issuer(*keys)
        self.config = make_config([ROW] if rows is None else rows)
        self.client = rp.RustSsoOidcClient(
            self.config,
            # 주입한 클라이언트가 리다이렉트를 따르게 되어 있어도 어댑터가 막아야 한다.
            http_client=httpx.Client(transport=httpx.MockTransport(self.issuer), follow_redirects=True),
            clock=lambda: self.now,
            monotonic=lambda: self.ticks,
        )


def make_config(rows: list[dict], **changes: object) -> rp.RustSsoConsoleConfig:
    values = {"issuer": ISSUER, "client_id": CLIENT_ID, "public_base_url": BASE_URL, **changes}
    return rp.RustSsoConsoleConfig(bindings=rp.parse_subject_map(json.dumps(rows)), **values)


def id_claims(**changes: object) -> dict:
    claims = {
        **{"iss": ISSUER, "sub": SUB, "aud": CLIENT_ID, "sid": "session-1"},
        **{"iat": NOW - 1, "exp": NOW + 300, "auth_time": NOW - 60},
        **{"nonce": NONCE, "locale": "ko", "token_use": "id"},
    }
    return without_missing({**claims, **changes})


def logout_claims(**changes: object) -> dict:
    claims = {
        **{"iss": ISSUER, "sub": SUB, "aud": CLIENT_ID, "sid": "session-1"},
        **{"iat": NOW - 1, "exp": NOW + 120, "jti": "logout-1"},
        "events": {rp.BACKCHANNEL_LOGOUT_EVENT: {}},
    }
    return without_missing({**claims, **changes})


MISSING = object()


def without_missing(claims: dict) -> dict:
    return {name: value for name, value in claims.items() if value is not MISSING}


def refused(reason: str):
    return pytest.raises(rp.RustSsoAuthError, match=f"^{reason}$")


def b64(data: bytes | dict) -> str:
    raw = json.dumps(data).encode() if isinstance(data, dict) else data
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def key() -> Key:
    return Key("ed-1")


@pytest.fixture
def env(key: Key) -> Env:
    return Env(key)


# --- 설정과 신원 표 ---------------------------------------------------------------------------


def load(**changes: object) -> rp.RustSsoConsoleConfig | None:
    values = {
        "enabled": True,
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "public_base_url": BASE_URL,
        "subject_map_json": json.dumps([ROW]),
        **changes,
    }
    return rp.load_console_config(**values)


def test_valid_config_is_frozen_and_derives_every_endpoint_from_the_issuer() -> None:
    config = load()
    assert config is not None
    assert config.redirect_uri == f"{BASE_URL}/auth/oidc/callback"
    assert config.jwks_uri == f"{ISSUER}/.well-known/jwks.json"
    binding = config.binding_for(ISSUER, SUB)
    assert binding is not None
    assert (binding.tenant_id, binding.user_id, binding.version) == ("tenant-a", "owner", 1)
    assert binding.permissions == frozenset({"status.read"})
    assert config.binding_for(ISSUER, OTHER_SUB) is None
    assert config.binding_for("https://other.example.com", SUB) is None
    with pytest.raises(FrozenInstanceError):
        config.issuer = "https://other.example.com"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        binding.version = 2  # type: ignore[misc]


@pytest.mark.parametrize("enabled", [False, None, "true", 1])
def test_adapter_is_off_unless_enabled_is_exactly_true(enabled: object) -> None:
    assert load(enabled=enabled) is None


def test_empty_subject_map_is_valid_and_admits_nobody() -> None:
    config = load(subject_map_json="[]")
    assert config is not None and config.binding_for(ISSUER, SUB) is None


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": "http://idp.example.com/realms/test"},
        {"issuer": ISSUER + "/"},
        {"issuer": ISSUER + "?x=1"},
        {"issuer": ISSUER + "#x"},
        {"issuer": "https://user:pw@idp.example.com/realms/test"},
        {"issuer": "https://127.0.0.1/realms/test"},
        {"issuer": "https://idp.example.com:bad/realms/test"},
        {"issuer": ""},
        {"issuer": None},
        {"client_id": " "},
        {"client_id": None},
        {"public_base_url": "http://console.example.com"},
        {"public_base_url": "https://console.example.com/app"},
        {"public_base_url": None},
        {"subject_map_json": None},
        {"subject_map_json": ""},
        {"subject_map_json": "{}"},
        {"subject_map_json": "not json"},
        {"subject_map_json": "[1]"},
        {"subject_map_json": "[" * 200_000},
    ],
)
def test_invalid_settings_disable_only_this_adapter(changes: dict, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR, logger="knowgate.auth.rustsso_oidc"):
        assert load(**changes) is None
    assert "RustSSO console login is disabled" in caplog.text
    assert "user:pw" not in caplog.text


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "https://other.example.com/realms/test"},
        {"iss": "http://idp.example.com/realms/test"},
        {"sub": "not-a-uuid"},
        {"sub": SUB.upper()},
        {"sub": SUB.replace("-", "")},
        {"sub": 1},
        {"tenant_id": ""},
        {"user_id": "has space"},
        {"local_email": "nobody"},
        {"local_email": "a@b@example.com"},
        {"permissions": []},
        {"permissions": "status.read"},
        {"permissions": ["status.read", "status.read"]},
        {"permissions": ["status.read", "status.write"]},
        {"permissions": ["*"]},
        {"permissions": [["status.read"]]},
        {"version": 0},
        {"version": -1},
        {"version": True},
        {"version": "1"},
        {"version": 1.0},
        {"unexpected": "field"},
    ],
)
def test_malformed_binding_rejects_the_whole_map(changes: dict) -> None:
    good = {**ROW, "sub": OTHER_SUB, "user_id": "second"}
    rows = [good, {**ROW, **changes}]
    with pytest.raises(rp.RustSsoConfigError):
        make_config(rows)
    assert load(subject_map_json=json.dumps(rows)) is None


@pytest.mark.parametrize("name", sorted(ROW))
def test_binding_with_a_missing_field_is_rejected(name: str) -> None:
    with pytest.raises(rp.RustSsoConfigError):
        make_config([{k: v for k, v in ROW.items() if k != name}])


def test_duplicate_mappings_are_rejected() -> None:
    with pytest.raises(rp.RustSsoConfigError, match="same subject"):
        make_config([ROW, {**ROW, "user_id": "second"}])
    with pytest.raises(rp.RustSsoConfigError, match="same local user"):
        make_config([ROW, {**ROW, "sub": OTHER_SUB}])
    repeated_key = json.dumps([ROW])[:-2] + f', "sub": "{OTHER_SUB}"}}]'
    with pytest.raises(rp.RustSsoConfigError, match="duplicate keys"):
        rp.parse_subject_map(repeated_key)


# --- 로그인 시작 ------------------------------------------------------------------------------


def test_begin_login_builds_a_public_pkce_request(env: Env) -> None:
    flow, url = env.client.begin_login()
    query = {name: values[0] for name, values in parse_qs(urlsplit(url).query).items()}
    assert url.startswith(f"{ISSUER}/oauth2/authorize?")
    assert query == {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": f"{BASE_URL}/auth/oidc/callback",
        "scope": "openid",
        "state": flow.state,
        "nonce": flow.nonce,
        "code_challenge": pkce_s256_challenge(flow.code_verifier),
        "code_challenge_method": "S256",
    }
    assert 43 <= len(flow.code_verifier) <= 128
    assert flow.expires_at == NOW + 300
    assert flow.next_path == "/console/status"
    # verifier는 URL에도 repr에도 나오지 않는다.
    assert flow.code_verifier not in url
    assert not any(secret in repr(flow) for secret in (flow.state, flow.nonce, flow.code_verifier))

    again, _ = env.client.begin_login("/console/status")
    assert not {flow.state, flow.nonce, flow.code_verifier} & {again.state, again.nonce, again.code_verifier}
    assert env.issuer.count("openid-configuration") == 1


@pytest.mark.parametrize(
    "next_path",
    [
        "",
        "//evil.example",
        "///evil.example",
        "https://evil.example/",
        "/\\evil.example",
        "\\\\evil.example",
        "/console/status/../../evil",
        "/console/status?next=//evil.example",
        " /console/status",
        "/console/status\n",
        "/%2f/evil.example",
        "javascript:alert(1)",
        "/approvals",
    ],
)
def test_next_path_outside_the_allowlist_is_refused(env: Env, next_path: str) -> None:
    with refused("invalid_next_path"):
        env.client.begin_login(next_path)
    assert env.issuer.requests == []


@pytest.mark.parametrize("name", ["issuer", "authorization_endpoint", "token_endpoint", "revocation_endpoint", "jwks_uri"])
@pytest.mark.parametrize("value", ["https://evil.example.com/x", "http://idp.example.com/realms/test", None])
def test_discovery_must_match_the_pinned_locations(env: Env, name: str, value: str | None) -> None:
    env.issuer.discovery[name] = value
    with refused("discovery_mismatch"):
        env.client.begin_login()


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"location": "https://evil.example.com/.well-known/openid-configuration"}),
        httpx.Response(500),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, content=b" " * (rp.MAX_RESPONSE_BYTES + 1)),
        httpx.ConnectError("down"),
    ],
)
def test_discovery_failure_closes_and_is_rate_limited(env: Env, response: httpx.Response | Exception) -> None:
    env.issuer.overrides["openid-configuration"] = response
    for _ in range(2):
        with refused("issuer_unavailable"):
            env.client.begin_login()
    # 리다이렉트를 따르지 않고, 실패 직후에는 다시 묻지 않는다.
    assert len(env.issuer.requests) == 1
    del env.issuer.overrides["openid-configuration"]
    env.ticks += rp.MIN_REFRESH_INTERVAL_SECONDS
    env.client.begin_login()


# --- 콜백 파라미터 ----------------------------------------------------------------------------


def make_flow(**changes: object) -> rp.RustSsoLoginFlow:
    values = {
        "issuer": ISSUER,
        "client_id": CLIENT_ID,
        "redirect_uri": f"{BASE_URL}/auth/oidc/callback",
        "state": "state-value",
        "nonce": NONCE,
        "code_verifier": "v" * 64,
        "next_path": "/console/status",
        "expires_at": NOW + 300,
        **changes,
    }
    return rp.RustSsoLoginFlow(**values)


GOOD_PARAMS = [("code", "code-value"), ("state", "state-value"), ("iss", ISSUER)]


def test_valid_callback_returns_the_code_and_ignores_unknown_parameters() -> None:
    config = make_config([ROW])
    assert rp.validate_callback(config, make_flow(), GOOD_PARAMS, now=NOW) == "code-value"
    assert rp.validate_callback(config, make_flow(), [*GOOD_PARAMS, ("extra", "1")], now=NOW) == "code-value"


@pytest.mark.parametrize(
    ("params", "reason"),
    [
        *[([*GOOD_PARAMS, pair], "duplicate_parameter") for pair in GOOD_PARAMS],
        ([*GOOD_PARAMS, ("code", "other")], "duplicate_parameter"),
        ([*GOOD_PARAMS, ("extra", "1"), ("extra", "2")], "duplicate_parameter"),
        ([("code", "c"), ("iss", ISSUER)], "state_mismatch"),
        ([("code", "c"), ("state", ""), ("iss", ISSUER)], "state_mismatch"),
        ([("code", "c"), ("state", "wrong"), ("iss", ISSUER)], "state_mismatch"),
        ([("code", "c"), ("state", "상태"), ("iss", ISSUER)], "state_mismatch"),
        ([("code", "c"), ("state", "state-value")], "issuer_mismatch"),
        ([("code", "c"), ("state", "state-value"), ("iss", ISSUER + "/")], "issuer_mismatch"),
        ([("code", "c"), ("state", "state-value"), ("iss", "https://evil.example.com")], "issuer_mismatch"),
        ([*GOOD_PARAMS, ("error", "access_denied")], "provider_error"),
        ([("error", ""), ("state", "state-value"), ("iss", ISSUER)], "provider_error"),
        ([("state", "state-value"), ("iss", ISSUER)], "missing_code"),
        ([("code", ""), ("state", "state-value"), ("iss", ISSUER)], "missing_code"),
        ([], "state_mismatch"),
    ],
)
def test_bad_callback_is_refused_before_any_request(env: Env, params: list, reason: str) -> None:
    with refused(reason):
        env.client.complete_login(make_flow(), params)
    assert env.issuer.requests == []


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"expires_at": NOW}, "flow_expired"),
        ({"issuer": "https://other.example.com"}, "flow_mismatch"),
        ({"client_id": "other"}, "flow_mismatch"),
        ({"redirect_uri": f"{BASE_URL}/other"}, "flow_mismatch"),
    ],
)
def test_flow_must_be_live_and_belong_to_this_config(changes: dict, reason: str) -> None:
    with refused(reason):
        rp.validate_callback(make_config([ROW]), make_flow(**changes), GOOD_PARAMS, now=NOW)


def test_empty_stored_state_never_matches() -> None:
    params = [("code", "c"), ("state", ""), ("iss", ISSUER)]
    with refused("state_mismatch"):
        rp.validate_callback(make_config([ROW]), make_flow(state=""), params, now=NOW)


# --- 로그인 완료 ------------------------------------------------------------------------------


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_complete_login_exchanges_verifies_maps_and_revokes(alg: str) -> None:
    key = Key("k1", alg)
    env = Env(key)
    env.issuer.token_response = {
        "access_token": "access-secret",
        "refresh_token": "refresh-secret",
        "id_token": key.sign(id_claims()),
        "token_type": "Bearer",
    }
    login = env.client.complete_login(make_flow(), GOOD_PARAMS)
    assert login.identity == rp.RustSsoIdentity(
        issuer=ISSUER, subject=SUB, sid="session-1", auth_time=NOW - 60, issued_at=NOW - 1, expires_at=NOW + 300
    )
    assert login.binding.user_id == "owner"
    assert login.next_path == "/console/status"
    assert login.refresh_outstanding is False
    assert "secret" not in repr(login)
    # 공개 클라이언트: client_secret도 Authorization 헤더도 없다.
    assert env.issuer.forms("token") == [
        {
            "grant_type": ["authorization_code"],
            "code": ["code-value"],
            "redirect_uri": [f"{BASE_URL}/auth/oidc/callback"],
            "client_id": [CLIENT_ID],
            "code_verifier": ["v" * 64],
        }
    ]
    assert env.issuer.forms("revoke") == [{"token": ["refresh-secret"], "client_id": [CLIENT_ID]}]
    assert not any("authorization" in request.headers for request in env.issuer.requests)


def test_login_without_a_refresh_token_revokes_nothing(env: Env, key: Key) -> None:
    env.issuer.token_response = {"access_token": "a", "id_token": key.sign(id_claims())}
    assert env.client.complete_login(make_flow(), GOOD_PARAMS).refresh_outstanding is False
    assert env.issuer.count("revoke") == 0


@pytest.mark.parametrize("failure", [httpx.Response(503), httpx.Response(302), httpx.ReadTimeout("slow refresh-secret")])
def test_unconfirmed_revocation_is_reported_without_leaking_the_token(
    env: Env, key: Key, failure: httpx.Response | Exception, caplog: pytest.LogCaptureFixture
) -> None:
    env.issuer.token_response = {"refresh_token": "refresh-secret", "id_token": key.sign(id_claims())}
    env.issuer.overrides["revoke"] = failure
    assert env.client.complete_login(make_flow(), GOOD_PARAMS).refresh_outstanding is True
    assert "was not confirmed" in caplog.text and "refresh-secret" not in caplog.text


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        (id_claims(sub=OTHER_SUB), "unmapped_subject"),
        (id_claims(nonce="wrong"), "nonce_mismatch"),
        (None, "malformed_token"),
    ],
)
def test_refused_login_still_revokes_the_refresh_token(env: Env, key: Key, claims: dict | None, reason: str) -> None:
    env.issuer.token_response = {"refresh_token": "refresh-secret"}
    if claims is not None:
        env.issuer.token_response["id_token"] = key.sign(claims)
    with refused(reason):
        env.client.complete_login(make_flow(), GOOD_PARAMS)
    assert env.issuer.forms("revoke") == [{"token": ["refresh-secret"], "client_id": [CLIENT_ID]}]


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (httpx.Response(400, json={"error": "invalid_grant"}), "token_exchange_failed"),
        (httpx.Response(307, headers={"location": "https://evil.example.com/token"}), "token_exchange_failed"),
        (httpx.Response(200, json=["x"]), "token_exchange_failed"),
        (httpx.Response(200, content=b'{"id_token":"a","id_token":"b"}'), "token_exchange_failed"),
        (httpx.ConnectError("down"), "issuer_unavailable"),
    ],
)
def test_failed_code_exchange_is_refused(env: Env, response: httpx.Response | Exception, reason: str) -> None:
    env.issuer.overrides["token"] = response
    with refused(reason) as caught:
        env.client.complete_login(make_flow(), GOOD_PARAMS)
    assert env.issuer.count("token") == 1
    # 예외 문맥에도 요청이나 응답 본문이 딸려 가지 않는다.
    assert caught.value.__context__ is None and caught.value.__cause__ is None


def test_slow_drip_response_hits_the_overall_deadline(env: Env) -> None:
    def drip():
        for _ in range(10):
            env.ticks += 1
            yield b" "

    env.issuer.overrides["token"] = httpx.Response(200, content=drip())
    with refused("issuer_unavailable"):
        env.client.complete_login(make_flow(), GOOD_PARAMS)


# --- ID 토큰 ----------------------------------------------------------------------------------


def test_id_token_accepts_single_element_audience_and_optional_claims(env: Env, key: Key) -> None:
    token = key.sign(id_claims(aud=[CLIENT_ID], azp=CLIENT_ID, sid=MISSING, auth_time=MISSING))
    identity = env.client.verify_id_token(token, nonce=NONCE)
    assert (identity.subject, identity.sid, identity.auth_time) == (SUB, None, None)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"token_use": "access"}, "wrong_token_use"),
        ({"token_use": MISSING}, "wrong_token_use"),
        ({"iss": "https://other.example.com"}, "wrong_issuer"),
        ({"iss": ISSUER + "/"}, "wrong_issuer"),
        ({"iss": MISSING}, "wrong_issuer"),
        ({"aud": "other"}, "wrong_audience"),
        ({"aud": [CLIENT_ID, "other"]}, "wrong_audience"),
        ({"aud": [CLIENT_ID, CLIENT_ID]}, "wrong_audience"),
        ({"aud": []}, "wrong_audience"),
        ({"aud": MISSING}, "wrong_audience"),
        ({"azp": "other"}, "wrong_audience"),
        ({"nonce": "wrong"}, "nonce_mismatch"),
        ({"nonce": ""}, "nonce_mismatch"),
        ({"nonce": 1}, "nonce_mismatch"),
        ({"nonce": MISSING}, "nonce_mismatch"),
        ({"exp": NOW}, "expired"),
        ({"iat": NOW - 600, "exp": NOW - 300}, "expired"),
        ({"exp": MISSING}, "invalid_lifetime"),
        ({"exp": str(NOW + 300)}, "invalid_lifetime"),
        ({"exp": NOW + 300.5}, "invalid_lifetime"),
        ({"iat": MISSING}, "invalid_lifetime"),
        ({"iat": True}, "invalid_lifetime"),
        ({"iat": NOW + 31}, "invalid_lifetime"),
        ({"iat": NOW + 20, "exp": NOW + 10}, "invalid_lifetime"),
        ({"nbf": NOW + 31}, "invalid_lifetime"),
        ({"auth_time": NOW + 31}, "invalid_lifetime"),
        ({"auth_time": "now"}, "invalid_lifetime"),
        ({"sub": "owner"}, "invalid_subject"),
        ({"sub": SUB.upper()}, "invalid_subject"),
        ({"sub": f"urn:uuid:{SUB}"}, "invalid_subject"),
        ({"sub": MISSING}, "invalid_subject"),
        ({"sid": ""}, "invalid_session"),
        ({"sid": 7}, "invalid_session"),
    ],
)
def test_id_token_with_a_bad_claim_is_refused(env: Env, key: Key, changes: dict, reason: str) -> None:
    with refused(reason):
        env.client.verify_id_token(key.sign(id_claims(**changes)), nonce=NONCE)


def test_small_clock_skew_applies_to_issue_times_only(env: Env, key: Key) -> None:
    ahead = key.sign(id_claims(iat=NOW + 30, auth_time=NOW + 30, nbf=NOW + 30))
    assert env.client.verify_id_token(ahead, nonce=NONCE).issued_at == NOW + 30


def test_rs256_none_and_hmac_are_refused_without_loading_keys(env: Env, key: Key) -> None:
    rsa_token = Key("ed-1", "RS256").sign(id_claims())
    unsigned = jwt.encode(id_claims(), None, algorithm="none", headers={"kid": "ed-1"})
    # 공개키를 HMAC 비밀로 쓰는 알고리즘 혼동 공격
    hmac_token = jwt.encode(id_claims(), key.jwk["x"] * 2, algorithm="HS256", headers={"kid": "ed-1"})
    for token in (rsa_token, unsigned, hmac_token):
        with refused("algorithm_not_allowed"):
            env.client.verify_id_token(token, nonce=NONCE)
    assert env.issuer.requests == []


def test_algorithm_must_match_the_key_named_by_kid() -> None:
    env = Env(Key("ed-1"), Key("ec-1", "ES256"))
    for token in (Key("ed-1", "ES256").sign(id_claims()), Key("ec-1").sign(id_claims())):
        with refused("algorithm_mismatch"):
            env.client.verify_id_token(token, nonce=NONCE)


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_signature_from_another_key_or_altered_payload_is_refused(alg: str) -> None:
    key = Key("k1", alg)
    env = Env(key)
    with refused("invalid_signature"):
        env.client.verify_id_token(Key("k1", alg).sign(id_claims()), nonce=NONCE)
    head, _, signature = key.sign(id_claims()).split(".")
    with refused("invalid_signature"):
        env.client.verify_id_token(f"{head}.{b64(id_claims(sub=OTHER_SUB))}.{signature}", nonce=NONCE)


@pytest.mark.parametrize("name", ["jku", "x5u", "jwk", "x5c", "crit"])
def test_key_material_in_the_token_header_is_refused(env: Env, name: str) -> None:
    attacker = Key("attacker")
    value = attacker.jwk if name == "jwk" else "https://evil.example.com/jwks.json"
    head = b64({"alg": "EdDSA", "kid": "attacker", name: value})
    signed = f"{head}.{b64(id_claims())}"
    token = f"{signed}.{b64(attacker.private.sign(signed.encode()))}"
    with refused("forbidden_header"):
        env.client.verify_id_token(token, nonce=NONCE)
    assert env.issuer.requests == []


@pytest.mark.parametrize(
    "token",
    [None, 1, b"a.b.c", "", "a", "a.b.c", "a b.c.d", "é.b.c", "x" * (rp.MAX_TOKEN_LENGTH + 1), b64(b"[]") + ".e30.x"],
)
def test_malformed_tokens_are_refused(env: Env, token: object) -> None:
    with refused("malformed_token"):
        env.client.verify_id_token(token, nonce=NONCE)


def test_ambiguous_signed_json_is_refused(env: Env, key: Key) -> None:
    head = b64(b'{"alg":"none","alg":"EdDSA","kid":"ed-1"}')
    with refused("malformed_token"):
        env.client.verify_id_token(f"{head}.e30.x", nonce=NONCE)
    payload = json.dumps(id_claims())[:-1] + f', "sub": "{OTHER_SUB}"}}'
    token = jwt.PyJWS().encode(payload.encode(), key.private, algorithm="EdDSA", headers={"kid": "ed-1"})
    with refused("malformed_token"):
        env.client.verify_id_token(token, nonce=NONCE)


def test_token_types_are_not_interchangeable(env: Env, key: Key) -> None:
    for typ in ("logout+jwt", "at+jwt"):
        with refused("wrong_type"):
            env.client.verify_id_token(key.sign(id_claims(), typ=typ), nonce=NONCE)


# --- JWKS -------------------------------------------------------------------------------------


def test_key_rotation_refreshes_once_and_then_uses_the_cache(env: Env, key: Key) -> None:
    env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)
    rotated = Key("ec-2", "ES256")
    env.issuer.keys = [rotated]
    env.ticks += rp.MIN_REFRESH_INTERVAL_SECONDS
    for _ in range(3):
        env.client.verify_id_token(rotated.sign(id_claims()), nonce=NONCE)
    assert env.issuer.count("jwks.json") == 2
    # 새 문서에서 빠진 키는 바로 믿지 않는다.
    with refused("unknown_key"):
        env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)


def test_unknown_kids_cannot_flood_the_issuer(env: Env, key: Key) -> None:
    env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)
    for round_ in range(3):
        for index in range(5):
            with refused("unknown_key"):
                env.client.verify_id_token(Key(f"unknown-{index}").sign(id_claims()), nonce=NONCE)
        # 그동안에도 아는 키는 계속 통과한다.
        env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)
        assert env.issuer.count("jwks.json") == 1 + round_
        env.ticks += rp.MIN_REFRESH_INTERVAL_SECONDS


def test_expired_jwks_is_reloaded_and_never_served_stale(env: Env, key: Key) -> None:
    token = key.sign(id_claims())
    env.client.verify_id_token(token, nonce=NONCE)
    env.issuer.overrides["jwks.json"] = httpx.Response(503)
    env.ticks += rp.JWKS_TTL_SECONDS - 1
    env.client.verify_id_token(token, nonce=NONCE)
    env.ticks += 1
    for _ in range(2):
        with refused("issuer_unavailable"):
            env.client.verify_id_token(token, nonce=NONCE)
    assert env.issuer.count("jwks.json") == 2
    del env.issuer.overrides["jwks.json"]
    env.ticks += rp.MIN_REFRESH_INTERVAL_SECONDS
    env.client.verify_id_token(token, nonce=NONCE)


def test_failed_refresh_keeps_the_known_keys(env: Env, key: Key) -> None:
    env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)
    env.issuer.overrides["jwks.json"] = httpx.ConnectError("down")
    env.ticks += rp.MIN_REFRESH_INTERVAL_SECONDS
    with refused("issuer_unavailable"):
        env.client.verify_id_token(Key("new").sign(id_claims()), nonce=NONCE)
    env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)


def test_jwks_redirect_is_not_followed(env: Env, key: Key) -> None:
    env.issuer.overrides["jwks.json"] = httpx.Response(302, headers={"location": "https://evil.example.com/jwks.json"})
    with refused("issuer_unavailable"):
        env.client.verify_id_token(key.sign(id_claims()), nonce=NONCE)
    assert [request.url.host for request in env.issuer.requests] == ["idp.example.com"]


def test_token_without_a_kid_is_refused(env: Env, key: Key) -> None:
    with refused("unknown_key"):
        env.client.verify_id_token(jwt.encode(id_claims(), key.private, algorithm="EdDSA"), nonce=NONCE)


def test_parse_jwks_keeps_only_usable_public_keys(key: Key) -> None:
    good = key.jwk
    p384 = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec.generate_private_key(ec.SECP384R1()).public_key()))
    unusable = [
        "text",
        {**good, "kid": ""},
        {**good, "kid": "wrong-alg", "alg": "ES256"},
        {**good, "kid": "encryption", "use": "enc"},
        {**good, "kid": "private", "d": good["x"]},
        {**good, "kid": "short", "x": "AA"},
        {**good, "kid": "not-text", "x": 5},
        {**good, "kid": "list-kty", "kty": ["OKP"]},
        {**p384, "kid": "p384"},
        Key("rsa", "RS256").jwk,
    ]
    keys = rp.parse_jwks({"keys": [*unusable, good]})
    assert {kid: algorithm for kid, (algorithm, _) in keys.items()} == {"ed-1": "EdDSA"}
    for document in (None, [], {}, {"keys": {}}, {"keys": []}, {"keys": unusable}):
        with refused("invalid_jwks"):
            rp.parse_jwks(document)
    # 쓸 수 없는 키라도 kid가 겹치면 어느 쪽을 가리키는지 알 수 없다.
    with refused("invalid_jwks"):
        rp.parse_jwks({"keys": [good, {**Key("rsa", "RS256").jwk, "kid": "ed-1"}]})


# --- 백채널 로그아웃 --------------------------------------------------------------------------


class ReplayStore:
    def __init__(self) -> None:
        self.seen: dict[tuple[str, str], int] = {}

    def __call__(self, issuer: str, jti: str, expires_at: int) -> bool:
        if (issuer, jti) in self.seen:
            return False
        self.seen[issuer, jti] = expires_at
        return True


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_valid_logout_token_is_accepted_once(alg: str) -> None:
    key, store = Key("k1", alg), ReplayStore()
    env = Env(key)
    token = key.sign(logout_claims(), typ="logout+jwt")
    assert env.client.validate_logout_token(token, consume_jti=store) == rp.RustSsoLogout(
        issuer=ISSUER, subject=SUB, sid="session-1", jti="logout-1", issued_at=NOW - 1, expires_at=NOW + 120
    )
    assert store.seen == {(ISSUER, "logout-1"): NOW + 120}
    with refused("replayed_token"):
        env.client.validate_logout_token(token, consume_jti=store)


def test_logout_token_may_name_only_the_subject_or_only_the_session(env: Env, key: Key) -> None:
    by_subject = key.sign(logout_claims(sid=MISSING, jti="a"), typ="logout+jwt")
    by_session = key.sign(logout_claims(sub=MISSING, jti="b"), typ="logout+jwt")
    store = ReplayStore()
    first = env.client.validate_logout_token(by_subject, consume_jti=store)
    second = env.client.validate_logout_token(by_session, consume_jti=store)
    assert (first.subject, first.sid) == (SUB, None)
    assert (second.subject, second.sid) == (None, "session-1")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"nonce": NONCE}, "nonce_forbidden"),
        ({"nonce": None}, "nonce_forbidden"),
        ({"events": MISSING}, "invalid_event"),
        ({"events": {}}, "invalid_event"),
        ({"events": [rp.BACKCHANNEL_LOGOUT_EVENT]}, "invalid_event"),
        ({"events": {"https://example.com/other": {}}}, "invalid_event"),
        ({"events": {rp.BACKCHANNEL_LOGOUT_EVENT: None}}, "invalid_event"),
        ({"events": {rp.BACKCHANNEL_LOGOUT_EVENT: {"x": 1}}}, "invalid_event"),
        ({"sub": MISSING, "sid": MISSING}, "missing_target"),
        ({"sub": "owner"}, "invalid_subject"),
        ({"sub": None}, "invalid_subject"),
        ({"sid": ""}, "invalid_session"),
        ({"jti": MISSING}, "invalid_jti"),
        ({"jti": ""}, "invalid_jti"),
        ({"jti": 5}, "invalid_jti"),
        ({"iss": "https://other.example.com"}, "wrong_issuer"),
        ({"aud": "other"}, "wrong_audience"),
        ({"iat": MISSING}, "invalid_lifetime"),
        ({"iat": NOW + 31}, "invalid_lifetime"),
        ({"exp": MISSING}, "invalid_lifetime"),
        ({"iat": NOW - 300, "exp": NOW - 180}, "expired"),
    ],
)
def test_bad_logout_token_is_refused_before_the_replay_store(env: Env, key: Key, changes: dict, reason: str) -> None:
    store = ReplayStore()
    with refused(reason):
        env.client.validate_logout_token(key.sign(logout_claims(**changes), typ="logout+jwt"), consume_jti=store)
    assert store.seen == {}


def test_logout_token_needs_its_own_type_and_a_trusted_signature(env: Env, key: Key) -> None:
    store = ReplayStore()
    for token, reason in (
        (key.sign(logout_claims()), "wrong_type"),
        (key.sign(id_claims()), "wrong_type"),
        (Key("ed-1").sign(logout_claims(), typ="logout+jwt"), "invalid_signature"),
        (Key("ed-1", "RS256").sign(logout_claims(), typ="logout+jwt"), "algorithm_not_allowed"),
        (jwt.encode(logout_claims(), None, algorithm="none", headers={"typ": "logout+jwt"}), "algorithm_not_allowed"),
    ):
        with refused(reason):
            env.client.validate_logout_token(token, consume_jti=store)
    assert store.seen == {}


def test_replay_hook_must_answer_true_and_its_failure_is_not_swallowed(env: Env, key: Key) -> None:
    token = key.sign(logout_claims(), typ="logout+jwt")
    with refused("replayed_token"):
        env.client.validate_logout_token(token, consume_jti=lambda *_: None)  # type: ignore[arg-type, return-value]

    def broken(*_: object) -> bool:
        raise RuntimeError("store is down")

    with pytest.raises(RuntimeError, match="store is down"):
        env.client.validate_logout_token(token, consume_jti=broken)


def test_default_http_client_is_the_pinned_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """클라이언트를 주입하지 않으면 공인 IP 고정·프록시 차단 클라이언트를 열고, 쓰고 나서 닫는다."""
    issuer, opened = Issuer(), []

    def fake_open(url: str, *, timeout: float, http_client: httpx.Client | None) -> tuple[httpx.Client, bool]:
        assert http_client is None and url.startswith(ISSUER)
        opened.append(httpx.Client(transport=httpx.MockTransport(issuer), timeout=timeout))
        return opened[-1], True

    monkeypatch.setattr(rp, "_open_safe_http_client", fake_open)
    rp.RustSsoOidcClient(make_config([ROW])).begin_login()
    assert len(opened) == 1 and opened[0].is_closed


def test_config_rejects_bindings_that_bypass_the_parser() -> None:
    config = make_config([ROW])
    with pytest.raises(rp.RustSsoConfigError):
        replace(config, bindings=[ROW])  # type: ignore[arg-type]
    with pytest.raises(rp.RustSsoConfigError):
        replace(config.bindings[0], permissions=frozenset({"admin"}))
