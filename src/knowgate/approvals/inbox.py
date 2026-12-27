"""Personal inbox. Browser identity is necessary but never grants decision authority."""

import hashlib
import hmac
import json
import logging
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import webauthn
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from psycopg import Error as DatabaseError
from starlette.concurrency import run_in_threadpool
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from .browser_push import BrowserPush, InboxStore, digest, encode, subscription
from .inbox_login import COOKIE, SESSION, InboxLogin
from .notifiers import ExpoPushNotifier, ResendEmailNotifier
from .store import (
    ApprovalConflictError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    PostgresApprovalStore,
)

logger = logging.getLogger(__name__)
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'",
}
ASSETS = {
    "": "text/html",
    "style.css": "text/css",
    "inbox.js": "text/javascript",
    "sw.js": "text/javascript",
    "app.webmanifest": "application/manifest+json",
    "icon.svg": "image/svg+xml",
}
UV = UserVerificationRequirement.REQUIRED


class InboxMismatch(RuntimeError):
    """The pepper or passkey pin does not match. Approvals stay closed, nothing else does.

    The message reaches the log and the owner's status page: name settings, never values.
    """


def require(condition):
    if not condition:
        raise HTTPException(403, "Owner verification required")


def configure_inbox(app, cfg, relay, registry):
    tenant, user = cfg.approval_owner_tenant, cfg.approval_owner_user

    def mobile(header):
        if not header:
            raise HTTPException(401, "Missing owner credential")
        token = header.removeprefix("Bearer ")
        require(
            header.startswith("Bearer ")
            and tenant
            and user
            and re.fullmatch(r"kgmobile_[A-Za-z0-9_-]{43,128}", token)
            and token not in registry
            and hmac.compare_digest(
                hashlib.sha256(token.encode()).hexdigest(),
                cfg.approval_mobile_sha256.get_secret_value(),
            )
        )
        return user, tenant

    if not cfg.approval_inbox_enabled:
        return mobile
    origin = relay.public_base_url
    parsed = urlsplit(origin)
    email = cfg.approval_owner_email
    mail = [n for n in relay.notifiers if isinstance(n, ResendEmailNotifier)]
    if not (
        cfg.knowgate_auth_mode == "token"
        and tenant
        and user
        and re.fullmatch(r"[a-zA-Z0-9_+.%-]+@[a-zA-Z0-9.-]+", email)
        and email == cfg.approval_to_email
        and len(mail) == 1
        and mail[0].matches_owner(email)
        and parsed.scheme == "https"
        and parsed.hostname
        and not parsed.username
        and not parsed.password
        and origin == f"https://{parsed.netloc}"
        and (
            not cfg.knowgate_public_base_url
            or origin == cfg.knowgate_public_base_url.rstrip("/")
        )
        and isinstance(relay.store, PostgresApprovalStore)
    ):
        raise RuntimeError("Invalid approval inbox configuration")
    pin = cfg.approval_passkey_pin
    if len(relay._pepper) < 32:
        raise InboxMismatch(
            "APPROVAL_TOKEN_PEPPER (or KNOWGATE_AUTH_PEPPER) must be at least 32 characters"
        )
    if cfg.approval_enrollment and pin:
        raise InboxMismatch(
            "APPROVAL_PASSKEY_PIN must be empty while APPROVAL_ENROLLMENT is on"
        )
    if not cfg.approval_enrollment and not re.fullmatch("[0-9a-f]{64}", pin):
        raise InboxMismatch(
            "APPROVAL_PASSKEY_PIN must be the 64-character fingerprint of the registered passkey"
        )
    db = InboxStore(relay.store, tenant, user, relay._pepper)
    try:
        # Only a mismatch is caught. A database failure must still stop startup.
        registered = db.get("credential", pin) if pin else db.registration()
    except InvalidToken:
        raise InboxMismatch(
            "The stored passkey cannot be decrypted: APPROVAL_TOKEN_PEPPER "
            "(or KNOWGATE_AUTH_PEPPER) is not the one it was registered with"
        ) from None
    if pin and (not registered or digest(registered) != pin):
        raise InboxMismatch(
            "Pinned passkey not found: no live record of APPROVAL_OWNER_TENANT and "
            "APPROVAL_OWNER_USER matches APPROVAL_PASSKEY_PIN"
        )
    mobile_hash = cfg.approval_mobile_sha256.get_secret_value()
    relay.store.mobile_binding = (
        relay.hash_token("expo:" + mobile_hash)
        if re.fullmatch("[0-9a-f]{64}", mobile_hash)
        else ""
    )
    for notifier in relay.notifiers:
        if isinstance(notifier, ExpoPushNotifier):
            notifier.retire_device = relay.store.retire_device
    # Enrollment must not strand an existing owner without a decision path.
    relay.inbox_url = "" if cfg.approval_enrollment else origin + "/inbox/"
    relay.browser_push = BrowserPush(db, cfg)
    app.state.approval_inbox = True
    login = InboxLogin(db, mail[0], relay, origin, email, cfg.approval_passkey_pin)
    login.revoke_other_scopes()
    register(app, relay, login, cfg, db, origin, parsed.hostname)
    return mobile


def summary(record):
    try:
        host = (
            urlsplit(
                record.target if "://" in record.target else "//" + record.target
            ).hostname
            or ""
        )
        host = host.encode("idna").decode()
    except (ValueError, UnicodeError):
        host = ""
    return {
        "id": str(record.id),
        "target": host if re.fullmatch(r"[a-z0-9.-]{1,253}", host) else "—",
        "requester": re.sub(r"[^\w .-]", "", record.requester)[:64],
        "mode": record.mode,
        "expires": int(record.expires_at.timestamp()),
    }


def execution_waits(cycle, tenant, user):
    """Tasks waiting for the owner's decision, or None if they cannot be read now.

    Only for display. An answer given in this inbox decides a credential request and nothing else, so an
    item has no approval id. A ledger failure must not take the credential requests down with it.
    """
    try:
        return [
            {"task_key": w.task_key, "node_id": w.node_id, "kind": "awaiting_decision"}
            for w in cycle.waiting(tenant, user)
        ]
    except Exception as exc:  # noqa: BLE001 - a database error can quote its arguments
        logger.warning("Execution waits are unavailable: %s", type(exc).__name__)
        return None


def register(app, relay, login, cfg, db, origin, rp):
    tenant, user = db.owner
    pin = cfg.approval_passkey_pin
    cycle = getattr(app.state, "execution_cycle", None)

    @app.get("/inbox/{asset:path}", include_in_schema=False)
    def assets(asset: str):
        if asset not in ASSETS:
            raise HTTPException(404)
        path = Path(__file__).with_name("inbox_assets") / (asset or "index.html")
        return Response(path.read_bytes(), media_type=ASSETS[asset], headers=HEADERS)

    def dispatch(cookies, body, ip):
        action = body["action"]
        if action["kind"] in ("request_code", "verify_code", "logout", "logout_all"):
            return login.handle(action, cookies, HEADERS, ip)
        cookie = cookies.get(SESSION)
        max_age = login.authenticate(cookie)
        require(max_age is not None)
        response = JSONResponse(execute(cookie, body), headers=HEADERS)
        # Not only on renewal: that response may have failed or been lost. Polling
        # skips it, and an opened list always comes from an earlier "open".
        if action["kind"] != "list":
            response.set_cookie(SESSION, cookie, max_age=max_age, **COOKIE)
        return response

    def execute(cookie, body):
        action = body["action"]
        kind = action["kind"]
        scope = digest([cookie, login.scope])
        if "proof" in body:
            challenge = body["challenge"]
            require(isinstance(challenge, str))
            expected = db.get("challenge", digest(challenge), consume=True)
            require(expected and kind not in ("status", "list"))
        key = None
        if not pin:
            require(cfg.approval_enrollment and kind in ("status", "enroll", "recheck"))
            mode, key = db.registration()
            if kind == "status":
                return {"enroll": True, "registration": mode}
            require(kind == mode)
        else:
            require(kind not in ("enroll", "recheck"))
        if kind == "list":
            require(db.get("view", digest([scope, body.get("view")])) is True)
            records = relay.list_approvals(
                tenant_id=tenant, user_id=user, status="pending", limit=200
            )
            result = {
                "items": [summary(r) for r in records],
                "now": int(relay.now().timestamp()),
            }
            if cycle is not None:
                result["execution_waits"] = execution_waits(cycle, tenant, user)
            return result
        if kind == "status":
            return {"enroll": False, "vapid": relay.browser_push.public}
        require(
            kind
            in (
                "enroll",
                "recheck",
                "open",
                "approved_once",
                "denied",
                "subscribe",
                "remove",
            )
        )
        if pin:
            key = db.get("credential", pin)
            require(key and digest(key) == pin)
        if kind in ("approved_once", "denied"):
            request_id = UUID(action["id"])
        if kind in ("subscribe", "remove"):
            device = subscription(action["device"])
            device_id = digest(device["endpoint"])
        binding = digest([scope, action, digest(key) if key else None])
        if "proof" not in body:
            if kind == "enroll":
                require(db.reserve_registration())
                options = webauthn.generate_registration_options(
                    rp_id=rp,
                    rp_name="KnowGate",
                    user_id=bytes.fromhex(digest(db.owner)),
                    user_name="Approval owner",
                    authenticator_selection=AuthenticatorSelectionCriteria(
                        user_verification=UV
                    ),
                )
            else:
                options = webauthn.generate_authentication_options(
                    rp_id=rp,
                    user_verification=UV,
                    allow_credentials=[
                        PublicKeyCredentialDescriptor(id=base64url_to_bytes(key["id"]))
                    ],
                )
            db.put("challenge", digest(encode(options.challenge)), binding, 90)
            return json.loads(webauthn.options_to_json(options))

        require(expected == binding)
        args = {
            "credential": body["proof"],
            "expected_challenge": base64url_to_bytes(challenge),
            "expected_rp_id": rp,
            "expected_origin": origin,
            "require_user_verification": True,
        }
        if kind == "enroll":
            result = webauthn.verify_registration_response(**args)
            public = {
                "id": encode(result.credential_id),
                "key": encode(result.credential_public_key),
            }
            require(db.register_first(public))
            return {"fingerprint": digest(public)}
        require(body["proof"]["rawId"] == key["id"])
        webauthn.verify_authentication_response(
            **args,
            credential_public_key=base64url_to_bytes(key["key"]),
            credential_current_sign_count=0,
        )
        if kind == "recheck":
            # No view, grant, notification subscription or pin change.
            require(db.registration() == ("recheck", key))
            return {"fingerprint": digest(key)}
        if kind == "open":
            view = secrets.token_urlsafe()
            db.put("view", digest([scope, view]), True, 300)
            return {"view": view}
        if kind == "subscribe":
            require(relay.browser_push.public)
            db.put("push", device_id, device, 7776000)
        elif kind == "remove":
            db.get("push", device_id, consume=True)
        else:
            relay.decide_by_owner(
                tenant_id=tenant,
                user_id=user,
                approval_id=request_id,
                decision=kind,
                channel="web",
            )
        return {"ok": True}

    @app.post("/inbox/action", include_in_schema=False)
    async def action(request: Request):
        status = 403
        try:
            require(
                request.headers.get("origin") == origin
                and request.headers.get("x-knowgate-browser") == "1"
                and request.headers.get("sec-fetch-site", "same-origin")
                == "same-origin"
                and request.headers.get("content-type") == "application/json"
                and "authorization" not in request.headers
            )
            data = bytearray()
            async for chunk in request.stream():
                require(len(data) + len(chunk) <= 32768)
                data.extend(chunk)
            return await run_in_threadpool(
                dispatch,
                request.cookies,
                json.loads(data),
                request.client.host if request.client else None,
            )
        except ApprovalExpiredError:
            status = 410
        except ApprovalConflictError:
            status = 409
        except ApprovalNotFoundError:
            status = 404
        except DatabaseError:
            status = 503
        except Exception:  # noqa: BLE001 - never echo credentials or authenticator errors
            status = 403
        return JSONResponse({"ok": False}, status_code=status, headers=HEADERS)
