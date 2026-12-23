"""Owner-only Resend challenge. Never issues a KnowGate token or shared session."""

import hmac
import json
import re
import secrets
from contextlib import contextmanager

from fastapi.responses import JSONResponse

from .browser_push import digest

SESSION = "__Host-kg-inbox"
PENDING = "__Host-kg-inbox-code"
COOKIE = {"secure": True, "httponly": True, "samesite": "strict", "path": "/"}


class InboxLogin:
    def __init__(self, db, mail, relay, origin, owner_email, pin):
        self.db = db
        self.mail = mail
        self.owner_email = owner_email
        self.scope = digest(["inbox-login-v1", db.owner, owner_email, origin, pin])
        self.hash_token = relay.hash_token

    @contextmanager
    def _state(self):
        # Serialize first issuance as well as concurrent guesses across replicas.
        # Keep the sliding send window even when the code is spent or invalidated.
        key = "login:" + self.scope
        with self.db.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (key,))
            cur.execute(
                "SELECT payload FROM public.approval_inbox WHERE kind='challenge' AND digest=%s",
                (key,),
            )
            row = cur.fetchone()
            state = json.loads(self.db.cipher.decrypt(row["payload"])) if row else {}
            cur.execute("SELECT extract(epoch FROM clock_timestamp())::float8 AS ts")
            now = cur.fetchone()["ts"]
            state["sent"] = [t for t in state.get("sent", []) if t > now - 3600]
            yield state, now
            cur.execute(
                """INSERT INTO public.approval_inbox VALUES
                   (%s,%s,'challenge',%s,%s,clock_timestamp()+interval '1 hour')
                   ON CONFLICT (tenant_id,user_id,kind,digest) DO UPDATE
                   SET payload=excluded.payload,expires_at=excluded.expires_at""",
                (
                    *self.db.owner,
                    key,
                    self.db.cipher.encrypt(json.dumps(state).encode()).decode(),
                ),
            )

    def _session_key(self, raw):
        return "session:" + digest([self.scope, raw])

    def authenticated(self, raw):
        return bool(raw and self.db.get("view", self._session_key(raw)) is True)

    def handle(self, action, cookies, headers):
        def response(status):
            return JSONResponse(
                {"ok": status < 400}, status_code=status, headers=headers
            )

        kind = action["kind"]
        session = cookies.get(SESSION)
        if kind == "logout":
            if session:
                self.db.get("view", self._session_key(session), consume=True)
            result = response(200)
            for name in (SESSION, PENDING):
                result.delete_cookie(name, **COOKIE)
            return result
        if kind == "request_code":
            nonce = secrets.token_urlsafe(32)
            result = response(202)
            result.set_cookie(PENDING, nonce, max_age=300, **COOKIE)
            if action.get("email") != self.owner_email:
                return result
            code = f"{secrets.randbelow(100_000_000):08d}"
            with self._state() as (state, now):
                sent = state["sent"]
                if len(sent) >= 5 or (sent and now - sent[-1] < 60):
                    return response(429)
                sent.append(now)
                state["pending"] = {
                    "nonce": digest(nonce),
                    "tag": self.hash_token(f"inbox:{self.scope}:{nonce}:{code}"),
                    "expires": now + 300,
                    "tries": 5,
                }
            # Do not hold a DB connection while contacting the provider.
            if not self.mail.send_login_code(code).sent:
                with self._state() as (state, _):
                    if state.get("pending", {}).get("nonce") == digest(nonce):
                        del state["pending"]
                return response(503)
            return result

        code = action.get("code")
        nonce = cookies.get(PENDING)
        if not nonce or not isinstance(code, str) or not re.fullmatch("[0-9]{8}", code):
            return response(403)
        with self._state() as (state, now):
            pending = state.get("pending")
            if (
                not pending
                or pending["expires"] <= now
                or pending["nonce"] != digest(nonce)
            ):
                return response(403)
            tag = self.hash_token(f"inbox:{self.scope}:{nonce}:{code}")
            if not hmac.compare_digest(tag, pending["tag"]):
                pending["tries"] -= 1
                if not pending["tries"]:
                    del state["pending"]
                return response(403)
            del state["pending"]
        raw = secrets.token_urlsafe(32)
        self.db.put("view", self._session_key(raw), True, 1800)
        result = response(200)
        result.delete_cookie(PENDING, **COOKIE)
        result.set_cookie(SESSION, raw, max_age=1800, **COOKIE)
        return result
