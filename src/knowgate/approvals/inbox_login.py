"""Owner-only Resend challenge. Never issues a KnowGate token or shared session."""

import hmac
import json
import logging
import re
import secrets
from contextlib import contextmanager

from fastapi.responses import JSONResponse
from starlette.background import BackgroundTask

from knowgate.auth.policy import client_rate_bucket

from .browser_push import digest

SESSION = "__Host-kg-inbox"
PENDING = "__Host-kg-inbox-code"
# A login lasts IDLE seconds from its last use and never beyond ABSOLUTE seconds
# from the code that created it. Renewal is written at most once per RENEW_AFTER.
IDLE = 30 * 86400
ABSOLUTE = 90 * 86400
RENEW_AFTER = 3600
COOKIE = {"secure": True, "httponly": True, "samesite": "strict", "path": "/"}


class InboxLogin:
    def __init__(self, db, mail, relay, origin, owner_email, pin):
        self.db = db
        self.mail = mail
        self.owner_email = owner_email
        self.pin = pin
        self.scope = digest(["inbox-login-v1", db.owner, owner_email, origin, pin])
        self.hash_token = relay.hash_token

    @contextmanager
    def _state(self, *, requests=False):
        # Serialize first issuance as well as concurrent guesses across replicas.
        # Keep the sliding send window even when the code is spent or invalidated.
        key = ("requests:" if requests else "login:") + self.scope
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
            if not requests:
                state["sent"] = [t for t in state.get("sent", []) if t > now - 3600]
                state["codes"] = {
                    key: value
                    for key, value in state.get("codes", {}).items()
                    if value["expires"] > now
                }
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
        # The readable scope lets a changed recipient or passkey drop old logins.
        return f"session:{self.scope}:" + digest([self.scope, raw])

    def authenticate(self, raw):
        """Return None if refused, else the seconds this login has left."""
        if not raw or (self.pin and not self.db.get("credential", self.pin)):
            return None
        key = self._session_key(raw)
        with self.db.cursor() as cur:
            cur.execute(
                """SELECT payload, extract(epoch FROM expires_at)::float8 AS expires,
                       extract(epoch FROM clock_timestamp())::float8 AS now
                   FROM public.approval_inbox
                   WHERE kind='view' AND digest=%s AND expires_at>clock_timestamp()
                   FOR UPDATE""",
                (key,),
            )
            row = cur.fetchone()
            if not row:
                return None
            now = row["now"]
            end = json.loads(self.db.cipher.decrypt(row["payload"]))["created"]
            end += ABSOLUTE
            if now >= end:
                return None
            target = min(now + IDLE, end)
            if target - row["expires"] < RENEW_AFTER:
                return int(row["expires"] - now)
            cur.execute(
                """UPDATE public.approval_inbox SET expires_at=to_timestamp(%s)
                   WHERE kind='view' AND digest=%s""",
                (target, key),
            )
            return int(target - now)

    def _revoke(self, raw):
        self.db.get("view", self._session_key(raw), consume=True)

    def revoke_all(self):
        with self.db.cursor() as cur:
            cur.execute(
                """DELETE FROM public.approval_inbox
                   WHERE kind='view' AND starts_with(digest,'session:')"""
            )

    def revoke_other_scopes(self):
        # Otherwise restoring an earlier recipient or passkey revives its logins.
        with self.db.cursor() as cur:
            cur.execute(
                """DELETE FROM public.approval_inbox
                   WHERE kind='view' AND starts_with(digest,'session:')
                   AND NOT starts_with(digest,%s)""",
                (f"session:{self.scope}:",),
            )

    def _admit(self, ip):
        # Independent of the recipient and the mail quota. Bound storage even
        # when an edge forwards many different client addresses.
        source = self.hash_token("inbox-rate:" + client_rate_bucket(ip))
        with self._state(requests=True) as (state, now):
            recent = [(key, ts) for key, ts in state.get("recent", []) if ts > now - 60]
            if sum(key == source for key, _ in recent) >= 10:
                return False
            state["recent"] = recent[-255:] + [(source, now)]
            return True

    def _browser(self, raw):
        # Only reuse a binding previously minted by this server for this scope.
        def sign(value):
            return self.hash_token(f"inbox-browser:{self.scope}:{value}")

        if raw and re.fullmatch(r"[A-Za-z0-9_-]{43}\.[a-f0-9]{64}", raw):
            value, signature = raw.split(".")
            if hmac.compare_digest(signature, sign(value)):
                return raw
        value = secrets.token_urlsafe(32)
        return value + "." + sign(value)

    def _deliver(self, matches, nonce):
        # Starlette starts this sync task in a worker after the final body.
        if not matches:
            return
        try:
            with self._state() as (state, now):
                sent = state["sent"]
                if len(sent) >= 5 or (sent and now - sent[-1] < 60):
                    return
                sent.append(now)
                expires = now + 300
            code = f"{secrets.randbelow(100_000_000):08d}"
            if not self.mail.send_login_code(code).sent:
                return
            # A failed resend or a request from a different browser must not
            # invalidate an outstanding code. Only verifiers reach storage.
            with self._state() as (state, _):
                state["codes"][digest(nonce)] = {
                    "tag": self.hash_token(f"inbox:{self.scope}:{nonce}:{code}"),
                    "expires": expires,
                    "tries": 5,
                }
        except Exception:  # noqa: BLE001 - never expose provider or credential details
            logging.getLogger(__name__).warning("Inbox code delivery unavailable")

    def handle(self, action, cookies, headers, ip):
        def response(status):
            return JSONResponse(
                {"ok": status < 400}, status_code=status, headers=headers
            )

        kind = action["kind"]
        session = cookies.get(SESSION)
        if kind in ("logout", "logout_all"):
            if kind == "logout_all":
                if self.authenticate(session) is None:
                    return response(403)
                self.revoke_all()
            elif session:
                self._revoke(session)
            result = response(200)
            for name in (SESSION, PENDING):
                result.delete_cookie(name, **COOKIE)
            return result
        if kind == "request_code":
            if not self._admit(ip):
                return response(429)
            nonce = self._browser(cookies.get(PENDING))
            result = response(202)
            result.set_cookie(PENDING, nonce, max_age=300, **COOKIE)
            result.background = BackgroundTask(
                self._deliver, action.get("email") == self.owner_email, nonce
            )
            return result

        code = action.get("code")
        nonce = cookies.get(PENDING)
        if (
            not nonce
            or nonce != self._browser(nonce)
            or not isinstance(code, str)
            or not re.fullmatch("[0-9]{8}", code)
        ):
            return response(403)
        with self._state() as (state, now):
            key = digest(nonce)
            pending = state["codes"].get(key)
            if not pending:
                return response(403)
            tag = self.hash_token(f"inbox:{self.scope}:{nonce}:{code}")
            if not hmac.compare_digest(tag, pending["tag"]):
                pending["tries"] -= 1
                if not pending["tries"]:
                    del state["codes"][key]
                return response(403)
            del state["codes"][key]
        raw = secrets.token_urlsafe(32)
        self.db.put("view", self._session_key(raw), {"created": now}, IDLE)
        if session:
            self._revoke(session)
        result = response(200)
        result.delete_cookie(PENDING, **COOKIE)
        result.set_cookie(SESSION, raw, max_age=IDLE, **COOKIE)
        return result
