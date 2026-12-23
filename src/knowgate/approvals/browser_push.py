"""Owner-scoped Web Push. Only a generic wake-up crosses the push service."""

import base64
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import UTC, datetime

import requests
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from psycopg import Error as DatabaseError
from py_vapid import Vapid
from pywebpush import WebPushException, webpush

from .models import NotificationResult

ENDPOINT = re.compile(
    r"https://(?:fcm\.googleapis\.com/(?:fcm/send|wp)/|"
    r"web\.push\.apple\.com/|updates\.push\.services\.mozilla\.com/wpush/v[12]/)"
    r"[A-Za-z0-9_:-]{16,1500}"
)


def digest(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def encode(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def subscription(value):
    endpoint = value["endpoint"]
    keys = value["keys"]
    if not (
        ENDPOINT.fullmatch(endpoint)
        and re.fullmatch(r"[\w-]{87}", keys["p256dh"], re.ASCII)
        and re.fullmatch(r"[\w-]{22}", keys["auth"], re.ASCII)
    ):
        raise ValueError("Invalid subscription")
    return {"endpoint": endpoint, "keys": {k: keys[k] for k in ("auth", "p256dh")}}


class InboxStore:
    def __init__(self, store, tenant, user, pepper):
        self.store, self.owner = store, (tenant, user)
        self.cipher = Fernet(
            base64.urlsafe_b64encode(
                hashlib.sha256(
                    ("inbox-v1:" + digest([tenant, user, pepper])).encode()
                ).digest()
            )
        )

    @contextmanager
    def cursor(self):
        with self.store._tenant_cursor(self.owner[0]) as cur:
            cur.execute(
                "SELECT set_config('app.inbox_owner',%s,true)", (self.owner[1],)
            )
            yield cur

    def put(self, kind, key, value, seconds):
        with self.cursor() as cur:
            cur.execute("DELETE FROM public.approval_inbox WHERE expires_at <= now()")
            cur.execute(
                """INSERT INTO public.approval_inbox VALUES (%s,%s,%s,%s,%s,now()+%s*interval '1 second')
                ON CONFLICT (tenant_id,user_id,kind,digest) DO UPDATE
                SET payload=excluded.payload,expires_at=excluded.expires_at""",
                (
                    *self.owner,
                    kind,
                    key,
                    self.cipher.encrypt(json.dumps(value).encode()).decode(),
                    seconds,
                ),
            )

    def get(self, kind, key, consume=False):
        with self.cursor() as cur:
            where = " WHERE kind=%s AND digest=%s AND expires_at>now()"
            sql = (
                "DELETE FROM public.approval_inbox" + where + " RETURNING payload"
                if consume
                else "SELECT payload FROM public.approval_inbox" + where
            )
            cur.execute(sql, (kind, key))
            row = cur.fetchone()
        return json.loads(self.cipher.decrypt(row["payload"])) if row else None

    def devices(self):
        with self.cursor() as cur:
            cur.execute("""SELECT digest,payload FROM public.approval_inbox WHERE kind='push'
                AND expires_at>now() ORDER BY expires_at DESC LIMIT 16""")
            return cur.fetchall()


class DirectSession(requests.Session):
    def post(self, url, **kwargs):
        if not ENDPOINT.fullmatch(url):
            raise ValueError("Invalid push destination")
        self.trust_env = False
        return super().post(url, allow_redirects=False, **kwargs)


class BrowserPush:
    def __init__(self, db, cfg):
        self.db = db
        self.subject = cfg.approval_vapid_subject
        self.key = None
        self.public = ""
        private = cfg.approval_vapid_private.get_secret_value()
        if private and self.subject.startswith("mailto:"):
            try:
                self.key = Vapid.from_string(private)
                self.public = encode(
                    self.key.public_key.public_bytes(
                        Encoding.X962, PublicFormat.UncompressedPoint
                    )
                )
            except Exception:  # noqa: BLE001 - isolate each external delivery failure
                self.key = None

    def send(self, record):
        if not self.key or self.db.owner != (record.tenant_id, record.user_id):
            return False

        def deliver(row):
            try:
                data = subscription(json.loads(self.db.cipher.decrypt(row["payload"])))
                ttl = int((record.expires_at - datetime.now(UTC)).total_seconds())
                if ttl <= 0:
                    return False
                with DirectSession() as session:
                    response = webpush(
                        subscription_info=data,
                        data=json.dumps({"until": int(record.expires_at.timestamp())}),
                        vapid_private_key=self.key,
                        vapid_claims={"sub": self.subject},
                        ttl=ttl,
                        timeout=3,
                        headers={"Topic": "approval-inbox"},
                        requests_session=session,
                    )
                    return 200 <= response.status_code <= 202
            except WebPushException as exc:
                if exc.response is not None and exc.response.status_code in (404, 410):
                    with suppress(DatabaseError), self.db.cursor() as cur:
                        cur.execute(
                            "DELETE FROM public.approval_inbox WHERE kind='push' AND digest=%s AND payload=%s",
                            (row["digest"], row["payload"]),
                        )
                return False
            except Exception:  # noqa: BLE001 - isolate each external delivery failure
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            return any(list(pool.map(deliver, self.db.devices())))


def notify(record, push, notifiers, devices, url):
    results = []
    try:
        accepted = bool(push and push.send(record))
    except Exception:  # noqa: BLE001 - isolate each external delivery failure
        accepted = False
    results.append(
        NotificationResult(
            "web_push", accepted, "accepted" if accepted else "unavailable"
        )
    )
    email = None
    for notifier in notifiers:
        if notifier.channel == "resend_email":
            email = notifier
            continue
        try:
            result = notifier.send_approval_request(
                record, action_url="", devices=devices
            )
            accepted |= result.sent
            results.append(result)
        except Exception:  # noqa: BLE001 - isolate each external delivery failure
            results.append(NotificationResult(notifier.channel, False, "unavailable"))
    if not accepted and email:
        try:
            results.append(email.send_inbox(url))
        except Exception:  # noqa: BLE001 - isolate each external delivery failure
            results.append(NotificationResult(email.channel, False, "unavailable"))
    return results
