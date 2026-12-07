"""One opt-in browser journey for shared login and the absolute session deadline."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone

import psycopg
import pytest
import uvicorn
from auth_helpers import FakeClock, last_code
from test_live_pg_auth import ADMIN_URL, _apply, _settings, live  # noqa: F401 - pytest fixture

from knowgate.api.app import create_app
from knowgate.auth.factory import build_email_auth_service
from knowgate.auth.mailer import MemoryEmailSender

pytestmark = pytest.mark.skipif(
    os.getenv("KNOWGATE_E2E") != "1" or not ADMIN_URL,
    reason="Requires KNOWGATE_E2E=1, ego-browser, and a disposable PostgreSQL cluster",
)


def _browser(script: str, **values: object) -> str:
    result = subprocess.run(
        ["ego-browser", "nodejs"],
        input=f"const input = {json.dumps(values)};\n{script}",
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=45,
    )
    assert result.returncode == 0, result.stdout
    for line in result.stdout.splitlines():
        if line.startswith("E2E_RESULT "):
            return line.removeprefix("E2E_RESULT ").strip()
    return ""


class _BrowserMail(MemoryEmailSender):
    def __init__(self) -> None:
        super().__init__()
        self.delivered = threading.Event()

    def send(self, to: str, subject: str, body: str) -> None:
        super().send(to, subject, body)
        self.delivered.set()


def test_browser_reopens_signed_in_then_requires_email_at_eighteen_hours(live):
    assert shutil.which("ego-browser"), "Install ego-browser to run the browser E2E"
    migrations = ("004_user_tags.sql", "005_mcp_evaluation.sql", "006_company_projects.sql")
    with psycopg.connect(live.admin_url(live.plain_db), autocommit=True) as conn:
        for migration in migrations:
            _apply(conn, migration)

    admin = "reviewer@example.com"
    mail = _BrowserMail()
    clock = FakeClock(datetime.now(timezone.utc))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        cfg = _settings(
            live.app_url(live.plain_db), knowgate_evaluation_enabled=True,
            knowgate_evaluation_admin_emails=admin, knowgate_public_base_url=origin,
        )
        auth = build_email_auth_service(cfg, sender=mail, clock=clock)
        app = create_app(cfg, email_auth=auth)
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        space_id = None
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started, "The local E2E server did not start"

            space_id = int(_browser("""
                const task = await taskSpace("KnowGate login E2E");
                console.log("E2E_RESULT " + task.spaceId);
            """))
            _browser("""
                const task = await taskSpace(input.id);
                const page = task.page("p1");
                await page.goto(input.origin + "/admin");
                await page.fill("#email", input.email);
                await page.click("#send button");
                await page.waitForSelector("loc=css:#code", {state: "visible"});
            """, id=space_id, origin=origin, email=admin)

            assert mail.delivered.wait(timeout=5), "The local test email was not delivered"
            reopened_label = _browser("""
                const task = await taskSpace(input.id);
                const page = task.page("p1");
                await page.fill("#code", input.code);
                await page.click("#verify button");
                await page.waitForSelector("loc=css:#admin-dashboard", {state: "visible"});
                const reopened = await task.newPage();
                await page.close();
                for (const [path, panel] of [
                    ["/login", "#step-manage"], ["/evaluation", "#queue"], ["/admin", "#admin-dashboard"],
                ]) {
                    await reopened.goto(input.origin + path);
                    await reopened.waitForSelector("loc=css:" + panel, {state: "visible"});
                }
                console.log("E2E_RESULT " + reopened.label);
            """, id=space_id, origin=origin, code=last_code(mail))

            clock.advance(hours=17, minutes=59, seconds=59)
            _browser("""
                const task = await taskSpace(input.id);
                const page = task.page(input.label);
                const current = await page.evaluate(async () => {
                    const result = await fetch("/auth/browser/session", {cache: "no-store"});
                    return result.json();
                });
                if (!current.authenticated || current.session_remaining_ms !== 1000) {
                    throw new Error("A restored page must retain the original deadline");
                }
            """, id=space_id, label=reopened_label)

            clock.advance(seconds=1)
            mail.delivered.clear()
            _browser("""
                const task = await taskSpace(input.id);
                const page = task.page(input.label);
                await page.click("#refresh-admin");
                await page.waitForSelector("loc=css:#login", {state: "visible"});
                await page.waitForSelector("loc=css:#admin-dashboard", {state: "hidden"});
                await page.fill("#email", input.email);
                await page.click("#send button");
                await page.waitForSelector("loc=css:#code", {state: "visible"});
            """, id=space_id, label=reopened_label, email=admin)
            assert mail.delivered.wait(timeout=5), "The reauthentication email was not delivered"
            _browser("""
                const task = await taskSpace(input.id);
                const page = task.page(input.label);
                await page.fill("#code", input.code);
                await page.click("#verify button");
                await page.waitForSelector("loc=css:#admin-dashboard", {state: "visible"});
            """, id=space_id, label=reopened_label, code=last_code(mail))
        finally:
            try:
                if space_id is not None:
                    _browser("const task = await taskSpace(input.id); await task.finish({keep: []});", id=space_id)
            finally:
                server.should_exit = True
                thread.join(timeout=10)
                assert not thread.is_alive(), "The local E2E server did not stop"
                auth.store.close()
                app.state.repo.close()
