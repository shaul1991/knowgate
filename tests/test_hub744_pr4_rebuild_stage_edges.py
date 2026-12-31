"""HUB-744 PR 4 edge cases beyond the contract: what the plan hash depends on, plans that change while the chunks are
made, the Referer guard, and what the CLI refuses and prints. PG16 tests need the live PG env."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
from auth_helpers import make_service
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_hub744_pr4_rebuild_stage_contract import (
    DAY,
    NOW,
    OWNER,
    PROPOSALS_PATH,
    REBUILD_PATH,
    URL,
    _build_inbox_app,
    _build_memory_web_app,
    _ContextInMemoryRepo,
    _delete_from_room2,
    _demote_and_corrupt_to_active,
    _fresh_tenant,
    _ingest_and_record,
    _open_stack,
    _room2_snapshot,
    _settings,
    backend,  # noqa: F401
    no_database,  # noqa: F401
    pg_048,  # noqa: F401
    pg_admin_url,  # noqa: F401
)

from knowgate import cli
from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus, KnowledgeTier
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import rebuild as rebuild_mod
from knowgate.metabolism import signals as signals_mod
from knowgate.metabolism.ledger import MetabolismMode
from knowgate.metabolism.rebuild import (
    RebuildActionKind,
    RebuildItem,
    RebuildPlanConflictError,
    compute_rebuild_plan_hash,
)
from knowgate.metabolism.signals import (
    DocumentCandidateInput,
    InMemoryMetabolismSignalReader,
)
from knowgate.metabolism.web import register_metabolism_routes

CANARY = "CANARY_744_PR4_BODY"
FP1, FP2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
ACCESS = dom.AccessEnvelope(
    tenant_id="acme", workspace_id="ws", tier=KnowledgeTier.GROUP, owner_id="alice", allowed_roles=("dev", "ops"),
    scope_labels=(("env", "prod"),))
ITEM = RebuildItem(
    document_id="doc-1", content_fingerprint=FP1, action=RebuildActionKind.UPDATE,
    target_status=dom.Room2Status.ACTIVE, target_access=ACCESS)


@pytest.fixture
def box(backend, request):  # noqa: F811
    stack = _open_stack(backend, request)
    stack.tenant = _fresh_tenant("edge4")
    return stack


def add(box, text="some note", **kwargs):
    return _ingest_and_record(box, tenant_id=box.tenant, title=text, content=text, **kwargs)


def add_drifted(box, text="drifted"):
    doc, fingerprint = add(box, text)
    _demote_and_corrupt_to_active(box, doc, fingerprint)
    return doc


def add_lost(box, text="lost"):
    doc, _ = add(box, text)
    _delete_from_room2(box, doc.id)
    return doc


def everything(box):
    return _room2_snapshot(box, box.tenant), box.ledger.list_events(box.tenant)


def hash_of(*items, **changes):
    return compute_rebuild_plan_hash(**{
        "tenant_id": "acme", "items": items or (ITEM,), "incinerated_fingerprints": (FP1, FP2),
        "allow_create_document_ids": ("a", "b")} | changes)


# --- plan hash ---


def test_plan_hash_does_not_depend_on_the_order_or_on_repeated_ids():
    other = ITEM.model_copy(update={"document_id": "doc-2"})
    assert hash_of(ITEM, other) == hash_of(other, ITEM)
    assert hash_of(incinerated_fingerprints=[FP2, FP1, FP2], allow_create_document_ids={"b", "a"}) == hash_of()
    swapped = ITEM.model_copy(update={"target_access": ACCESS.model_copy(update={"allowed_roles": ("ops", "dev")})})
    assert hash_of(RebuildItem.model_validate(swapped)) == hash_of()


@pytest.mark.parametrize("access", [
    {"tenant_id": "other"}, {"workspace_id": "ws2"}, {"tier": KnowledgeTier.COMPANY}, {"owner_id": "bob"},
    {"allowed_roles": ("dev",)}, {"allowed_roles": ()}, {"scope_labels": ()}, {"scope_labels": (("env", "dev"),)},
    {"scope_labels": (("env", "prod"), ("region", "kr"))},
], ids=str)
def test_plan_hash_changes_with_every_part_of_the_target_access(access):
    assert hash_of(ITEM.model_copy(update={"target_access": ACCESS.model_copy(update=access)})) != hash_of()


@pytest.mark.parametrize("change", [
    {"document_id": "doc-2"}, {"content_fingerprint": FP2}, {"action": RebuildActionKind.UNCHANGED},
    {"target_status": dom.Room2Status.QUARANTINE}, {"target_status": None}, {"target_access": None}, {"reason": "why"},
], ids=str)
def test_plan_hash_changes_with_every_field_of_an_item(change):
    assert hash_of(ITEM.model_copy(update=change)) != hash_of()


def test_plan_hash_changes_with_every_other_input():
    hashes = {hash_of(), hash_of(tenant_id="other"), hash_of(ITEM, ITEM), hash_of(incinerated_fingerprints=()),
              hash_of(allow_create_document_ids=()), hash_of(allow_create_document_ids=("a",)),
              hash_of(allow_create_document_ids=("a, b",))}
    assert len(hashes) == 7


def test_items_show_the_access_that_the_document_will_have(box):
    kept, _ = add(box, "narrower in room 2", allowed_roles=["ops", "dev"])
    box.svc.patch_document(kept.id, DocumentPatchRequest(allowed_roles=["ops"]))
    repaired, _ = add(box, "wider in room 2", allowed_roles=["ops"])
    box.svc.patch_document(repaired.id, DocumentPatchRequest(allowed_roles=["ops", "dev"]))
    lost = add_lost(box)
    items = {item.document_id: item for item in box.rebuilder.rebuild(box.tenant, now=NOW).items}
    assert (items[str(kept.id)].action, items[str(kept.id)].reason) == ("unchanged", "ledger_access_is_wider")
    assert items[str(repaired.id)].action == "update"
    assert [items[str(doc.id)].target_access.allowed_roles for doc in (kept, repaired, lost)] == [("ops",)] * 3


# --- compare and swap ---


@pytest.mark.parametrize("drift", ["ledger_and_room2", "room2_only"])
def test_change_while_the_chunks_are_made_stops_the_rebuild_with_zero_writes(box, drift):
    drifted, lost = add_drifted(box), add_lost(box)
    bystander, _ = add(box, "bystander", allowed_roles=["ops"])
    seen = box.rebuilder.rebuild(box.tenant, now=NOW, allow_create_document_ids=[str(lost.id)])
    chunks_of, after_drift = box.rebuilder._chunks, []

    def change_meanwhile(doc):
        if drift == "room2_only":  # the ledger alone would still give the same state
            box.svc.patch_document(bystander.id, DocumentPatchRequest(allowed_roles=["ops", "dev"]))
        else:
            add(box, "saved meanwhile")
        after_drift.append(everything(box))
        return chunks_of(doc)

    box.rebuilder._chunks = change_meanwhile
    with pytest.raises(RebuildPlanConflictError) as refused:
        box.rebuilder.rebuild(box.tenant, dry_run=False, now=NOW, allow_create_document_ids=[str(lost.id)],
                              expected_plan_hash=seen.plan_hash)
    assert refused.value.reasons == ("plan_hash_mismatch", "ledger_changed_during_rebuild")
    assert after_drift == [everything(box)]
    assert box.repo.get_document(lost.id) is None
    assert box.repo.get_document(drifted.id).status is DocumentStatus.ACTIVE


def test_a_wrong_hash_is_refused_before_anything_is_embedded(box):
    lost = add_lost(box)
    box.rebuilder._chunks = lambda _doc: pytest.fail("embedded for a plan that nobody approved")
    before = everything(box)
    with pytest.raises(RebuildPlanConflictError, match="^plan_hash_mismatch$"):
        box.rebuilder.rebuild(box.tenant, dry_run=False, now=NOW, allow_create_document_ids=[str(lost.id)],
                              expected_plan_hash=FP1)
    assert everything(box) == before


def test_an_applied_plan_cannot_be_applied_again_but_its_successor_writes_nothing(box):
    add_drifted(box)
    seen = box.rebuilder.rebuild(box.tenant, now=NOW)
    assert box.rebuilder.rebuild(
        box.tenant, dry_run=False, now=NOW + DAY, expected_plan_hash=seen.plan_hash).writes_performed == 1
    with pytest.raises(RebuildPlanConflictError):
        box.rebuilder.rebuild(box.tenant, dry_run=False, now=NOW, expected_plan_hash=seen.plan_hash)
    again = box.rebuilder.rebuild(box.tenant, now=NOW)
    assert box.rebuilder.rebuild(
        box.tenant, dry_run=False, now=NOW, expected_plan_hash=again.plan_hash).writes_performed == 0


# --- HTTP ---


@pytest.mark.parametrize("referer,allowed", [
    (URL + "/metabolism?tab=1", True), (URL, True), ("HTTPS://KG.EXAMPLE.COM/x", True),
    ("https://evil.example/attack", False), (URL + ".evil.example/", False), (URL + "@evil.example/", False),
    ("https://evil.example/?next=" + URL, False), ("http://[bad", False), ("about:blank", False), ("", False),
    ("http://kg.example.com/a", False), (URL + ":8443/a", False), ("ftp://kg.example.com/a", False),
    ("javascript://kg.example.com/%0aalert(1)", False), ("file://kg.example.com/etc/passwd", False),
])
def test_referer_of_another_site_is_refused_on_every_post(no_database, referer, allowed):  # noqa: F811
    opened = _build_inbox_app(metabolism_mode="propose")
    for path in (REBUILD_PATH, "/api/v1/metabolism/batches/apply", "/api/v1/metabolism/batches/b1/rollback"):
        # An invalid body, so a request that passes the guard still does not reach the database.
        answer = opened.send("POST", path, {"unknown": 1}, headers={"Referer": referer})
        assert answer.status_code == (422 if allowed else 403), path
    assert no_database == []


@pytest.mark.parametrize("headers", [
    [("Host", "evil.example"), ("Referer", "https://evil.example/attack")],
    [("Referer", URL + "/ok"), ("Referer", "https://evil.example/attack")],
    [("Referer", "https://evil.example/attack"), ("Referer", URL + "/ok")],
    [("Referer", URL + "/ok"), ("Referer", URL + "/ok")],
    [("Origin", URL), ("Origin", "https://evil.example")],
    [("Origin", URL), ("Referer", URL + "/ok"), ("Referer", "https://evil.example/attack")],
], ids=["host_and_referer", "referer_good_bad", "referer_bad_good", "referer_twice", "origin_twice", "origin_referers"])
def test_a_forged_host_or_a_repeated_header_is_refused_on_every_post(no_database, headers):  # noqa: F811
    opened = _build_inbox_app(metabolism_mode="propose")
    session = ("Authorization", f"Bearer {opened.auth.open_manage_session(OWNER).session}")
    for path in (REBUILD_PATH, "/api/v1/metabolism/batches/apply", "/api/v1/metabolism/batches/b1/rollback"):
        assert opened.client.post(path, json={"unknown": 1}, headers=[session, *headers]).status_code == 403, path
    assert no_database == []


@pytest.mark.parametrize("base", ["http://kg.local.test:8000", URL])
def test_without_a_public_url_the_referer_has_to_match_scheme_and_host_of_the_request(request, base):
    box, (auth, *_) = _open_stack("memory", request), make_service(tenant_id="acme")
    app = FastAPI()
    register_metabolism_routes(
        app, auth=auth, applier=box.applier, rebuilder=box.rebuilder, owner=("acme", OWNER), public_url="")
    client, scheme = TestClient(app, base_url=base), base.partition("://")[0]
    session = {"Authorization": f"Bearer {auth.open_manage_session(OWNER).session}"}
    other = base.replace(scheme, "https" if scheme == "http" else "http", 1)
    for referer, status in ((base + "/a", 200), (other + "/a", 403), (base.replace(scheme, "ftp", 1), 403),
                            ("https://evil.example/", 403)):
        assert client.post(REBUILD_PATH, json={}, headers={**session, "Referer": referer}).status_code == status, referer


def test_the_origin_decides_when_there_is_one(no_database):  # noqa: F811
    opened = _build_inbox_app(metabolism_mode="propose")
    for origin, referer, status in ((URL, "https://evil.example/", 422), ("https://evil.example", URL + "/", 403)):
        headers = {"Origin": origin, "Referer": referer}
        assert opened.send("POST", REBUILD_PATH, {"unknown": 1}, headers=headers).status_code == status
    assert no_database == []


def test_observe_refuses_to_apply_over_http_with_and_without_a_hash(request):
    box = _open_stack("memory", request, mode=MetabolismMode.OBSERVE)
    box.tenant = _fresh_tenant("edge4-observe")
    add(box)
    web, before = _build_memory_web_app(box.tenant, applier=box.applier, rebuilder=box.rebuilder), everything(box)
    preview = web.send("POST", REBUILD_PATH, {}).json()
    for given in ({}, {"expected_plan_hash": None}, {"expected_plan_hash": preview["plan_hash"]}):
        refused = web.send("POST", REBUILD_PATH, {"dry_run": False, **given})
        assert (refused.status_code, refused.json()["reasons"]) == (409, ["observe_only"])
    assert everything(box) == before


def test_without_a_rebuilder_there_is_no_rebuild_route(request):
    box = _open_stack("memory", request)
    web = _build_memory_web_app("acme", applier=box.applier, rebuilder=None)
    assert web.send("POST", REBUILD_PATH, {}).status_code == 404
    assert web.send("GET", PROPOSALS_PATH).status_code == 200


def test_pg16_drift_during_an_http_rebuild_is_409_with_zero_writes(pg_048, request, monkeypatch):  # noqa: F811
    """The change comes from another pool of the unprivileged role, after the first check and before the lock."""
    box = _open_stack("postgres", request)
    box.tenant = _fresh_tenant("edge4-race")
    with pg_048.repo._connect() as conn:
        found = conn.execute("SELECT rolsuper OR rolbypassrls AS bypass FROM pg_roles WHERE rolname = current_user")
        assert found.fetchone()["bypass"] is False
    drifted, lost = add_drifted(box), add_lost(box)
    web = _build_inbox_app(
        pg_048.dsn, box.tenant, metabolism_mode="propose", knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic")
    chunks_of, after_drift = rebuild_mod.PostgresRoom2Rebuilder._chunks, []

    def change_meanwhile(self, doc):
        assert self._connector is not None
        add(box, "saved meanwhile")
        after_drift.append(everything(box))
        return chunks_of(self, doc)

    monkeypatch.setattr(rebuild_mod.PostgresRoom2Rebuilder, "_chunks", change_meanwhile)
    body = {"allow_create_document_ids": [str(lost.id)]}
    try:
        seen = web.send("POST", REBUILD_PATH, body).json()
        refused = web.send("POST", REBUILD_PATH, {
            **body, "dry_run": False, "expected_plan_hash": seen["plan_hash"]})
    finally:
        web.app.state.repo.close()
    assert refused.status_code == 409 and "plan_hash_mismatch" in refused.json()["reasons"]
    assert after_drift == [everything(box)]
    assert box.repo.get_document(lost.id) is None
    assert box.repo.get_document(drifted.id).status is DocumentStatus.ACTIVE


# --- CLI ---


@pytest.fixture
def shell(request, monkeypatch, capsys):
    """The CLI on in-memory storage. `run` returns (exit code, stdout, stderr)."""
    box = _open_stack("memory", request)
    box.tenant, repo = _fresh_tenant("edge4-cli"), _ContextInMemoryRepo()
    repo._docs, repo._chunks = box.repo._docs, box.repo._chunks
    box.candidates, box.built = [], []

    def build(_repo, **parts):
        box.built.append(parts)
        return box.rebuilder

    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_, **__: box.ledger)
    monkeypatch.setattr(apply_mod, "PostgresMetabolismApplier", lambda *_, **__: box.applier)
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", build)
    monkeypatch.setattr(
        signals_mod, "PostgresMetabolismSignalReader",
        lambda *_, **__: InMemoryMetabolismSignalReader(documents=box.candidates, mode=MetabolismMode.PROPOSE))
    cfg = _settings(knowgate_storage_backend="postgres", metabolism_mode="propose", knowgate_default_tenant=box.tenant,
                    knowgate_default_workspace="ws-core", knowgate_embed_provider="deterministic",
                    knowgate_chat_provider="deterministic")

    def run(*argv):
        code = cli.main(["metabolism", *argv], cfg)
        return code, *capsys.readouterr()

    box.run = run
    return box


def add_aged(box, text):
    old = datetime.now(UTC) - 35 * DAY
    doc, fingerprint = add(box, text, knowledge_kind=dom.KnowledgeKind.EPHEMERAL, occurred_at=old)
    box.candidates.append(DocumentCandidateInput(
        document_id=str(doc.id), tenant_id=box.tenant, workspace_id="ws-core", content_fingerprint=fingerprint,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL, access=dom.access_of(doc), last_verified_at=old, updated_at=old))
    return doc


def test_prune_stage_without_candidates_stages_nothing(shell):
    code, out, _ = shell.run("prune", "--stage", "--json")
    found = json.loads(out)
    assert (code, found["staged"], found["staged_count"], found["staged_proposal_ids"]) == (0, True, 0, [])
    assert shell.applier.list_proposals(shell.tenant) == ()


def test_prune_stage_adds_only_what_is_not_in_the_inbox_yet(shell):
    add_aged(shell, "first")
    assert "승인함에 새로 1건" in shell.run("prune", "--stage")[1]
    first, = shell.applier.list_proposals(shell.tenant)
    second = add_aged(shell, "second")
    found = json.loads(shell.run("prune", "--stage", "--json")[1])
    assert (found["candidate_count"], found["staged_count"]) == (2, 1)
    assert found["staged_proposal_ids"] != [first.proposal_id]
    assert {item.document_id for item in shell.applier.list_proposals(shell.tenant)} == {
        first.document_id, str(second.id)}
    assert "승인함에 새로 0건" in shell.run("prune", "--stage")[1]
    code, out, _ = shell.run("prune")
    assert code == 0 and "저장·적용하지 않음" in out
    assert "staged" not in json.loads(shell.run("prune", "--json")[1])
    assert all(doc.status is DocumentStatus.ACTIVE for doc in shell.repo._docs.values())


def test_observe_command_never_stages(shell):
    add_aged(shell, "aged")
    assert shell.run("observe")[0] == 0
    assert shell.applier.list_proposals(shell.tenant) == ()
    with pytest.raises(SystemExit):
        shell.run("observe", "--stage")


def test_rebuild_creates_every_named_document_and_builds_the_embedder_only_then(shell):
    named, unnamed = [add_lost(shell, text) for text in ("one", "two")], add_lost(shell, "three")
    allow = [part for doc in named for part in ("--allow-create", str(doc.id).upper())]
    code, out, _ = shell.run("rebuild", *allow, "--json")
    seen = json.loads(out)
    assert (code, seen["created_count"], seen["writes_performed"], shell.built[-1].keys()) == (0, 2, 0, {"mode"})
    allow = [part for doc in reversed(named) for part in ("--allow-create", str(doc.id))]
    code, out, _ = shell.run("rebuild", *allow, "--apply", "--expected-plan", seen["plan_hash"])
    assert code == 0 and "문서 2건 적용" in out and seen["plan_hash"] in out
    assert shell.built[-1].keys() == {"mode", "connector", "embedder"}
    assert all(shell.repo.get_document(doc.id) for doc in named) and shell.repo.get_document(unnamed.id) is None


def test_rebuild_applied_with_fewer_or_more_named_documents_than_previewed_is_refused(shell):
    one, two = add_lost(shell, "one"), add_lost(shell, "two")
    seen = json.loads(shell.run("rebuild", "--allow-create", str(one.id), "--json")[1])["plan_hash"]
    for ids in ((), (one, two), (two,)):
        allow = [part for doc in ids for part in ("--allow-create", str(doc.id))]
        code, out, err = shell.run("rebuild", *allow, "--apply", "--expected-plan", seen)
        assert (code, out) == (2, "") and "plan_hash_mismatch" in err
    assert shell.repo._docs == {}


@pytest.mark.parametrize("argv", [
    ("--allow-create", CANARY), ("--apply", "--expected-plan", FP1, "--allow-create", CANARY),
    ("--apply",), ("--apply", "--expected-plan", "  "),
])
def test_rebuild_refuses_bad_arguments_before_it_connects_and_does_not_repeat_them(shell, monkeypatch, argv):
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: pytest.fail("connected"))
    code, out, err = shell.run("rebuild", *argv)
    assert (code, out) == (2, "") and err.startswith("ERROR: ") and CANARY not in err


@pytest.mark.parametrize("error", [
    httpx.ConnectError(f"cannot reach https://ai.example.com/?q={CANARY}"), KeyError(CANARY)], ids=lambda e: type(e).__name__)
def test_errors_of_the_embedding_provider_are_reported_by_name_only(shell, error):
    lost = add_lost(shell)
    seen = json.loads(shell.run("rebuild", "--allow-create", str(lost.id), "--json")[1])["plan_hash"]

    def fail(_doc):
        raise error

    shell.rebuilder._chunks = fail
    code, out, err = shell.run("rebuild", "--allow-create", str(lost.id), "--apply", "--expected-plan", seen)
    assert (code, out, err) == (2, "", f"ERROR: {type(error).__name__}\n")
    assert shell.repo.get_document(lost.id) is None


def test_prune_stage_leaves_input_values_out_of_a_validation_error(shell, monkeypatch):
    def fail(*_args, **_kwargs):
        RebuildItem.model_validate({"document_id": "d", "content_fingerprint": CANARY, "action": CANARY})

    monkeypatch.setattr(shell.applier, "stage_proposals", fail)
    code, _, err = shell.run("prune", "--stage")
    assert code == 2 and "content_fingerprint" in err and CANARY not in err


def test_pg16_cli_reports_a_refused_statement_without_its_values(pg_048, capsys, monkeypatch):  # noqa: F811
    def insert_twice(_self, _tenant, _proposals):
        with pg_048.admin.cursor() as cur:
            cur.execute("CREATE TEMP TABLE IF NOT EXISTS kg_edge4 (body text PRIMARY KEY)")
            for _ in range(2):
                cur.execute("INSERT INTO kg_edge4 VALUES (%s)", (CANARY,))

    monkeypatch.setattr(apply_mod.PostgresMetabolismApplier, "stage_proposals", insert_twice)
    cfg = _settings(knowgate_storage_backend="postgres", knowgate_database_url=pg_048.dsn, metabolism_mode="propose",
                    knowgate_default_tenant=_fresh_tenant("edge4-detail"))
    assert cli.main(["metabolism", "prune", "--stage"], cfg) == 2
    err = capsys.readouterr().err
    assert "duplicate key" in err and CANARY not in err and "DETAIL" not in err
