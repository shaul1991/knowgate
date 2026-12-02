from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from knowgate.adapters.ai.registry import build_ai_ports, build_jev_client
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings, get_settings
from knowgate.domain.models import KnowledgeTier
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.services.knowledge_service import KnowledgeService


def _build_services(cfg: Settings) -> tuple[KnowledgeService, KnowGateJevClassifier]:
    if cfg.knowgate_storage_backend == "postgres":
        repo = PostgresKnowledgeRepository(cfg.knowgate_database_url)
    else:
        repo = InMemoryKnowledgeRepository()
    embedder, _, _ = build_ai_ports(cfg)
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    jev_classifier = KnowGateJevClassifier(build_jev_client(cfg))
    return knowledge_svc, jev_classifier


def _build_parser(cfg: Settings) -> argparse.ArgumentParser:
    """신원 기본값(--owner/--workspace/--tenant)은 인스턴스 설정(KNOWGATE_DEFAULT_*)에서 가져온다."""
    owner = cfg.knowgate_default_user
    workspace = cfg.knowgate_default_workspace
    tenant = cfg.knowgate_default_tenant
    # argparse는 help 문자열에 % 포맷을 적용하므로 설정 값의 %를 이스케이프한다.
    owner_h, workspace_h, tenant_h = (v.replace("%", "%%") for v in (owner, workspace, tenant))
    parser = argparse.ArgumentParser(
        prog="knowgate",
        description="KnowGate CLI — 로컬/Obsidian Markdown 폴더 동기화 및 지식 상태 조회",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="로컬 폴더 또는 Obsidian Vault의 .md 파일을 KnowGate에 동기화")
    p_sync.add_argument("directory", help="동기화할 로컬 폴더 / Obsidian Vault 경로")
    p_sync.add_argument("--owner", default=owner, help=f"문서 소유자 ID (기본: {owner_h}, KNOWGATE_DEFAULT_USER)")
    p_sync.add_argument(
        "--tier",
        default="personal",
        choices=["personal", "group", "company"],
        help="기본 지식 계층 (기본: personal — Fail-Closed)",
    )
    p_sync.add_argument("--roles", default="", help="group 계층 기본 허용 역할 (쉼표 구분)")
    p_sync.add_argument(
        "--workspace", default=workspace, help=f"워크스페이스 ID (기본: {workspace_h}, KNOWGATE_DEFAULT_WORKSPACE)"
    )
    p_sync.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_sync.add_argument(
        "--allow-frontmatter-tier",
        action="store_true",
        help="YAML frontmatter의 tier(group/company) 적용 허용 (기본 비활성: Fail-Closed)",
    )
    p_sync.add_argument(
        "--prune",
        action="store_true",
        help="로컬에서 삭제되거나 제외된 이 폴더 출처 문서를 archived 처리",
    )
    p_sync.add_argument(
        "--dry-run",
        action="store_true",
        help="DB 쓰기 없이 생성/갱신/아카이브 예정 내역만 출력",
    )
    p_sync.add_argument(
        "--recommend",
        action="store_true",
        help="생성/갱신 문서에 대해 Jev Fail-Closed 계층·도메인 추천 결과 함께 출력",
    )
    p_sync.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_status = sub.add_parser("status", help="현재 KnowGate 저장소의 문서 현황 조회")
    p_status.add_argument(
        "--workspace", default=workspace, help=f"워크스페이스 ID (기본: {workspace_h}, KNOWGATE_DEFAULT_WORKSPACE)"
    )
    p_status.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    return parser


def main(argv: list[str] | None = None, settings: Settings | None = None) -> int:
    if settings is not None:
        cfg = settings
    else:
        try:
            cfg = get_settings()
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    parser = _build_parser(cfg)
    args = parser.parse_args(argv)

    if args.command == "sync":
        knowledge_svc, jev_classifier = _build_services(cfg)
        roles = [r.strip() for r in args.roles.split(",") if r.strip()]
        try:
            report = sync_markdown_folder(
                knowledge_svc,
                args.directory,
                owner_id=args.owner,
                default_tier=KnowledgeTier(args.tier),
                default_roles=roles,
                tenant_id=args.tenant,
                workspace_id=args.workspace,
                allow_frontmatter_tier=args.allow_frontmatter_tier,
                prune=args.prune,
                dry_run=args.dry_run,
                recommend=args.recommend,
                jev_classifier=jev_classifier if args.recommend else None,
            )
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

        if args.as_json:
            print(report.model_dump_json(indent=2))
        else:
            mode = "DRY-RUN" if report.dry_run else "SYNCED"
            print(
                f"[{mode}] {report.root_dir} "
                f"(created={report.created}, updated={report.updated}, "
                f"unchanged={report.unchanged}, archived={report.archived}, skipped={report.skipped})"
            )
            for item in report.files:
                if item.action == "unchanged":
                    continue
                extra = ""
                if item.chunk_count:
                    extra += f" chunks={item.chunk_count}"
                if item.reason:
                    extra += f" ({item.reason})"
                if item.recommendation:
                    rec = item.recommendation
                    extra += (
                        f" | jev_rec={rec.recommended_tier.value}"
                        f" labels={rec.recommended_scope_labels}"
                        f" approval={rec.requires_human_approval}"
                    )
                print(f"  - [{item.action}] {item.path}{extra}")
        return 0

    if args.command == "status":
        knowledge_svc, _ = _build_services(cfg)
        docs = knowledge_svc.list_documents(tenant_id=args.tenant, workspace_id=args.workspace)
        by_status = Counter(d.status.value for d in docs)
        by_source = Counter(d.source_type for d in docs if d.status.value == "active")
        by_tier = Counter(d.tier.value for d in docs if d.status.value == "active")
        summary = {
            "storage": cfg.knowgate_storage_backend,
            "embed_provider": cfg.knowgate_embed_provider,
            "tenant_id": args.tenant,
            "workspace_id": args.workspace,
            "total_documents": len(docs),
            "by_status": dict(by_status),
            "active_by_source": dict(by_source),
            "active_by_tier": dict(by_tier),
        }
        if args.as_json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(
                f"KnowGate Status ({summary['storage']} / embed={summary['embed_provider']}): "
                f"total={summary['total_documents']} status={summary['by_status']} "
                f"active_source={summary['active_by_source']} active_tier={summary['active_by_tier']}"
            )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
