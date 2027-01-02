from __future__ import annotations

import argparse
import json
import logging
import shlex
import sys
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any
from uuid import UUID

import psycopg
from pydantic import TypeAdapter, ValidationError

from knowgate.adapters.ai.registry import build_ai_ports, build_jev_client
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import (
    MAX_PURGE_OLDER_THAN_DAYS,
    PostgresKnowledgeRepository,
)
from knowgate.auth.membership import MembershipService
from knowgate.auth.policy import (
    ADMIN_ROLE,
    is_allowed_email,
    normalize_email,
    parse_domains,
    parse_roles,
)
from knowgate.auth.service import utc_now
from knowgate.auth.store import ApiTokenRecord, AuthStore
from knowgate.config import Settings, get_settings
from knowgate.domain.healing import (
    AnomalyKind,
    HealingActionKind,
    HealingMode,
    HealingOutcomeStatus,
    HealingVerdict,
    TargetKey,
)
from knowgate.domain.models import KnowledgeTier
from knowgate.services.folder_sync import (
    FolderSyncReport,
    restore_archived_folder,
    sync_markdown_folder,
)
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter, build_github_sink
from knowgate.user_tags import normalize_tag, normalize_tags

if TYPE_CHECKING:
    from knowgate.auth.postgres_store import PostgresAuthStore
    from knowgate.domain.healing import HealingExecutorPort, HealthProbePort
    from knowgate.healing.runner import HealingRunReport


PURGE_RULE_KEY = "ops-archive-purge"
IMPROVE_MODES = ("off", "observe", "propose")  # 낮은 것부터. metabolism도 같은 모드를 쓴다


def _build_services(cfg: Settings) -> tuple[KnowledgeService, KnowGateJevClassifier]:
    if cfg.knowgate_storage_backend == "postgres":
        repo = PostgresKnowledgeRepository(
            cfg.knowgate_database_url,
            pool_max_size=getattr(cfg, "knowgate_db_pool_max", 5),
        )
    else:
        repo = InMemoryKnowledgeRepository()
    recorder = None
    if cfg.knowgate_status_page_enabled and isinstance(repo, PostgresKnowledgeRepository):
        from knowgate.status.usage import UsageStore

        recorder = UsageStore(cfg, repo).record
    embedder, _, _ = build_ai_ports(cfg, recorder)
    document_ledger = None
    if cfg.metabolism_mode != "off" and isinstance(repo, PostgresKnowledgeRepository):
        from knowgate.metabolism.recorder import build_document_ledger

        document_ledger = build_document_ledger(repo, mode=cfg.metabolism_mode)
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
        ledger=document_ledger,
    )
    jev_classifier = KnowGateJevClassifier(build_jev_client(cfg, recorder), profile=cfg.knowgate_jev_profile)
    return knowledge_svc, jev_classifier


def _open_services(knowledge_svc: KnowledgeService) -> None:
    """저장소가 연결 풀을 가지고 있으면 명령 실행 전에 열어 접속·권한 문제를 바로 드러낸다.

    PostgreSQL 저장소는 첫 사용 때 스스로 열리지만, CLI는 파일 스캔 같은 작업을 하기 전에 실패하는 편이 낫다.
    """
    open_ = getattr(getattr(knowledge_svc, "repo", None), "open", None)
    if callable(open_):
        open_()


def _close_services(knowledge_svc: KnowledgeService) -> None:
    """저장소가 연결 풀을 가지고 있으면 명령이 끝날 때 닫는다(메모리 저장소는 해당 없음)."""
    close = getattr(getattr(knowledge_svc, "repo", None), "close", None)
    if callable(close):
        close()


def _purge_days(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"정수가 아닙니다: {raw}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError(f"0 이상이어야 합니다: {raw}")
    if value > MAX_PURGE_OLDER_THAN_DAYS:
        raise argparse.ArgumentTypeError(f"{MAX_PURGE_OLDER_THAN_DAYS} 이하여야 합니다: {raw}")
    return value


def _aware_datetime(raw: str) -> datetime:
    try:
        value = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"ISO 8601 시각이 아닙니다: {raw}") from exc
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError(f"시간대가 필요합니다 (예: 2026-01-31T09:00+09:00): {raw}")
    return value


def _batch_size(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"정수가 아닙니다: {raw}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"1 이상이어야 합니다: {raw}")
    return value


def _krw_amount(raw: str) -> Decimal:
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise argparse.ArgumentTypeError("금액이 숫자가 아닙니다") from exc
    if not value.is_finite() or value < 0:
        raise argparse.ArgumentTypeError("0 이상의 금액이어야 합니다")
    return value


def _ttl_days(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"정수가 아닙니다: {raw}") from exc
    if not 1 <= value <= 365:
        raise argparse.ArgumentTypeError(f"1~365 사이여야 합니다: {raw}")
    return value


def _uuid_arg(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"토큰 ID(UUID) 형식이 아닙니다: {raw}") from exc


def _email_arg(raw: str) -> str:
    email = normalize_email(raw)
    if email is None:
        raise argparse.ArgumentTypeError(f"이메일 주소 형식이 아닙니다: {raw}")
    return email


def _tag_arg(raw: str) -> str:
    try:
        return normalize_tag(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _tags_arg(raw: str) -> tuple[str, ...]:
    try:
        return normalize_tags(raw.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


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
    p_sync.add_argument(
        "directory",
        nargs="+",
        help="동기화할 로컬 폴더 / Obsidian Vault 경로. 여러 개면 한 폴더가 실패해도 나머지를 이어서 동기화",
    )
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
        help="로컬에서 삭제되거나 제외된 이 폴더 출처 문서를 archived 처리 (10건과 20%%를 모두 넘으면 건너뛰고 종료 코드 1)",
    )
    p_sync.add_argument(
        "--allow-mass-archive",
        action="store_true",
        help="빈 폴더와 대량 보관 방지를 이번 실행에서만 넘김 (직접 확인한 정리에만 사용, 예약 작업에 넣지 않음)",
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

    p_purge = sub.add_parser(
        "purge-archived",
        help="보관(archived) 상태 문서와 그 청크를 영구 삭제 (활성·deprecated 문서는 대상 아님)",
        description=(
            "보관(archived) 문서와 그 청크를 영구 삭제한다. 실제 삭제에는 --older-than-days가 필요하다. "
            f"운영 규칙 {PURGE_RULE_KEY}가 꺼졌거나 조회에 실패하면 지우지 않는다. "
            "종료 코드: 0 완료, 1 규칙이 꺼져 지우지 않음, 2 오류."
        ),
    )
    p_purge.add_argument(
        "--workspace",
        default=workspace,
        help=(
            f"워크스페이스 ID 하나 (기본: {workspace_h}, KNOWGATE_DEFAULT_WORKSPACE). "
            "지정하지 않으면 기본 워크스페이스만 정리하고 다른 워크스페이스는 지우지 않음"
        ),
    )
    p_purge.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_purge.add_argument(
        "--older-than-days",
        type=_purge_days,
        default=None,
        metavar="N",
        help=f"마지막 변경(updated_at)이 N일보다 오래된 보관 문서만 삭제 (1~{MAX_PURGE_OLDER_THAN_DAYS}, 0은 --dry-run에서만)",
    )
    p_purge.add_argument(
        "--all-ages", action="store_true", help="기간과 상관없이 보관 문서 전체를 삭제 (--yes와 함께 줄 때만)"
    )
    p_purge.add_argument("--yes", action="store_true", help="--all-ages 전체 삭제를 확인")
    p_purge.add_argument("--dry-run", action="store_true", help="삭제하지 않고 대상 문서·청크 수만 출력")
    p_purge.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_restore = sub.add_parser(
        "restore-archived",
        help="폴더 동기화가 보관한 문서를 시각 범위로 묶어 되살리기 (기본: 미리 보기)",
        description=(
            "한 폴더에서 온 보관 문서를 보관 시각 범위로 묶어 되살린다. 다시 임베딩하지 않는다. "
            "같은 경로에 활성본이 있으면 건너뛰고, 없으면 가장 최근 보관본 하나만 되살린다. "
            "자동 동기화를 멈추고 원본 폴더를 먼저 복구한 뒤 실행한다. "
            "일부러 제외한 문서도 범위에 들면 함께 돌아오므로 미리 보기 목록을 확인한다."
        ),
    )
    p_restore.add_argument("directory", help="동기화할 때 쓴 폴더 경로 (컨테이너에서 동기화했다면 컨테이너 안 경로)")
    p_restore.add_argument(
        "--since", type=_aware_datetime, required=True, metavar="TIME", help="이 시각 이후 보관분 (시간대 포함 ISO 8601)"
    )
    p_restore.add_argument(
        "--until", type=_aware_datetime, default=None, metavar="TIME", help="이 시각까지 보관분 (기본: 지금)"
    )
    p_restore.add_argument(
        "--workspace", default=workspace, help=f"워크스페이스 ID (기본: {workspace_h}, KNOWGATE_DEFAULT_WORKSPACE)"
    )
    p_restore.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_restore.add_argument("--apply", action="store_true", help="실제로 되살리기 (없으면 미리 보기)")
    p_restore.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_rchk = sub.add_parser(
        "rule-check",
        help="/status 운영 규칙 활성 여부 확인 (활성/미등록 시 exit 0, 명시적 OFF 시 exit 1, 조회 실패 시 exit 2)",
    )
    p_rchk.add_argument("rule_key", help="확인할 운영 규칙 키 (예: sync-5min-change-detect, ops-archive-purge)")
    p_rchk.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_rchk.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_improve = sub.add_parser(
        "improve", help="자가개선 루프를 한 번 실행 (적용·유료 모델 호출 없음, 꺼짐·완료 시 exit 0, 중단 시 1, 오류 시 2)",
    )
    p_improve.add_argument("--once", action="store_true", help="한 번만 실행하고 끝낸다 (상주 실행은 없음)")
    p_improve.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
    p_improve.add_argument("--mode", choices=IMPROVE_MODES, default=cfg.improvement_mode,
                           help="이번 실행의 모드. KNOWGATE_IMPROVEMENT_MODE보다 높일 수 없다")
    p_improve.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")
    improve_sub = p_improve.add_subparsers(dest="improve_command")
    p_state = improve_sub.add_parser("state", help="테넌트의 현재 모드·정지 사유·state_version을 읽기만 한다 (성공 0, 오류 2)")
    p_state.add_argument("--tenant", required=True, help="테넌트 ID")
    p_state.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")
    p_mode = improve_sub.add_parser(
        "mode", help="소유자가 테넌트의 루프 스위치를 바꾼다 (성공 0, 현재 상태와 맞지 않아 거부 1, 오류 2)")
    p_mode.add_argument("--tenant", required=True, help="테넌트 ID")
    p_mode.add_argument("--set", choices=IMPROVE_MODES, required=True, dest="target_mode",
                        help="바꿀 모드. KNOWGATE_IMPROVEMENT_MODE보다 높일 수 없다")
    p_mode.add_argument("--expected-mode", choices=IMPROVE_MODES, required=True, help="지금 모드로 알고 있는 값. 다르면 거부한다")
    p_mode.add_argument("--expected-state-version", type=int, required=True,
                        help="improve state가 보여 준 state_version. 그 뒤에 쓰기가 있었으면 거부한다")
    p_mode.add_argument("--reason", required=True, help="감사 기록에 남길 이유 (비밀값 금지)")
    p_mode.add_argument("--ack-halt", help="정지를 풀 때 필요: 확인한 halted_reason 전체")
    p_mode.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_metabolism = sub.add_parser(
        "metabolism", help="지식 가지치기 후보, 유료 퇴비화 요약, 원장 채우기, 검색 문서 재조립, 소각 기록 조회 (postgres 전용. "
                           "유료 모델은 compost --once, 임베딩 모델은 rebuild --apply --allow-create만 호출)")
    metabolism_sub = p_metabolism.add_subparsers(dest="metabolism_command", required=True)
    p_prune = metabolism_sub.add_parser("prune", help="설정된 모드로 실행. propose면 승인용 제안 묶음도 출력 (성공 0, 오류 2)")
    p_prune.add_argument("--mode", choices=IMPROVE_MODES, default=cfg.metabolism_mode,
                         help="이번 실행의 모드. KNOWGATE_METABOLISM_MODE보다 높일 수 없다")
    p_prune.add_argument("--stage", action="store_true",
                         help="후보를 소유자 승인함에 올린다. propose에서만 동작하고 적용은 하지 않는다 (이미 올린 제안은 건너뜀)")
    p_observe = metabolism_sub.add_parser("observe", help="prune --mode observe와 같다")
    p_observe.set_defaults(mode="observe", stage=False)
    for command in (p_prune, p_observe):
        command.add_argument("--tenant", default=tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
        command.add_argument("--workspace", default=workspace,
                             help=f"워크스페이스 ID (기본: {workspace_h}, KNOWGATE_DEFAULT_WORKSPACE)")
        command.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")
    p_ledger_sync = metabolism_sub.add_parser(
        "ledger-sync", help="원장에 없는 문서를 찾아 기록 (기본: 미리 보기, --apply로 기록. 다시 실행해도 중복 없음)")
    p_ledger_sync.add_argument("--apply", action="store_true", help="원장에 실제로 기록")
    p_ledger_sync.add_argument("--batch-size", type=_batch_size, default=50, help="한 번에 읽을 문서 수 (기본: 50)")
    p_ledger_sync.add_argument("--workspace-id", "--workspace", dest="workspace", default=None,
                               help="워크스페이스 ID (기본: 테넌트의 모든 워크스페이스)")
    p_complete = metabolism_sub.add_parser(
        "complete", help="문서의 작업 완료 시각을 원장에 기록 (메모와 업로드 문서만. 거부 2)")
    p_complete.add_argument("doc_id", type=_uuid_arg, help="문서 UUID")
    p_complete.add_argument("--completed-at", type=_aware_datetime, default=None, metavar="TIME",
                            help="완료 시각 (시간대 포함 ISO 8601, 기본: 지금)")
    p_rebuild = metabolism_sub.add_parser(
        "rebuild", help="원장대로 검색 문서를 고칠 계획 (기본: 미리 보기, --apply --expected-plan으로 적용. 거부 2)")
    p_rebuild.add_argument("--apply", action="store_true", help="계획을 적용 (propose에서만)")
    p_rebuild.add_argument("--expected-plan", dest="expected_plan_hash", default=None, metavar="HASH",
                           help="미리 보기의 plan_hash. 그 뒤에 계획이 달라졌으면 아무것도 바꾸지 않고 거부한다")
    p_rebuild.add_argument("--allow-create", action="append", dest="allow_create_document_ids", default=None,
                           metavar="DOC_ID", help="없어진 문서 중 다시 만들 문서 UUID (반복 가능. 지정하지 않으면 만들지 않음)")
    p_tombstones = metabolism_sub.add_parser(
        "tombstones", help="소각된 문서의 지문·사유·시각 조회 (읽기 전용. 소각은 소유자 승인함에서만 한다)")
    p_compost = metabolism_sub.add_parser(
        "compost", help="완료된 작업 문서를 유료 모델로 요약해 소유자 승인함에 올린다 (propose와 이번 달 월간 승인 필요. "
                        "적용은 하지 않음. 거부 2)")
    p_compost.add_argument("--once", action="store_true", help="한 번 실행 (필수)")
    p_compost.add_argument("--max-bundles", type=_batch_size, default=None, metavar="N",
                           help="이번에 요약할 묶음 수의 상한. 묶음 하나가 유료 호출 한 번이다 (기본: 모두)")
    p_compost.add_argument("--workspace-id", "--workspace", dest="workspace", default=None,
                           help="워크스페이스 ID (기본: 테넌트의 모든 워크스페이스)")
    p_budget = metabolism_sub.add_parser("budget", help="비용이 확정되지 않은 유료 호출의 격리와 정산")
    budget_sub = p_budget.add_subparsers(dest="budget_command", required=True)
    p_resolve = budget_sub.add_parser(
        "resolve", help="청구서에서 확인한 금액으로 미확정(unsettled_unknown) 예약을 정산 (거부 2)",
        description="청구서에서 확인한 금액으로 미확정 예약을 정산한다. 그 호출의 프로세스가 끝났는지 먼저 확인한다. "
                    "아직 돌고 있으면 나중에 확정되는 비용이 여기서 정한 금액과 다를 수 있다.")
    p_resolve.add_argument("reservation_id", help="예약 ID")
    p_resolve.add_argument("--actual-krw", type=_krw_amount, required=True, metavar="AMOUNT", help="실제 청구액(원)")
    p_resolve.add_argument("--reason", default=None, help="확인한 근거 한 줄. 0원이면 필수이고 비밀값은 거부한다")
    p_quarantine = budget_sub.add_parser(
        "quarantine", help="1시간 넘게 끝나지 않은(pending) 예약 하나를 미확정으로 격리. 금액은 바꾸지 않는다 (propose에서만. 거부 2)")
    p_quarantine.add_argument("reservation_id", help="heal 출력의 예약 ID")
    for command in (p_ledger_sync, p_complete, p_rebuild, p_tombstones, p_compost, p_resolve, p_quarantine):
        command.add_argument("--tenant-id", "--tenant", dest="tenant", default=tenant,
                             help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
        command.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_heal = sub.add_parser(
        "heal", help="고착된 유료 호출 예약을 격리하고 대사 원장의 누락을 보정하며 그 밖의 이상을 알림 (기본: 미리 보기, postgres 전용. "
                     "이상 없음 0, 사람이 볼 것 있음 1, 실행 불가 2)")
    p_heal.add_argument("--once", action="store_true", help="한 번 실행 (필수)")
    p_heal.add_argument("--scope", choices=("budget", "ledger", "all"), default="budget",
                        help="살펴볼 범위: budget 유료 호출 예약, ledger 대사 원장, all 둘 다와 알리기만 하는 점검 전부 (기본: budget)")
    p_heal.add_argument("--apply", action="store_true", help="실제로 격리·보정 (KNOWGATE_HEALING_MODE=heal에서만)")
    p_heal_reset = p_heal.add_subparsers(dest="heal_command").add_parser(
        "reset", help="연속 실패로 멈춘 대상을 다시 시도하게 한다. 원인을 확인한 소유자용 (heal에서만. 거부 2)")
    p_heal_reset.add_argument("action", choices=[action.value for action in HealingActionKind], help="멈춘 액션")
    p_heal_reset.add_argument("target", help="heal 출력의 대상 ID")
    p_heal_reset.add_argument("--reason", required=True, help="확인한 원인 한 줄. 원장에 남고 비밀값은 거부한다")
    # 하위 명령의 기본값은 앞에서 준 --tenant와 --json을 덮으므로 두지 않는다
    for command, default_tenant, default_json in (
            (p_heal, tenant, False), (p_heal_reset, argparse.SUPPRESS, argparse.SUPPRESS)):
        command.add_argument("--tenant", default=default_tenant, help=f"테넌트 ID (기본: {tenant_h}, KNOWGATE_DEFAULT_TENANT)")
        command.add_argument("--json", action="store_true", dest="as_json", default=default_json, help="JSON 형식으로 출력")

    p_mpub = sub.add_parser(
        "memory-publish",
        help="save_memory가 GitHub 커밋을 미룬 글 조회 (기본: 미리 보기, --apply로 커밋)",
    )
    p_mpub.add_argument(
        "--id",
        type=_uuid_arg,
        action="append",
        dest="document_ids",
        help="이 문서만 처리하고 본문도 출력 (반복 가능). 분류기 판정을 받지 못한 글은 읽어 본 뒤 --id로 지정해야 커밋한다",
    )
    p_mpub.add_argument("--apply", action="store_true", help="GitHub에 실제로 커밋")
    p_mpub.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_tokens = sub.add_parser(
        "tokens",
        help="이메일 인증으로 발급한 개인 API 토큰 조회·회수·비상 발급 (postgres 백엔드)",
    )
    tokens_sub = p_tokens.add_subparsers(dest="tokens_command", required=True)

    p_tlist = tokens_sub.add_parser("list", help="발급 토큰 목록 (토큰 원문은 저장하지 않으므로 표시하지 않음)")
    p_tlist.add_argument("--email", type=_email_arg, default=None, help="이 이메일의 토큰만")
    p_tlist.add_argument("--include-revoked", action="store_true", help="회수한 토큰도 표시")
    p_tlist.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_trevoke = tokens_sub.add_parser("revoke", help="토큰 회수 (이메일의 모든 토큰 또는 토큰 ID 하나)")
    target = p_trevoke.add_mutually_exclusive_group(required=True)
    target.add_argument("--email", type=_email_arg, default=None, help="이 이메일의 회수되지 않은 토큰 전부")
    target.add_argument("--id", type=_uuid_arg, default=None, dest="token_id", help="토큰 ID(tokens list의 id)")
    p_trevoke.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    p_tissue = tokens_sub.add_parser(
        "issue",
        help="비상·초기 설정용 토큰 직접 발급 (토큰은 이번에 한 번만 출력)",
    )
    p_tissue.add_argument("--email", type=_email_arg, required=True, help="토큰 소유자 이메일(허용 도메인)")
    p_tissue.add_argument(
        "--roles",
        default=None,
        help="역할(쉼표 구분, 기본: KNOWGATE_AUTH_TOKEN_ROLES 또는 KNOWGATE_DEFAULT_ROLES). sec_admin은 줄 수 없다",
    )
    p_tissue.add_argument(
        "--ttl-days", type=_ttl_days, default=None, metavar="N", help="유효 기간(1~365일, 기본: KNOWGATE_AUTH_TOKEN_TTL_DAYS)"
    )
    p_tissue.add_argument("--label", default="cli-issued", help="토큰 메모 (기본: cli-issued)")
    p_tissue.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력(토큰 포함)")

    p_tags = sub.add_parser("user-tags", help="사용자 분류 태그 관리 (권한·문서 ACL과 무관, postgres 전용)")
    tags_sub = p_tags.add_subparsers(dest="tags_command", required=True)
    p_set = tags_sub.add_parser("set", help="이메일의 태그 전체를 교체")
    p_set.add_argument("--email", type=_email_arg, required=True)
    p_set.add_argument("--tags", type=_tags_arg, required=True, help="쉼표 구분 slug (예: dev,design)")
    p_list = tags_sub.add_parser("list", help="이메일 또는 태그로 조회")
    tags_target = p_list.add_mutually_exclusive_group(required=True)
    tags_target.add_argument("--email", type=_email_arg)
    tags_target.add_argument("--tag", type=_tag_arg)
    p_list.add_argument("--limit", type=int, default=100, help="최대 사용자 수 (1~1000, 기본 100)")
    p_list.add_argument("--after-email", type=_email_arg, help="이 이메일 다음부터 조회 (이메일 오름차순)")
    p_clear = tags_sub.add_parser("clear", help="이메일의 분류 태그 전체 삭제")
    p_clear.add_argument("--email", type=_email_arg, required=True)
    for p in (p_set, p_list, p_clear):
        p.add_argument("--json", action="store_true", dest="as_json", help="JSON 형식으로 출력")

    members = sub.add_parser("members", help="워크스페이스 멤버십과 역할 관리 (postgres 전용)")
    member_commands = members.add_subparsers(dest="members_command", required=True)
    for action in ("add", "grant", "revoke", "suspend", "reactivate", "bootstrap-admin"):
        command = member_commands.add_parser(action)
        command.add_argument("--email", type=_email_arg, required=True)
        command.add_argument("--actor", type=_email_arg, required=True)
        command.add_argument("--reason", required=True)
        if action in ("grant", "revoke"):
            command.add_argument("--role", required=True)
            command.add_argument("--workspace", required=True, help="워크스페이스 ID 또는 테넌트 전체 (*)")
        if action in ("grant", "revoke", "suspend", "reactivate"):
            command.add_argument("--break-glass", action="store_true")
    for action in ("list", "audit"):
        command = member_commands.add_parser(action)
        command.add_argument("--email", type=_email_arg)
    member_commands.add_parser("import-preview", help="활성 토큰의 이메일과 기존 역할을 조회")
    revoke_non_members = member_commands.add_parser("revoke-non-members", help="활성 멤버십이 없는 이메일의 토큰 회수")
    revoke_non_members.add_argument("--actor", type=_email_arg, required=True)
    revoke_non_members.add_argument("--reason", required=True)

    return parser


def _run_sync(
    args: argparse.Namespace,
    knowledge_svc: KnowledgeService,
    jev_classifier: KnowGateJevClassifier | None,
) -> int:
    roles = [r.strip() for r in args.roles.split(",") if r.strip()]
    auto_path_tags = True
    if isinstance(knowledge_svc.repo, PostgresKnowledgeRepository):
        from knowgate.status.rules import PostgresOperatingRulesStore

        auto_path_tags = PostgresOperatingRulesStore(knowledge_svc.repo, flag_cache_ttl=0.0).is_rule_enabled(
            args.tenant, "sync-path-auto-tags", default=True
        )
    reports: list[FolderSyncReport] = []
    exit_code = 0
    for directory in args.directory:
        try:
            report = sync_markdown_folder(
                knowledge_svc,
                directory,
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
                auto_path_tags=auto_path_tags,
                allow_mass_archive=args.allow_mass_archive,
            )
        except Exception as exc:  # noqa: BLE001
            # 어떤 오류든 한 폴더의 실패가 나머지 폴더의 동기화를 막지 않게 한다
            detail = " ".join(str(exc).split()) or type(exc).__name__
            if not isinstance(exc, (OSError, RuntimeError, ValueError, psycopg.Error)):
                detail = f"{type(exc).__name__}: {detail}"
            prefix = f"{directory}: " if len(args.directory) > 1 else ""
            print(f"ERROR: {prefix}{detail}", file=sys.stderr)
            exit_code = 2
            continue
        reports.append(report)
        for problem in report.problems:
            print(f"ERROR: {report.root_dir}: {problem}", file=sys.stderr)
        if report.problems:
            exit_code = max(exit_code, 1)
        if not args.as_json:
            _print_sync_report(report)

    if args.as_json:
        if len(args.directory) > 1:
            print(json.dumps([r.model_dump(mode="json") for r in reports], ensure_ascii=False, indent=2))
        elif reports:
            print(reports[0].model_dump_json(indent=2))
    return exit_code


def _print_sync_report(report: FolderSyncReport) -> None:
    mode = "DRY-RUN" if report.dry_run else "SYNCED"
    blocked = f", archive_blocked={report.archive_blocked}" if report.archive_blocked else ""
    print(
        f"[{mode}] {report.root_dir} "
        f"(created={report.created}, updated={report.updated}, "
        f"unchanged={report.unchanged}, archived={report.archived}, skipped={report.skipped}{blocked})"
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


def _run_restore_archived(args: argparse.Namespace, knowledge_svc: KnowledgeService) -> int:
    try:
        report = restore_archived_folder(
            knowledge_svc,
            args.directory,
            since=args.since,
            until=args.until or utc_now(),
            tenant_id=args.tenant,
            workspace_id=args.workspace,
            dry_run=not args.apply,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        mode, verb = ("DRY-RUN", "되살릴 예정") if report.dry_run else ("RESTORED", "되살림")
        print(
            f"[{mode}] {report.root_dir} (tenant={report.tenant_id}, workspace={report.workspace_id}): "
            f"{verb} {report.restored}건 · 건너뜀 {report.skipped}건"
        )
        for item in report.files:
            print(f"  - [{item.action}] {item.path} (보관 {item.archived_at.isoformat()})")
        if report.dry_run and report.restored:
            print("실제로 되살리려면 자동 동기화를 멈추고 --apply를 붙여 다시 실행하세요.")
    return 1 if any(f.action == "skipped_changed" for f in report.files) else 0


def _run_status(args: argparse.Namespace, cfg: Settings, knowledge_svc: KnowledgeService) -> int:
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


def _lookup_rule(knowledge_svc: KnowledgeService, tenant_id: str, rule_key: str) -> bool | None:
    """켜짐 True, 꺼짐 False, 미등록 None. 조회 실패는 _CliError다."""
    if not isinstance(knowledge_svc.repo, PostgresKnowledgeRepository):
        return None
    from knowgate.status.rules import PostgresOperatingRulesStore

    try:
        return PostgresOperatingRulesStore(knowledge_svc.repo, flag_cache_ttl=0.0).lookup_rule_enabled(
            tenant_id, rule_key
        )
    except Exception as exc:  # 어떤 실패도 켜짐이나 꺼짐으로 답하지 않는다
        detail = " ".join(str(exc).split()) or type(exc).__name__
        raise _CliError(f"운영 규칙 {rule_key}를 조회하지 못했습니다: {detail}") from exc


_RULE_STATES = {True: "enabled", False: "disabled", None: "unregistered"}


def _run_rule_check(args: argparse.Namespace, knowledge_svc: KnowledgeService) -> int:
    found = _lookup_rule(knowledge_svc, args.tenant, args.rule_key)
    enabled = found is not False
    if args.as_json:
        print(
            json.dumps(
                {"tenant_id": args.tenant, "rule_key": args.rule_key, "enabled": enabled, "state": _RULE_STATES[found]}
            )
        )
    else:
        print(f"{args.rule_key}={'enabled' if enabled else 'disabled'}")
        if found is None:
            print(f"NOTE: {args.rule_key}는 등록되지 않은 규칙이라 켜짐으로 답했습니다.", file=sys.stderr)
    return 0 if enabled else 1


def _purge_option_error(args: argparse.Namespace) -> str | None:
    if args.all_ages and args.older_than_days is not None:
        return "--all-ages와 --older-than-days는 함께 쓸 수 없습니다."
    if args.dry_run:
        return None
    if args.all_ages:
        return None if args.yes else "보관 문서 전체를 지우려면 --all-ages와 --yes를 함께 주세요."
    if not args.older_than_days:
        return (
            "실제 삭제에는 1 이상의 --older-than-days N이 필요합니다. 대상만 보려면 --dry-run을, "
            "기간과 상관없이 모두 지우려면 --all-ages --yes를 쓰세요."
        )
    return None


def _run_purge_archived(args: argparse.Namespace, cfg: Settings, knowledge_svc: KnowledgeService) -> int:
    rule_state = "unknown"
    try:
        rule_state = _RULE_STATES[_lookup_rule(knowledge_svc, args.tenant, PURGE_RULE_KEY)]
    except _CliError as exc:
        if not args.dry_run:
            raise _CliError(f"{exc} 보관 문서를 지우지 않았습니다.") from exc
        print(f"WARNING: {exc}", file=sys.stderr)
    skipped = rule_state == "disabled" and not args.dry_run
    result = {"documents": 0, "chunks": 0} if skipped else knowledge_svc.purge_archived_documents(
        tenant_id=args.tenant,
        workspace_id=args.workspace,
        older_than_days=args.older_than_days,
        dry_run=args.dry_run,
    )
    summary = {
        "storage": cfg.knowgate_storage_backend,
        "tenant_id": args.tenant,
        "workspace_id": args.workspace,
        "older_than_days": args.older_than_days,
        "dry_run": args.dry_run,
        "rule_state": rule_state,
        "documents": result["documents"],
        "chunks": result["chunks"],
    }
    if args.as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        mode = "DRY-RUN" if args.dry_run else "SKIPPED" if skipped else "PURGED"
        verb = "삭제 예정" if args.dry_run else "삭제"
        period = "전체" if args.older_than_days is None else f"{args.older_than_days}일 이전 변경분"
        print(
            f"[{mode}] 보관 문서 정리 (tenant={args.tenant}, workspace={args.workspace}, 기간={period}, "
            f"규칙={rule_state}): 문서 {summary['documents']}건 · 청크 {summary['chunks']}건 {verb}"
        )
    if skipped:
        print(f"운영 규칙 {PURGE_RULE_KEY}가 꺼져 있어 지우지 않았습니다.", file=sys.stderr)
        return 1
    return 0


class _CliError(RuntimeError):
    """사용자에게 한 줄로 알리고 종료 코드 2로 끝낼 오류."""


_PUBLISH_LABELS = {
    "ready": "올릴 수 있음",
    "published": "올림",
    "needs_review": "확인 필요(분류기 판정 없음, --id로 읽고 지정)",
    "github_changed": "올리지 않음(GitHub 본문이 다름, save_memory로 다시 저장)",
    "github_check_failed": "GitHub 조회 실패",
    "github_write_failed": "GitHub 쓰기 실패",
    "no_repository": "연결된 저장소 없음",
}


def _run_memory_publish(args: argparse.Namespace, cfg: Settings, knowledge_svc: KnowledgeService) -> int:
    sink = build_github_sink(cfg)
    if sink is None:
        raise RuntimeError("KNOWGATE_MEMORY_GITHUB_TOKEN과 KNOWGATE_MEMORY_GITHUB_REPOS가 필요합니다.")
    writer = PersonalMemoryWriter(knowledge_svc, allowed_workspaces=list(sink.workspace_repos), sink=sink)
    ids = set(args.document_ids) if args.document_ids else None
    results = writer.publish_deferred(cfg.knowgate_default_tenant, document_ids=ids, apply=args.apply)
    missing = sorted(str(i) for i in (ids or set()) if str(i) not in {r["document_id"] for r in results})
    if args.as_json:
        print(json.dumps({"applied": args.apply, "documents": results, "not_found": missing}, ensure_ascii=False, indent=2))
    else:
        print(f"[{'APPLY' if args.apply else 'DRY-RUN'}] GitHub 커밋을 미룬 글 {len(results)}건")
        for r in results:
            print(f"- {r['document_id']} {r['workspace_id']}/{r['source_filename']} | {r['title']} | {_PUBLISH_LABELS[r['result']]}")
            if r["content"] is not None and not args.apply:
                print(r["content"])
        for i in missing:
            print(f"- {i} 미룬 글이 아니거나 없음")
    if missing or (args.apply and any(r["result"] not in ("published", "needs_review") for r in results)):
        return 1
    return 0


def _run_improve(args: argparse.Namespace, cfg: Settings) -> int:
    if IMPROVE_MODES.index(args.mode) > IMPROVE_MODES.index(cfg.improvement_mode):
        print(f"ERROR: --mode {args.mode}는 설정({cfg.improvement_mode})보다 높습니다. KNOWGATE_IMPROVEMENT_MODE는 소유자가 바꿉니다.",
              file=sys.stderr)
        return 2
    if args.mode == "off":
        result: dict[str, Any] = {"mode": "off", "db_touched": False, "status": "disabled (off)"}
    elif cfg.knowgate_storage_backend != "postgres":
        print("ERROR: improve는 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다.", file=sys.stderr)
        return 2
    else:
        try:
            result = _improve_once(args, cfg)
        except (OSError, PermissionError, RuntimeError, ValueError, psycopg.Error) as exc:
            print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
            return 2
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"improve: {result['status']}")
        for item in result.get("candidates", ()):
            print(f"  {item['target_key']}: {item['status'] or '저장 안 함'} {', '.join(item['reasons'])}".rstrip())
    return 1 if result.get("stopped") else 0


def _run_improve_mode(args: argparse.Namespace, cfg: Settings) -> int:
    """state와 mode. 서버에서 명령을 실행할 수 있는 사람이 소유자다. 규칙은 API와 같은 store.switch_mode가 정한다."""
    if cfg.improvement_mode == "off" or cfg.knowgate_storage_backend != "postgres":
        print("ERROR: improve state·mode에는 KNOWGATE_IMPROVEMENT_MODE=observe|propose와 KNOWGATE_STORAGE_BACKEND=postgres가 필요합니다.",
              file=sys.stderr)
        return 2
    from knowgate.improve.store import PostgresImprovementStore
    from knowgate.improve.types import ForbiddenTransition, ImprovementMode

    refused: tuple[str, ...] = ()
    try:
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            store = PostgresImprovementStore(repo)
            try:
                state = store.get_versioned_state(args.tenant) if args.improve_command == "state" else store.switch_mode(
                    args.tenant, ImprovementMode(args.target_mode), expected=ImprovementMode(args.expected_mode),
                    expected_version=args.expected_state_version, ceiling=ImprovementMode(cfg.improvement_mode), reason=args.reason,
                    acknowledge_halt=args.ack_halt is not None, expected_halted_reason=args.ack_halt)
            except ForbiddenTransition as exc:
                refused, state = exc.reasons, store.get_versioned_state(args.tenant)
    except ValidationError:  # 입력값을 되풀이하지 않는다
        print("ERROR: --reason은 비밀값이 없는 1~500자 한 줄이어야 합니다.", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({**state, "refused": refused}, ensure_ascii=False, indent=2, default=str))
    else:
        print(f"improve mode: {'거부 (' + ', '.join(refused) + '), 현재 ' if refused else ''}{state['mode']}"
              f", state_version={state['state_version']}"
              f"{', halted_reason=' + state['halted_reason'] if state['halted_reason'] else ''}")
    return 1 if refused else 0


def _improve_once(args: argparse.Namespace, cfg: Settings) -> dict[str, Any]:
    from functools import cache

    from knowgate.domain.models import DocumentStatus, Principal
    from knowgate.eval.runner import run_benchmark
    from knowgate.improve.gates import OfflineGateRunner
    from knowgate.improve.loop import ImprovementLoopRunner, SignalBatch
    from knowgate.improve.plan_binding import ledger_signals
    from knowgate.improve.signals import SignalReader, acl_signature
    from knowgate.improve.store import PostgresImprovementStore
    from knowgate.improve.types import AccessScope, ImprovementMode
    from knowgate.tasks.retrospective import TEMPLATES

    workspace, user = cfg.knowgate_default_workspace, cfg.knowgate_default_user
    # 루프가 실행 내내 연결 하나를 잡고 있어 최소 두 개가 필요하다.
    with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=max(2, cfg.knowgate_db_pool_max)) as repo:

        def read_signals(tenant: str) -> SignalBatch:
            principal = Principal(user_id=user, roles=cfg.default_roles_list(), tenant_id=tenant, workspace_id=workspace)
            scope = AccessScope(
                tenant_id=tenant, workspace_id=workspace, status=DocumentStatus.ACTIVE, effective_date=None,
                acl_signature=acl_signature(tenant, workspace, KnowledgeTier.PERSONAL, owner_id=user))
            # 후보는 작업 원장(3E) 신호에서만 나온다. 오답 신고와 문서 신호는 건수로만 보인다.
            return SignalBatch(scope, (*ledger_signals(repo, principal, profile=cfg.knowgate_jev_profile),
                                       *SignalReader(repo._connect).read(principal).signals))

        gates = OfflineGateRunner(run_eng_ops=cache(lambda: run_benchmark("eng_ops")[1]))
        found = ImprovementLoopRunner(PostgresImprovementStore(repo), gates, read_signals, TEMPLATES).run_once(
            args.tenant, mode=ImprovementMode(args.mode))
    status = f"stopped ({found.stopped})" if found.stopped else f"done ({found.mode}, signals={found.signals})"
    return {**asdict(found), "status": status}


def _without_row_values(exc: Exception) -> str:
    """PostgreSQL의 DETAIL과 검증 오류의 입력값에는 문서 본문이 섞일 수 있어 뺀다."""
    if isinstance(exc, ValidationError):
        return f"{exc.title} 검증 실패 ({', '.join('.'.join(map(str, error['loc'])) for error in exc.errors())})"
    if isinstance(exc, psycopg.Error) and exc.diag.message_primary:
        return exc.diag.message_primary
    return " ".join(str(exc).split())


def _run_metabolism_ledger(args: argparse.Namespace, cfg: Settings) -> int:
    if cfg.metabolism_mode == "off":
        print("ERROR: KNOWGATE_METABOLISM_MODE가 off라 원장을 읽거나 쓰지 않습니다.", file=sys.stderr)
        return 2
    if cfg.knowgate_storage_backend != "postgres":
        print("ERROR: metabolism은 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다.", file=sys.stderr)
        return 2
    from knowgate.metabolism.backfill import (
        BackfillStatus,
        backfill_ledger,
        complete_document,
    )
    from knowgate.metabolism.ledger import PostgresMetabolismLedger
    from knowgate.metabolism.purge import PostgresMetabolismPurger

    try:
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            ledger = PostgresMetabolismLedger(repo, mode=cfg.metabolism_mode)
            if args.metabolism_command == "tombstones":
                result = PostgresMetabolismPurger(repo, ledger, mode=cfg.metabolism_mode).list_tombstones(args.tenant)
            elif args.metabolism_command == "complete":
                result = complete_document(
                    repo, ledger, tenant_id=args.tenant, document_id=args.doc_id, completed_at=args.completed_at)
            else:
                result = backfill_ledger(
                    repo, ledger, tenant_id=args.tenant, workspace_id=args.workspace, apply=args.apply,
                    batch_size=args.batch_size)
    except (OSError, RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {_without_row_values(exc)}", file=sys.stderr)
        return 2
    if args.metabolism_command == "tombstones":
        if args.as_json:
            print(json.dumps({
                "mode": cfg.metabolism_mode, "tenant_id": args.tenant,
                "tombstones": [tombstone.model_dump(mode="json") for tombstone in result]}, ensure_ascii=False, indent=2))
            return 0
        print(f"tombstones ({cfg.metabolism_mode}): 소각 기록 {len(result)}건")
        for tombstone in result:
            print(f"  {tombstone.document_id}: {tombstone.incinerated_at.isoformat()} {tombstone.content_fingerprint} "
                  f"({tombstone.reason})")
    elif args.as_json:
        print(result.model_dump_json(indent=2))
    elif args.metabolism_command == "complete":
        print(f"{result.document_id}: 완료 시각 {result.completed_at.isoformat()} "
              f"{'기록' if result.appended else '이미 기록됨'}")
    else:
        done = f"기록 {result.recorded_count}건" if result.apply else "미리 보기 (--apply로 기록)"
        print(f"ledger-sync ({result.mode}): 문서 {result.scanned_documents}건, {done}")
        print(f"  기록 대상 {result.recordable_count}, 이미 기록됨 {result.already_recorded_count}, "
              f"원문 없음 {result.missing_raw_content_count}, 강등·소각 {result.skipped_demoted_count}, "
              f"본문 {result.estimated_body_bytes} bytes")
        if result.access_is_wider_count:
            print(f"  원장보다 권한이 넓은 문서 {result.access_is_wider_count}건(access_is_wider): "
                  f"{'넓은 권한을 원장에 확정했습니다.' if result.apply else '--apply는 넓은 권한을 원장에 확정합니다.'}")
        for item in result.items:
            if item.status is not BackfillStatus.ALREADY_RECORDED:
                print(f"  {item.document_id} [{item.source_type}]: {item.status}{f' ({item.reason})' if item.reason else ''}"
                      f"{' access_is_wider' if item.access_is_wider else ''}")
    return 0


def _run_metabolism_rebuild(args: argparse.Namespace, cfg: Settings) -> int:
    refused = None
    if cfg.metabolism_mode == "off":
        refused = "KNOWGATE_METABOLISM_MODE가 off라 재조립하지 않습니다."
    elif cfg.knowgate_storage_backend != "postgres":
        refused = "metabolism은 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다."
    elif args.apply and cfg.metabolism_mode != "propose":
        refused = "rebuild --apply는 KNOWGATE_METABOLISM_MODE=propose에서만 동작합니다."
    elif args.apply and not (args.expected_plan_hash or "").strip():
        refused = "--apply에는 미리 보기에서 확인한 --expected-plan <plan_hash>가 필요합니다."
    if refused:
        print(f"ERROR: {refused}", file=sys.stderr)
        return 2
    from knowgate.metabolism.rebuild import PostgresRoom2Rebuilder, RebuildActionKind

    try:
        may_create = tuple(str(UUID(document_id)) for document_id in args.allow_create_document_ids or ())
        parts = {}
        if args.apply and may_create:
            parts = {"connector": MarkdownFileConnector(), "embedder": build_ai_ports(cfg)[0]}
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            report = PostgresRoom2Rebuilder(repo, mode=cfg.metabolism_mode, **parts).rebuild(
                args.tenant, dry_run=not args.apply, allow_create_document_ids=may_create,
                expected_plan_hash=args.expected_plan_hash)
    except Exception as exc:  # noqa: BLE001 - 임베딩 제공자의 오류는 종류가 정해져 있지 않다
        known = isinstance(exc, (OSError, RuntimeError, ValueError, psycopg.Error))
        print(f"ERROR: {_without_row_values(exc) if known else type(exc).__name__}", file=sys.stderr)
        return 2
    if args.as_json:
        print(report.model_dump_json(indent=2))
        return 0
    print(f"rebuild ({report.mode}): "
          f"{'미리 보기 (쓰기 없음)' if report.dry_run else f'문서 {report.writes_performed}건 적용'}")
    print(f"  생성 {report.created_count}, 수정 {report.updated_count}, 소각 문서 제거 {report.removed_incinerated_count}, "
          f"본문 없음 {report.skipped_missing_body_count}, 그대로 {report.unchanged_count}")
    for item in report.items:
        if item.action is not RebuildActionKind.UNCHANGED or item.reason:
            print(f"  {item.document_id}: {item.action}{f' ({item.reason})' if item.reason else ''}")
    print(f"  plan_hash {report.plan_hash}")
    return 0


def _paid_metabolism_refusal(cfg: Settings) -> str | None:
    if cfg.metabolism_mode != "propose":
        return f"KNOWGATE_METABOLISM_MODE=propose에서만 동작합니다 (지금: {cfg.metabolism_mode})."
    if cfg.knowgate_storage_backend != "postgres":
        return "metabolism은 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다."
    return None


def _run_metabolism_compost(args: argparse.Namespace, cfg: Settings) -> int:
    refused, rate_key = _paid_metabolism_refusal(cfg), f"gemini/{cfg.gemini_chat_model}"
    if not args.once:
        refused = "compost에는 --once가 필요합니다."
    elif not refused and not cfg.gemini_api_key.strip():
        refused = "GEMINI_API_KEY가 없습니다."
    elif not refused and cfg.knowgate_krw_per_usd is None:
        refused = "KNOWGATE_KRW_PER_USD가 없어 비용을 계산할 수 없습니다."
    elif not refused and rate_key not in cfg.knowgate_usage_rates:
        refused = f"KNOWGATE_USAGE_RATES에 {rate_key} 단가가 없어 비용을 계산할 수 없습니다."
    if refused:
        print(f"ERROR: {refused}", file=sys.stderr)
        return 2
    from knowgate.adapters.ai.gemini_json import GeminiJsonAdapter, GeminiJsonError
    from knowgate.domain.budget import (
        METABOLISM_DEFAULT_MONTHLY_CAP_KRW,
        MONTHLY_CAP_KRW,
        BudgetError,
        PaidCallNotStartedError,
        UnsettledReservationError,
    )
    from knowgate.improve.budget import MonthlyBudgetGuard, PostgresBudgetStore
    from knowgate.improve.monthly_approval import PostgresMonthlyApprovalStore
    from knowgate.metabolism.apply import PostgresMetabolismApplier
    from knowgate.metabolism.compost_runner import COST_UNKNOWN, CompostRunner
    from knowgate.metabolism.composter import ComposterError, SecondPassComposter
    from knowgate.metabolism.ledger import PostgresMetabolismLedger
    from knowgate.metabolism.model_bridge import ComposterModelBridge
    from knowgate.metabolism.pruner import FirstPassPruner
    from knowgate.metabolism.signals import PostgresMetabolismSignalReader

    mode = cfg.metabolism_mode
    unsettled_hint = ("비용이 확정되지 않은 유료 호출이 있어 다음 호출이 막힙니다. 청구서를 확인한 뒤 "
                      "`knowgate metabolism budget resolve <예약 ID> --actual-krw <금액>`으로 정산하세요 "
                      "(예약 ID 찾기: docs/ai-native-operations-guide.md 9-3).")
    try:
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            ledger = PostgresMetabolismLedger(repo, mode=mode)
            guard = MonthlyBudgetGuard(
                PostgresBudgetStore(repo), args.tenant, monthly_cap_krw=MONTHLY_CAP_KRW,
                metabolism_cap_krw=METABOLISM_DEFAULT_MONTHLY_CAP_KRW)
            model = GeminiJsonAdapter(
                api_key=cfg.gemini_api_key.strip(), model=cfg.gemini_chat_model, usage_rates=cfg.knowgate_usage_rates,
                krw_per_usd=cfg.knowgate_krw_per_usd)
            report = CompostRunner(
                pruner=FirstPassPruner(PostgresMetabolismSignalReader(repo, ledger=ledger, mode=mode), mode=mode),
                ledger=ledger, composter=SecondPassComposter(budget=guard, model=ComposterModelBridge(model), mode=mode),
                applier=PostgresMetabolismApplier(repo, ledger, mode=mode),
                monthly_approvals=PostgresMonthlyApprovalStore(repo), mode=mode,
            ).run_once(args.tenant, workspace_id=args.workspace, max_bundles=args.max_bundles)
    except Exception as exc:  # noqa: BLE001 - 모르는 오류의 문구에는 문서 본문이나 API 키가 섞일 수 있어 종류만 알린다
        known = isinstance(exc, (BudgetError, ComposterError, PaidCallNotStartedError, GeminiJsonError, OSError,
                                 RuntimeError, ValueError, psycopg.Error))
        print(f"ERROR: {_without_row_values(exc) if known else type(exc).__name__}", file=sys.stderr)
        if isinstance(exc, (UnsettledReservationError, GeminiJsonError)):
            print(unsettled_hint, file=sys.stderr)
        return 2
    if report.stopped_reason == COST_UNKNOWN:
        print(f"WARNING: {unsettled_hint}", file=sys.stderr)
    if args.as_json:
        print(report.model_dump_json(indent=2))
        return 0
    print(f"compost ({report.mode}): 묶음 {report.bundles_found}개 중 {report.bundles_processed}개 요약, "
          f"유료 호출 {report.paid_calls}회, 확정 비용 {report.spent_krw}원")
    print(f"  승인함에 새로 {report.staged_count}건 올림, 적용하지 않음 (전에 올린 {report.skipped_already_staged}건 제외)")
    if report.stopped_reason:
        print(f"  중단: {report.stopped_reason}")
    return 0


def _run_metabolism_budget_resolve(args: argparse.Namespace, cfg: Settings) -> int:
    from knowgate.domain.budget import BudgetError
    from knowgate.improve.budget import (
        MonthlyBudgetGuard,
        PostgresBudgetStore,
        checked_resolution,
    )

    if refused := _paid_metabolism_refusal(cfg):
        print(f"ERROR: {refused}", file=sys.stderr)
        return 2
    try:
        _, reason = checked_resolution(args.reservation_id, args.actual_krw, args.reason)  # DB에 접속하기 전에
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            settled = MonthlyBudgetGuard(PostgresBudgetStore(repo), args.tenant).resolve_unsettled(
                args.reservation_id, args.actual_krw, reason=reason)
    except (BudgetError, OSError, RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {_without_row_values(exc)}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(settled.model_dump(
            mode="json", include={"reservation_id", "tenant_id", "status", "actual_krw"}) | {"reason": reason},
            ensure_ascii=False, indent=2))
    else:
        print(f"{settled.reservation_id}: {settled.month_key} 지출 {settled.actual_krw}원으로 정산")
    return 0


def _run_metabolism(args: argparse.Namespace, cfg: Settings) -> int:
    if args.metabolism_command == "compost":
        return _run_metabolism_compost(args, cfg)
    if args.metabolism_command == "budget":
        if args.budget_command == "quarantine":
            with _without_logs():
                return _run_metabolism_budget_quarantine(args, cfg)
        return _run_metabolism_budget_resolve(args, cfg)
    if args.metabolism_command in ("ledger-sync", "complete", "tombstones"):
        return _run_metabolism_ledger(args, cfg)
    if args.metabolism_command == "rebuild":
        return _run_metabolism_rebuild(args, cfg)
    if IMPROVE_MODES.index(args.mode) > IMPROVE_MODES.index(cfg.metabolism_mode):
        print(f"ERROR: 모드 {args.mode}는 설정({cfg.metabolism_mode})보다 높습니다. KNOWGATE_METABOLISM_MODE는 소유자가 바꿉니다.",
              file=sys.stderr)
        return 2
    if args.stage and args.mode != "propose":
        print(f"ERROR: prune --stage는 propose에서만 동작합니다 (지금: {args.mode}).", file=sys.stderr)
        return 2
    if args.mode != "off" and cfg.knowgate_storage_backend != "postgres":
        print("ERROR: metabolism은 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다.", file=sys.stderr)
        return 2
    from knowgate.metabolism.apply import PostgresMetabolismApplier
    from knowgate.metabolism.ledger import PostgresMetabolismLedger
    from knowgate.metabolism.pruner import FirstPassPruner
    from knowgate.metabolism.signals import (
        InMemoryMetabolismSignalReader,
        PostgresMetabolismSignalReader,
    )

    staged = ()
    try:
        if args.mode == "off":
            report = FirstPassPruner(InMemoryMetabolismSignalReader(mode="off"), mode="off").run(
                args.tenant, workspace_id=args.workspace)
        else:
            with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
                ledger = PostgresMetabolismLedger(repo, mode=args.mode)
                source = PostgresMetabolismSignalReader(repo, ledger=ledger, mode=args.mode)
                report = FirstPassPruner(source, mode=args.mode).run(args.tenant, workspace_id=args.workspace)
                if args.stage:
                    staged = PostgresMetabolismApplier(repo, ledger, mode=args.mode).stage_proposals(
                        args.tenant, report.proposals)
    except (OSError, RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {_without_row_values(exc)}", file=sys.stderr)
        return 2
    if args.as_json and args.stage:
        print(json.dumps(report.model_dump(mode="json") | {
            "staged": True, "staged_count": len(staged),
            "staged_proposal_ids": [proposal.proposal_id for proposal in staged]}, ensure_ascii=False, indent=2))
    elif args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        print(f"metabolism ({report.mode}): 문서 {report.scanned_documents}건 중 후보 {report.candidate_count}건")
        for proposal in report.proposals:
            print(f"  {proposal.document_id}: {proposal.recommended_action} ({', '.join(proposal.reasons)})")
        if report.bundle:
            done = f"승인함에 새로 {len(staged)}건 올림, 적용하지 않음" if args.stage else "저장·적용하지 않음"
            print(f"  제안 묶음 {report.bundle.bundle_id} ({done})")
    return 0


_HEAL_ERRORS = {
    "apply_needs_heal_mode": "--apply는 KNOWGATE_HEALING_MODE=heal에서만 동작합니다.",
    "reset_needs_heal_mode": "reset은 KNOWGATE_HEALING_MODE=heal에서만 동작합니다.",
    "not_postgres": "heal은 KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다.",
    "invalid_tenant": "테넌트 ID는 공백 없는 ASCII 1~200자여야 합니다. 원장만 다루는 --scope ledger와 "
                      "reset backfill_ledger_documents는 비어 있지 않으면 받습니다.",
    "invalid_reason": "사유는 비밀값이 없는, 눈에 보이는 1~500자 한 줄이어야 합니다.",
    "invalid_target": "대상 ID가 올바르지 않습니다.",
    "nothing_to_reset": "그 액션과 대상에는 해제할 실패가 없습니다. 액션, 대상, 테넌트를 확인하세요.",
    "database_unavailable": "PostgreSQL을 사용할 수 없습니다.",
    "run_lock_busy": "같은 테넌트의 다른 실행이 진행 중이라 아무것도 하지 않았습니다.",
    "run_lock_lost": "실행 잠금을 잃어 멈췄습니다. 다시 실행해 상태를 확인하세요.",
    "ledger_unreadable": "회복 원장을 읽지 못했습니다.",
    "ledger_write_failed": "회복 원장에 기록하지 못해 멈췄습니다.",
    "time_limit_reached": "실행 시간 제한에 닿아 남은 대상을 시작하지 않았습니다. 다음 실행이 이어서 합니다.",
    "probe_unavailable": "확인하지 못한 항목이 있습니다. 이상이 없다는 뜻이 아닙니다.",
    "plan_refused": "계획이 규칙에 맞지 않아 아무것도 하지 않았습니다.",
}


_LEDGER_ANOMALIES = (
    AnomalyKind.LEDGER_DOCUMENT_UNRECORDED, AnomalyKind.LEDGER_STATE_BEHIND, AnomalyKind.LEDGER_DRIFT_UNSAFE)
# 문장 하나의 제한. 대상 하나는 문장 몇 개라 몇 분 안에 끝나고, 실행 전체는 HealingRunner의 time_limit이 막는다
_HEAL_STATEMENT_TIMEOUT = timedelta(seconds=10)


@contextmanager
def _without_logs() -> Iterator[None]:
    """연결 풀은 DB 오류 원문을 다른 스레드에서 경고로 남긴다. heal은 고정 문구만 쓰기로 했으므로 그동안 로그를 끈다."""
    before = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        yield
    finally:
        logging.disable(before)


def _is_valid(kind: Any, value: str) -> bool:
    try:
        TypeAdapter(kind).validate_python(value, strict=True)
    except ValidationError:
        return False
    return True


def _print_heal_errors(errors: Iterable[str], messages: Mapping[str, str] = _HEAL_ERRORS) -> None:
    """예외 문구에는 행 내용이나 접속 정보가 섞일 수 있어 고정 문구만 쓴다."""
    for code in errors:
        print(f"ERROR: {messages[code]} ({code})", file=sys.stderr)


def _is_heal_tenant(tenant_id: str, *, budget: bool) -> bool:
    """예산은 좁은 규칙을 쓴다. 예약이 있을 수 없는 이름은 늘 정상으로 보이므로 거부한다. 원장은 비어 있지 않으면 받는다."""
    from knowgate.domain import metabolism
    from knowgate.improve import types

    return _is_valid(types.Name if budget else metabolism.Name, tenant_id)


def _memory_workspaces(cfg: Settings) -> tuple[str, ...] | None:
    """저장소가 연결된 워크스페이스. 매핑이 비어 있으면 게시 기능이 꺼진 것이다. None이면 설정이 깨져 알 수 없다.

    저장 경로는 형식이 틀린 항목을 말없이 버리고, 토큰이 없으면 대기 표시도 남기지 않는다. 둘 다 여기서만 드러난다.
    """
    try:
        repos = json.loads(cfg.knowgate_memory_github_repos.strip() or "{}")
        if repos == {}:
            return ()
        sink = build_github_sink(cfg)
    except (RuntimeError, ValueError):
        return None
    return None if sink is None or len(sink.workspace_repos) != len(repos) else tuple(sink.workspace_repos)


def _heal_not_checked(scope: str, cfg: Settings) -> list[str]:
    """all이 보지 않는 프로브. 그 기능이 꺼져 있어 볼 것이 없다. 켜져 있는데 읽지 못하면 probe_unavailable이다."""
    off = {"ledger": cfg.metabolism_mode == "off", "memory_publish": _memory_workspaces(cfg) == (),
           "execution": cfg.execution_mode == "off", "improvement": cfg.improvement_mode == "off"}
    return [name for name, is_off in off.items() if is_off] if scope == "all" else []


def _detect_only_probes(repo: PostgresKnowledgeRepository, cfg: Settings) -> list[HealthProbePort]:
    """알리기만 하는 프로브. 자동으로 고칠 액션이 없다."""
    from knowgate.improve.stall_probe import ImprovementHealthProbe
    from knowgate.metabolism.guard_probe import GuardHealthProbe
    from knowgate.status.healing_probe import (
        EmbeddingHealthProbe,
        ExecutionHealthProbe,
        MemoryPublishHealthProbe,
    )

    limit = _HEAL_STATEMENT_TIMEOUT
    return [
        GuardHealthProbe(repo, statement_timeout=limit), EmbeddingHealthProbe(repo, statement_timeout=limit),
        MemoryPublishHealthProbe(repo, workspaces=_memory_workspaces(cfg), statement_timeout=limit),
        ExecutionHealthProbe(repo, cycle=cfg.execution_cycle_enabled, statement_timeout=limit),
        ImprovementHealthProbe(repo, statement_timeout=limit)]


def _heal_once(args: argparse.Namespace, cfg: Settings, not_checked: Collection[str]) -> HealingRunReport:
    from knowgate.healing.ledger import PostgresHealingLedger
    from knowgate.healing.runner import HealingRunner, HealingRunReport
    from knowgate.improve.budget import PostgresBudgetStore
    from knowgate.improve.healing_probe import (
        BudgetHealthProbe,
        StaleReservationQuarantine,
    )
    from knowgate.metabolism.healing_probe import (
        LedgerBackfillExecutor,
        LedgerHealthProbe,
    )

    mode = HealingMode(cfg.healing_mode)

    def without_connection(*errors: str) -> HealingRunReport:
        return HealingRunReport(tenant_id=args.tenant, mode=mode, apply=args.apply, errors=errors)

    if mode is HealingMode.OFF:
        return without_connection()
    if args.apply and mode is not HealingMode.HEAL:
        return without_connection("apply_needs_heal_mode")
    if cfg.knowgate_storage_backend != "postgres":
        return without_connection("not_postgres")
    if not _is_heal_tenant(args.tenant, budget=args.scope != "ledger"):
        return without_connection("invalid_tenant")
    withheld = {}
    if cfg.metabolism_mode != "propose":  # 격리한 예약을 소유자가 정산하는 budget resolve는 propose에서만 된다
        withheld[HealingActionKind.QUARANTINE_STALE_RESERVATION] = "metabolism_mode_not_propose"
    if cfg.metabolism_mode == "off":
        withheld[HealingActionKind.BACKFILL_LEDGER_DOCUMENTS] = "metabolism_mode_off"
    try:
        # 연결 하나는 실행이 끝날 때까지 잠금을 쥐고 있다
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=max(2, cfg.knowgate_db_pool_max)) as repo:
            probes: list[HealthProbePort] = []
            executors: list[HealingExecutorPort] = []
            if args.scope in ("budget", "all"):
                store = PostgresBudgetStore(repo, statement_timeout=_HEAL_STATEMENT_TIMEOUT)
                probes.append(BudgetHealthProbe(store))
                executors.append(StaleReservationQuarantine(store))
            if args.scope in ("ledger", "all") and "ledger" not in not_checked:
                probes.append(LedgerHealthProbe(repo, mode=cfg.metabolism_mode, statement_timeout=_HEAL_STATEMENT_TIMEOUT))
                executors.append(LedgerBackfillExecutor(repo, mode=cfg.metabolism_mode, statement_timeout=_HEAL_STATEMENT_TIMEOUT))
            if args.scope == "all":
                probes += [probe for probe in _detect_only_probes(repo, cfg) if probe.name not in not_checked]
            return HealingRunner(
                PostgresHealingLedger(repo, statement_timeout=_HEAL_STATEMENT_TIMEOUT), probes, executors,
                withheld=withheld).run_once(args.tenant, mode=mode, apply=args.apply)
    except Exception:  # noqa: BLE001 - 실행 중의 오류는 run_once가 보고에 담는다. 남는 것은 접속 오류다
        return without_connection("database_unavailable")


def _settle_hint(tenant_id: str) -> str:
    """아직 도는 호출은 나중에 제 비용으로 정산하려 하므로, 소유자가 금액을 정하기 전에 끝났는지 확인해야 한다."""
    return ("다음: 그 호출의 프로세스가 끝났는지 먼저 확인하세요. 그다음 청구서에서 금액을 확인해 `knowgate metabolism budget resolve <예약 ID> "
            f"--tenant {shlex.quote(tenant_id)} --actual-krw <금액>`으로 정산하세요. 그때까지 유료 호출은 막혀 있습니다.")


def _run_heal(args: argparse.Namespace, cfg: Settings) -> int:
    not_checked = _heal_not_checked(args.scope, cfg)
    report = _heal_once(args, cfg, not_checked)
    if report.run_id is None:  # 아무것도 보지 않았다
        not_checked = []
    next_steps = []
    if cfg.metabolism_mode != "propose" and any(
            item.kind in (AnomalyKind.BUDGET_PENDING_STALE, AnomalyKind.BUDGET_UNSETTLED) for item in report.items):
        next_steps.append("set_metabolism_propose")
    if any(item.kind is AnomalyKind.BUDGET_PENDING_STALE and item.reason_code == "blast_radius_exceeded" for item in report.items):
        next_steps.append("quarantine_reservation")
    if any(item.status is HealingOutcomeStatus.CONTAINED or item.kind is AnomalyKind.BUDGET_UNSETTLED for item in report.items):
        next_steps.append("resolve_budget")
    if any(item.kind in _LEDGER_ANOMALIES and item.verdict is not HealingVerdict.HEAL for item in report.items):
        next_steps.append("review_ledger_sync")
    if any(item.kind is AnomalyKind.MEMORY_PUBLISH_DEFERRED and item.detail_code == "no_repository" for item in report.items):
        next_steps.append("resolve_memory_repository")
    reviews = sum(item.kind is AnomalyKind.MEMORY_PUBLISH_DEFERRED and item.detail_code == "order_unknown"
                  for item in report.items)
    if reviews:
        next_steps.append("review_memory_order")
    _print_heal_errors(report.errors)
    if args.as_json:
        print(json.dumps({
            "schema_version": 1, "scope": args.scope, "metabolism_mode": cfg.metabolism_mode,
            **report.model_dump(mode="json"),
            "not_checked": [{"probe": name, "reason_code": "feature_off"} for name in not_checked],
            "next_steps": next_steps}, ensure_ascii=False, indent=2))
        return report.exit_code
    print(f"heal ({report.mode}): {report.status}, {'적용' if report.apply else '미리 보기 (쓰기 없음)'}")
    for probe in report.probes:
        counts = f"이상 {probe.anomaly_count}건"
        if probe.probe == "memory_publish" and reviews:
            counts = f"장기 대기 {probe.anomaly_count - reviews}건, 확인 필요 {reviews}건"
        print(f"  {probe.probe}: {probe.status}, {counts}{' (더 있음)' if probe.truncated else ''}"
              f"{'' if probe.examined is None else f', 살펴봄 {probe.examined}건'}")
    if any(probe.examined == 0 and probe.probe in ("ledger", "room2_guards") for probe in report.probes):
        print("  살펴본 문서가 0건입니다. 문서가 있어야 하는 테넌트라면 이름과 접속한 DB를 확인하세요.")
    for name in not_checked:
        print(f"  {name}: 확인하지 않음 (기능이 꺼져 있음)")
    for item in report.items:
        many = f" 등 {item.count}건" if item.count > 1 else ""
        label = "확인 필요 " if item.detail_code == "order_unknown" else ""
        print(f"  {label}{item.target_key}{many} [{item.kind}, {item.detail_code}]: {item.verdict} -> {item.status} ({item.reason_code})")
    for action in report.chronic_actions:
        print(f"  {action}: 최근 7일 중 3일 이상 반복됐습니다. 근본 원인을 확인하세요.")
    if "set_metabolism_propose" in next_steps:
        print("  다음: KNOWGATE_METABOLISM_MODE=propose로 바꿔야 격리하고 정산할 수 있습니다.")
    if "quarantine_reservation" in next_steps:
        print("  다음: 고착된 예약이 많아 자동으로 격리하지 않았습니다. 그 호출의 프로세스가 끝났는지 확인한 뒤 "
              f"`knowgate metabolism budget quarantine <예약 ID> --tenant {shlex.quote(report.tenant_id)}`으로 하나씩 격리하세요.")
    if "resolve_budget" in next_steps:
        print(f"  {_settle_hint(report.tenant_id)}")
    if "review_ledger_sync" in next_steps:
        print(f"  다음: `knowgate metabolism ledger-sync --tenant-id {shlex.quote(report.tenant_id)}` 미리 보기로 원장과 문서의 차이를 확인하세요. "
              "그 명령의 적용은 넓어진 권한도 그대로 기록하므로, 문서의 권한이 맞는지 먼저 확인해야 합니다.")
    if "review_memory_order" in next_steps:
        print("  메모의 교체 순서를 알 수 없어 24시간 초과 여부를 판단하지 못했습니다. 마지막 게시와 이후 저장 이력을 확인하세요.")
    if "resolve_memory_repository" in next_steps:
        print("  no_repository 메모는 저장소 매핑을 복구한 뒤 확인하고 게시하거나, "
              "매핑 없이 `save_memory`로 다시 저장해 GitHub 게시를 생략하거나, 보관해 검색에서 제외하세요.")
    return report.exit_code


_QUARANTINE_ERRORS = {
    "metabolism_mode_not_propose": "KNOWGATE_METABOLISM_MODE=propose에서만 동작합니다. 정산도 그때만 됩니다.",
    "not_postgres": "KNOWGATE_STORAGE_BACKEND=postgres에서만 동작합니다.",
    "invalid_tenant": "테넌트 ID는 공백 없는 ASCII 1~200자여야 합니다.",
    "invalid_reservation_id": "예약 ID가 올바르지 않습니다.",
    "not_quarantinable": "이 테넌트에 1시간 넘게 끝나지 않은 예약으로 있지 않아 아무것도 바꾸지 않았습니다.",
    "database_unavailable": "PostgreSQL을 사용할 수 없습니다.",
}


def _budget_quarantine(args: argparse.Namespace, cfg: Settings) -> str | None:
    """오류 코드. 성공이면 None."""
    from knowgate.domain.budget import ReservationStateError
    from knowgate.improve.budget import MonthlyBudgetGuard, PostgresBudgetStore

    if cfg.metabolism_mode != "propose":  # 격리한 예약을 정산하는 budget resolve와 같은 조건
        return "metabolism_mode_not_propose"
    if cfg.knowgate_storage_backend != "postgres":
        return "not_postgres"
    if not _is_heal_tenant(args.tenant, budget=True):
        return "invalid_tenant"
    if not _is_valid(TargetKey, args.reservation_id):
        return "invalid_reservation_id"
    failed: str | None = "database_unavailable"
    try:
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=1) as repo:
            store = PostgresBudgetStore(repo, statement_timeout=_HEAL_STATEMENT_TIMEOUT)
            guard = MonthlyBudgetGuard(store, args.tenant, record_owner_quarantine=True)
            guard.quarantine_stale_pending(args.reservation_id)
            failed = None
    except ReservationStateError:
        return "not_quarantinable"
    except Exception:  # noqa: BLE001, S110 - 고정 문구만 알린다. 격리한 뒤의 오류는 결과를 바꾸지 않는다
        pass
    return failed


def _run_metabolism_budget_quarantine(args: argparse.Namespace, cfg: Settings) -> int:
    # 올바르지 않은 ID는 비밀값일 수 있어 어떤 오류로 끝나든 되풀이하지 않는다
    reservation_id = args.reservation_id if _is_valid(TargetKey, args.reservation_id) else None
    error = _budget_quarantine(args, cfg)
    errors = [] if error is None else [error]
    exit_code = 2 if errors else 0
    _print_heal_errors(errors, _QUARANTINE_ERRORS)
    if args.as_json:
        print(json.dumps({
            "schema_version": 1, "tenant_id": args.tenant, "reservation_id": reservation_id,
            "status": "error" if errors else "quarantined", "exit_code": exit_code, "errors": errors,
            "next_steps": [] if errors else ["resolve_budget"]}, ensure_ascii=False, indent=2))
    elif not errors:
        print(f"{reservation_id}: 미확정 예약으로 격리했습니다. 금액은 바꾸지 않았습니다.")
        print(_settle_hint(args.tenant))
    return exit_code


def _heal_reset(args: argparse.Namespace, cfg: Settings) -> tuple[str | None, datetime | None]:
    """오류 코드 또는 기록된 시각."""
    from knowgate.healing.ledger import PostgresHealingLedger
    from knowgate.improve.types import Reason

    if cfg.healing_mode != "heal":
        return "reset_needs_heal_mode", None
    if cfg.knowgate_storage_backend != "postgres":
        return "not_postgres", None
    if not _is_heal_tenant(args.tenant, budget=args.action != HealingActionKind.BACKFILL_LEDGER_DOCUMENTS):
        return "invalid_tenant", None
    if not _is_valid(Reason, args.reason):
        return "invalid_reason", None
    if not _is_valid(TargetKey, args.target):
        return "invalid_target", None
    action, failed, occurred_at = HealingActionKind(args.action), "database_unavailable", None
    try:
        with PostgresKnowledgeRepository(cfg.knowgate_database_url, pool_max_size=2) as repo:
            ledger = PostgresHealingLedger(repo, statement_timeout=_HEAL_STATEMENT_TIMEOUT)
            with ledger.run_lock(args.tenant) as held:  # 진행 중인 시도는 실패로 보이므로, 끝난 뒤에만 읽고 해제한다
                if not held:
                    return "run_lock_busy", None
                failed = "ledger_unreadable"
                breaker = ledger.breakers(args.tenant).get((action, args.target))
                if breaker is None or not breaker.consecutive_failures:
                    return "nothing_to_reset", None
                if not ledger.holds_run_lock(args.tenant):
                    return "database_unavailable", None
                failed = "ledger_write_failed"
                occurred_at = ledger.reset_breaker(args.tenant, action, args.target, reason=args.reason).occurred_at
    except Exception:  # noqa: BLE001 - 어느 단계였는지만 알린다. 해제를 기록한 뒤의 오류는 결과를 바꾸지 않는다
        return (None if occurred_at else failed), occurred_at
    return None, occurred_at


def _run_heal_reset(args: argparse.Namespace, cfg: Settings) -> int:
    # 올바르지 않은 대상은 비밀값일 수 있어 어떤 오류로 끝나든 되풀이하지 않는다
    target = args.target if _is_valid(TargetKey, args.target) else None
    error, occurred_at = _heal_reset(args, cfg)
    errors = [] if error is None else [error]
    exit_code = 2 if errors else 0
    _print_heal_errors(errors)
    if args.as_json:
        print(json.dumps({
            "schema_version": 1, "tenant_id": args.tenant, "action": args.action, "target_key": target,
            "status": "error" if errors else "reset", "exit_code": exit_code, "errors": errors,
            "occurred_at": _iso(occurred_at)}, ensure_ascii=False, indent=2))
    elif not errors:
        print(f"{target}: {args.action} 해제. 다음 heal --once --apply에서 다시 시도합니다.")
    return exit_code


def _build_auth_store(cfg: Settings, *, command: str = "tokens") -> PostgresAuthStore:
    """운영 CLI용 auth 저장소와 풀. 영속 저장이 필요한 명령이므로 memory 백엔드는 거부한다."""
    if str(cfg.knowgate_storage_backend).strip().lower() != "postgres":
        raise _CliError(
            f"{command} 명령은 postgres 백엔드(KNOWGATE_STORAGE_BACKEND=postgres)에서만 쓸 수 있습니다. "
            "memory 백엔드의 토큰은 서버 프로세스 안에만 있습니다."
        )
    from knowgate.auth.postgres_store import PostgresAuthStore

    return PostgresAuthStore(cfg.knowgate_database_url, pool_max_size=1)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _token_summary(rec: ApiTokenRecord, now: datetime) -> dict[str, Any]:
    return {
        "id": str(rec.id),
        "email": rec.email,
        "roles": list(rec.roles),
        "tenant_id": rec.tenant_id,
        "label": rec.label,
        "status": rec.status(now),
        "created_at": _iso(rec.created_at),
        "expires_at": _iso(rec.expires_at),
        "last_used_at": _iso(rec.last_used_at),
        "revoked_at": _iso(rec.revoked_at),
    }


def _run_tokens_list(args: argparse.Namespace, store: AuthStore) -> int:
    now = utc_now()
    rows = [_token_summary(r, now) for r in store.list_tokens(email=args.email, include_revoked=args.include_revoked)]
    if args.as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("발급 토큰 없음")
        return 0
    for r in rows:
        print(
            f"{r['id']}  {r['status']:<7}  {r['email']}  roles={','.join(r['roles']) or '-'}  "
            f"tenant={r['tenant_id']}  label={r['label'] or '-'}  expires={r['expires_at']}  "
            f"last_used={r['last_used_at'] or '-'}" + (f"  revoked={r['revoked_at']}" if r["revoked_at"] else "")
        )
    return 0


def _run_tokens_revoke(args: argparse.Namespace, store: AuthStore) -> int:
    count = store.revoke_tokens(now=utc_now(), email=args.email, token_id=args.token_id)
    target = f"email={args.email}" if args.email else f"id={args.token_id}"
    if args.as_json:
        print(json.dumps({"revoked": count, "target": target}, ensure_ascii=False))
    else:
        print(f"[REVOKED] {count}건 ({target})")
    return 0


def _run_tokens_issue(args: argparse.Namespace, cfg: Settings, store: AuthStore) -> int:
    from knowgate.auth.factory import build_email_auth_service

    class _NoMail:
        def send(self, to: str, subject: str, body: str) -> None:  # pragma: no cover - 호출되지 않음
            raise RuntimeError("mail sending is not available in CLI")

    service = build_email_auth_service(cfg, store=store, sender=_NoMail())
    if not is_allowed_email(args.email, service.policy.allowed_domains):
        raise _CliError(
            "허용 도메인(KNOWGATE_AUTH_EMAIL_DOMAINS)이 아닌 이메일입니다. 서버가 확인하지 않는 토큰은 발급하지 않습니다."
        )
    if not cfg.knowgate_auth_email_enabled:
        print(
            "WARNING: KNOWGATE_AUTH_EMAIL_ENABLED=false — 서버가 이 설정으로 실행되면 발급 토큰을 확인하지 않습니다.",
            file=sys.stderr,
        )
    roles = parse_roles(args.roles) if args.roles is not None else None
    effective_roles = roles if roles is not None else list(service.policy.token_roles)
    if ADMIN_ROLE in effective_roles:
        raise _CliError(
            f"발급 토큰에는 관리자 역할 {ADMIN_ROLE}을 줄 수 없습니다. "
            "관리 API 권한은 KNOWGATE_API_TOKENS 고정 토큰으로만 줍니다."
        )
    ttl = timedelta(days=args.ttl_days) if args.ttl_days is not None else None
    issued = service.issue_token(args.email, roles=roles, ttl=ttl, label=args.label)
    summary = _token_summary(issued.record, service.now())
    if args.as_json:
        print(json.dumps({"token": issued.token, **summary}, ensure_ascii=False, indent=2))
        return 0
    # 토큰만 stdout에 써서 TOKEN=$(knowgate tokens issue ...)로 받을 수 있게 하고, 안내는 stderr로 보낸다
    print(
        f"[ISSUED] id={summary['id']} email={summary['email']} roles={','.join(summary['roles']) or '-'} "
        f"tenant={summary['tenant_id']} expires={summary['expires_at']}\n"
        "토큰은 다시 표시되지 않습니다. 안전한 경로로 본인에게만 전달하세요.",
        file=sys.stderr,
    )
    print(issued.token)
    return 0


def _run_tokens(args: argparse.Namespace, cfg: Settings) -> int:
    try:
        store = _build_auth_store(cfg)
    except _CliError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        store.open()
        if args.tokens_command == "list":
            return _run_tokens_list(args, store)
        if args.tokens_command == "revoke":
            return _run_tokens_revoke(args, store)
        if args.tokens_command == "issue":
            return _run_tokens_issue(args, cfg, store)
        return 1
    except psycopg.errors.UndefinedTable:
        print(
            "ERROR: 인증 테이블이 없습니다. db/migrations/003_auth.sql을 관리자 계정으로 적용하세요.",
            file=sys.stderr,
        )
        return 2
    except (RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    finally:
        store.close()


def _run_user_tags(args: argparse.Namespace, cfg: Settings) -> int:
    store = None
    try:
        email = getattr(args, "email", None)
        if cfg.knowgate_deployment == "server" and email is not None:  # noqa: SIM102
            if not is_allowed_email(email, parse_domains(cfg.knowgate_auth_email_domains)):
                raise _CliError("허용 도메인(KNOWGATE_AUTH_EMAIL_DOMAINS)이 아닌 이메일입니다")
        if args.tags_command == "list" and not 1 <= args.limit <= 1000:
            raise _CliError("--limit은 1~1000이어야 합니다")
        store = _build_auth_store(cfg, command="user-tags")
        store.open()
        tenant = cfg.knowgate_default_tenant
        if args.tags_command == "list":
            result = store.list_user_tags(
                tenant, email=args.email, tag=args.tag, limit=args.limit, after_email=args.after_email,
            )
        else:
            tags = args.tags if args.tags_command == "set" else ()
            saved = store.set_user_tags(tenant, args.email, tags)
            result = {"tenant_id": tenant, "email": args.email, "tags": list(saved)}
        if args.as_json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            rows = result if isinstance(result, list) else [result]
            if not rows:
                print("사용자 태그 없음")
            for row in rows:
                print(f"{row['email']}  tags={','.join(row['tags']) or '-'}  tenant={row['tenant_id']}")
        return 0
    except psycopg.errors.UndefinedTable:
        print("ERROR: 태그 테이블이 없습니다. db/migrations/004_user_tags.sql을 관리자 계정으로 적용하세요.", file=sys.stderr)
        return 2
    except (RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    finally:
        if store is not None:
            store.close()


def _run_members(args: argparse.Namespace, cfg: Settings) -> int:
    store = None
    try:
        store = _build_auth_store(cfg, command="members")
        store.open()
        service = MembershipService(store, parse_domains(cfg.knowgate_auth_email_domains))
        tenant = cfg.knowgate_default_tenant
        action = args.members_command
        if action == "list":
            result = [asdict(snapshot) for snapshot in store.list_members(tenant, email=args.email)]
        elif action == "audit":
            result = store.list_events(tenant, email=args.email)
        elif action == "import-preview":
            result = store.active_token_emails(tenant)
        elif action == "revoke-non-members":
            result = {"revoked": service.revoke_non_members(tenant, actor=args.actor, reason=args.reason)}
        else:
            result = service.change(
                tenant_id=tenant, email=args.email, action=action, actor=args.actor, reason=args.reason,
                roles=(args.role,) if hasattr(args, "role") else (),
                workspace_id=getattr(args, "workspace", "*"),
                break_glass=getattr(args, "break_glass", False),
            )
            result["membership"] = asdict(result["membership"])
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0
    except psycopg.errors.UndefinedTable:
        print("ERROR: 멤버십 테이블이 없습니다. db/migrations/011_membership.sql을 적용하세요.", file=sys.stderr)
        return 2
    except (RuntimeError, ValueError, psycopg.Error) as exc:
        print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    finally:
        if store is not None:
            store.close()


def main(argv: list[str] | None = None, settings: Settings | None = None) -> int:
    if settings is not None:
        cfg = settings
    else:
        try:
            cfg = get_settings()
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        except ValidationError as exc:
            # 입력값에는 비밀값이 섞일 수 있어 항목 이름만 알린다. 종료 코드 1은 rule-check의 '꺼짐'이라 쓰지 않는다.
            names = ", ".join(sorted({".".join(map(str, e["loc"])) or "settings" for e in exc.errors()}))
            print(f"ERROR: 설정 값이 올바르지 않습니다: {names}", file=sys.stderr)
            return 2
        except (OSError, RuntimeError, ValueError) as exc:  # 읽을 수 없거나 형식이 틀린 설정 파일
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    parser = _build_parser(cfg)
    args = parser.parse_args(argv)

    if args.command == "purge-archived" and (option_error := _purge_option_error(args)):
        print(f"ERROR: {option_error}", file=sys.stderr)
        return 2

    if args.command == "improve":
        if args.once is bool(args.improve_command):
            parser.error("improve에는 --once, state, mode 중 하나만 필요합니다")
        return _run_improve_mode(args, cfg) if args.improve_command else _run_improve(args, cfg)

    if args.command == "metabolism":
        return _run_metabolism(args, cfg)

    if args.command == "heal":
        if args.once is bool(args.heal_command) or (args.apply and args.heal_command):
            parser.error("heal에는 --once와 reset 중 하나만 필요하고, --apply는 --once와 함께 씁니다")
        with _without_logs():
            return _run_heal_reset(args, cfg) if args.heal_command else _run_heal(args, cfg)

    if args.command == "members":
        return _run_members(args, cfg)

    if args.command == "user-tags":
        return _run_user_tags(args, cfg)

    if args.command == "tokens":
        # 지식 저장소·AI 포트 없이 인증 저장소만 연다
        return _run_tokens(args, cfg)

    try:
        # sync --tenant 재정의도 사용량에 동일하게 반영한다.
        if args.command == "sync" and args.tenant != cfg.knowgate_default_tenant:
            cfg = cfg.model_copy(update={"knowgate_default_tenant": args.tenant})
        knowledge_svc, jev_classifier = _build_services(cfg)
    except (RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        # 접속 실패·SUPERUSER/BYPASSRLS 롤 거부·실행 중 DB 오류(연결 끊김, 풀 대기 초과 등)는
        # 트레이스백 대신 한 줄 오류와 종료 코드 2로 끝낸다. psycopg.Error는 PoolTimeout을 포함한다.
        _open_services(knowledge_svc)
        if args.command == "sync":
            return _run_sync(args, knowledge_svc, jev_classifier)
        if args.command == "status":
            return _run_status(args, cfg, knowledge_svc)
        if args.command == "purge-archived":
            return _run_purge_archived(args, cfg, knowledge_svc)
        if args.command == "rule-check":
            return _run_rule_check(args, knowledge_svc)
        if args.command == "restore-archived":
            return _run_restore_archived(args, knowledge_svc)
        if args.command == "memory-publish":
            return _run_memory_publish(args, cfg, knowledge_svc)
        return 1
    except (RuntimeError, psycopg.Error) as exc:
        print(f"ERROR: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    finally:
        _close_services(knowledge_svc)


if __name__ == "__main__":
    raise SystemExit(main())
