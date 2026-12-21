import type { ViewportMode } from "../hooks/useViewportMode";
import type { StatusApiResponse, TabId } from "../types/status";
import { formatCount, formatMs } from "../utils/format";

export function TelemetryHud({
  status,
  layout,
  onJump,
}: {
  status: StatusApiResponse | null;
  layout: ViewportMode;
  onJump: (tab: TabId, opts?: { errorsOnly?: boolean }) => void;
}) {
  const incidentItems = status?.incidents?.items ?? [];
  const activeIncidents = incidentItems.filter((item) => item.status === "fail").length;
  const aiFailed = (status?.ai_components ?? []).filter((c) => c.status === "fail").length;
  const overallTone =
    !status
      ? "info"
      : status.overall === "down" || activeIncidents > 0 || aiFailed > 0
        ? "fail"
        : status.overall === "degraded"
          ? "warn"
          : "ok";

  const traces = status?.database?.traces_24h;
  const recentEvents = status?.activity?.recent_events ?? [];
  const recentErrors = recentEvents.filter((ev) => ev.status !== "ok").length;
  const recentQueries = status?.activity?.recent_queries ?? [];
  const recentAbstained = recentQueries.filter((q) => q.abstained).length;

  const clients = status?.activity?.clients_7d ?? [];
  const activeLeases = (status?.activity?.task_sessions ?? []).filter((s) => s.active_lease).length;
  const outdatedClients = status?.activity?.version_summary?.outdated_clients ?? 0;
  const staleSchemas = status?.activity?.version_summary?.stale_schema_clients ?? 0;

  const totalDocs = (status?.database?.workspaces ?? []).reduce((sum, w) => sum + w.active_docs, 0);
  const totalChunks = (status?.database?.workspaces ?? []).reduce((sum, w) => sum + w.active_chunks, 0);
  const rulesEnabled = status?.rules_summary?.enabled ?? 0;
  const rulesTotal = status?.rules_summary?.total ?? 0;

  if (layout === "mobile") {
    return (
      <section className="mobile-hud-grid" aria-label="실시간 관제 핵심 지표" id="telemetry-hud">
        <button
          type="button"
          className={`hud-tile hud-tile-compact tone-${recentErrors > 0 ? "fail" : "ok"}`}
          onClick={() => onJump("activity", { errorsOnly: recentErrors > 0 })}
        >
          <span className="hud-label">
            <span>최근 MCP 오류</span>
            <span>{recentErrors > 0 ? "확인 →" : "내역 →"}</span>
          </span>
          <span className="hud-value">
            {status ? `${recentErrors} / ${recentEvents.length}` : "—"}
          </span>
          <span className="hud-meta">RAG 보류 {recentAbstained}건</span>
        </button>

        <button
          type="button"
          className={`hud-tile hud-tile-compact tone-${
            traces && traces.avg_total_ms && traces.avg_total_ms > 8000 ? "warn" : "info"
          }`}
          onClick={() => onJump("activity")}
        >
          <span className="hud-label">
            <span>24h RAG</span>
            <span>{formatMs(traces?.avg_total_ms)}</span>
          </span>
          <span className="hud-value">{traces ? formatCount(traces.total) : "—"}</span>
          <span className="hud-meta">
            응답 {traces?.answered ?? 0} · 보류 {traces?.abstained ?? 0}
          </span>
        </button>

        <button
          type="button"
          className={`hud-tile hud-tile-compact tone-${
            outdatedClients > 0 || staleSchemas > 0 ? "warn" : "ok"
          }`}
          onClick={() => onJump("clients")}
        >
          <span className="hud-label">
            <span>기기 · 선점</span>
            <span>세션 →</span>
          </span>
          <span className="hud-value">
            {status ? `${clients.length}대 · ${activeLeases}` : "—"}
          </span>
          <span className="hud-meta">
            구버전 {outdatedClients} · 구스키마 {staleSchemas}
          </span>
        </button>

        <button
          type="button"
          className="hud-tile hud-tile-compact tone-info"
          onClick={() => onJump("rules")}
        >
          <span className="hud-label">
            <span>문서 · 규칙</span>
            <span>규칙 →</span>
          </span>
          <span className="hud-value">{status ? formatCount(totalDocs) : "—"}</span>
          <span className="hud-meta">
            규칙 {rulesEnabled}/{rulesTotal} · 청크 {formatCount(totalChunks)}
          </span>
        </button>
      </section>
    );
  }

  return (
    <section className="hud-grid" aria-label="실시간 관제 핵심 지표" id="telemetry-hud">
      <button
        type="button"
        className={`hud-tile tone-${overallTone}`}
        onClick={() => onJump("overview")}
      >
        <span className="hud-label">
          <span>시스템 상태</span>
          <span>개요 →</span>
        </span>
        <span className="hud-value">
          {!status
            ? "—"
            : activeIncidents > 0
              ? `장애 ${activeIncidents}건`
              : status.overall === "ok"
                ? "정상"
                : status.overall.toUpperCase()}
        </span>
        <span className="hud-meta">
          DB {status?.database?.status ?? "—"} · AI {status?.ai_components?.length ?? 0}개 · MCP{" "}
          {status?.mcp?.tool_count ?? 0}도구
        </span>
      </button>

      <button
        type="button"
        className={`hud-tile tone-${recentErrors > 0 ? "fail" : "ok"}`}
        onClick={() => onJump("activity", { errorsOnly: recentErrors > 0 })}
      >
        <span className="hud-label">
          <span>최근 MCP 오류</span>
          <span>{recentErrors > 0 ? "오류 필터 →" : "내역 →"}</span>
        </span>
        <span className="hud-value">{status ? `${recentErrors} / ${recentEvents.length}` : "—"}</span>
        <span className="hud-meta">
          최근 RAG 보류 {recentAbstained}건 · 행 클릭 시 상세 인스펙터
        </span>
      </button>

      <button
        type="button"
        className={`hud-tile tone-${
          traces && traces.avg_total_ms && traces.avg_total_ms > 8000 ? "warn" : "info"
        }`}
        onClick={() => onJump("activity")}
      >
        <span className="hud-label">
          <span>24h RAG 질의</span>
          <span>지연 →</span>
        </span>
        <span className="hud-value">{traces ? formatCount(traces.total) : "—"}</span>
        <span className="hud-meta">
          평균 {formatMs(traces?.avg_total_ms)} · 응답 {traces?.answered ?? 0} · 보류{" "}
          {traces?.abstained ?? 0}
        </span>
      </button>

      <button
        type="button"
        className={`hud-tile tone-${outdatedClients > 0 || staleSchemas > 0 ? "warn" : "ok"}`}
        onClick={() => onJump("clients")}
      >
        <span className="hud-label">
          <span>기기 · 활성 선점</span>
          <span>세션 →</span>
        </span>
        <span className="hud-value">
          {status ? `${clients.length}대 · ${activeLeases}선점` : "—"}
        </span>
        <span className="hud-meta">
          구버전 {outdatedClients} · 구스키마 {staleSchemas}
        </span>
      </button>

      <button
        type="button"
        className="hud-tile tone-info"
        onClick={() => onJump("rules")}
      >
        <span className="hud-label">
          <span>지식 · 운영 규칙</span>
          <span>규칙 →</span>
        </span>
        <span className="hud-value">
          {status ? `${formatCount(totalDocs)}문서` : "—"}
        </span>
        <span className="hud-meta">
          청크 {formatCount(totalChunks)} · 활성 규칙 {rulesEnabled}/{rulesTotal}
        </span>
      </button>
    </section>
  );
}
