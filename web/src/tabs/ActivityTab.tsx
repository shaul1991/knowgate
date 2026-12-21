import { useMemo, useState } from "react";
import type { ViewportMode } from "../hooks/useViewportMode";
import type { InspectorSubject, StatusApiResponse } from "../types/status";
import { formatDateTime, formatMs, formatRelativeAge } from "../utils/format";
import { StatusPill } from "../components/StatusPill";

export function ActivityTab({
  status,
  layout,
  errorsOnly,
  onChangeErrorsOnly,
  selected,
  onInspect,
}: {
  status: StatusApiResponse;
  layout: ViewportMode;
  errorsOnly: boolean;
  onChangeErrorsOnly: (next: boolean) => void;
  selected: InspectorSubject | null;
  onInspect: (subject: InspectorSubject) => void;
}) {
  const [toolFilter, setToolFilter] = useState<string>("all");
  const [clientFilter, setClientFilter] = useState<string>("all");
  const [queryText, setQueryText] = useState<string>("");

  const events = status.activity.recent_events;
  const queries = status.activity.recent_queries;
  const isMobile = layout === "mobile";

  const toolOptions = useMemo(
    () =>
      Array.from(
        new Set(events.map((e) => e.tool_name || e.mcp_method).filter(Boolean)),
      ).sort(),
    [events],
  );

  const clientOptions = useMemo(
    () => Array.from(new Set(events.map((e) => e.client_id).filter(Boolean))).sort(),
    [events],
  );

  const needle = queryText.trim().toLowerCase();

  const filteredEvents = useMemo(
    () =>
      events.filter((ev) => {
        if (errorsOnly && ev.status === "ok") return false;
        const effectiveTool = ev.tool_name || ev.mcp_method;
        if (toolFilter !== "all" && effectiveTool !== toolFilter) return false;
        if (clientFilter !== "all" && ev.client_id !== clientFilter) return false;
        if (needle) {
          const hay = [
            ev.client_id,
            ev.client_name,
            ev.mcp_method,
            ev.tool_name,
            ev.workspace_id,
            ev.status,
            ev.summary,
          ]
            .join(" ")
            .toLowerCase();
          if (!hay.includes(needle)) return false;
        }
        return true;
      }),
    [events, errorsOnly, toolFilter, clientFilter, needle],
  );

  const filteredQueries = useMemo(
    () =>
      queries.filter((q) => {
        if (errorsOnly && !q.abstained) return false;
        if (needle) {
          const hay = [q.workspace_id, q.abstain_reason ?? "", q.query_preview]
            .join(" ")
            .toLowerCase();
          if (!hay.includes(needle)) return false;
        }
        return true;
      }),
    [queries, errorsOnly, needle],
  );

  const errorCount = events.filter((e) => e.status !== "ok").length;
  const abstainedCount = queries.filter((q) => q.abstained).length;

  const hasActiveFilter =
    errorsOnly || toolFilter !== "all" || clientFilter !== "all" || needle.length > 0;

  return (
    <div id="panel-activity" role="tabpanel" aria-labelledby="tab-activity" className="tab-panel">
      <div className="toolbar" role="region" aria-label="호출 내역 필터">
        <div className="seg-group" role="group" aria-label="상태 필터">
          <button
            type="button"
            className="seg-btn"
            aria-pressed={!errorsOnly}
            onClick={() => onChangeErrorsOnly(false)}
          >
            전체 ({events.length + queries.length})
          </button>
          <button
            type="button"
            className="seg-btn"
            aria-pressed={errorsOnly}
            onClick={() => onChangeErrorsOnly(true)}
          >
            오류·보류만 ({errorCount + abstainedCount})
          </button>
        </div>

        <label className="sr-only" htmlFor="activity-tool-filter">
          도구 필터
        </label>
        <select
          id="activity-tool-filter"
          className="select"
          value={toolFilter}
          onChange={(e) => setToolFilter(e.target.value)}
        >
          <option value="all">모든 도구/메서드</option>
          {toolOptions.map((tool) => (
            <option key={tool} value={tool}>
              {tool}
            </option>
          ))}
        </select>

        <label className="sr-only" htmlFor="activity-client-filter">
          클라이언트 필터
        </label>
        <select
          id="activity-client-filter"
          className="select"
          value={clientFilter}
          onChange={(e) => setClientFilter(e.target.value)}
        >
          <option value="all">모든 클라이언트</option>
          {clientOptions.map((cid) => (
            <option key={cid} value={cid}>
              {cid}
            </option>
          ))}
        </select>

        <label className="sr-only" htmlFor="activity-search-input">
          호출 내역 검색
        </label>
        <input
          id="activity-search-input"
          type="search"
          className="input input-search"
          placeholder="도구·요약·질의 검색..."
          value={queryText}
          onChange={(e) => setQueryText(e.target.value)}
        />

        {hasActiveFilter && (
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => {
              onChangeErrorsOnly(false);
              setToolFilter("all");
              setClientFilter("all");
              setQueryText("");
            }}
          >
            필터 초기화
          </button>
        )}
      </div>

      <section className="section-block">
        <div className="section-header">
          <h2>Recent MCP Activity (Last 20)</h2>
          <span className="section-meta">
            표시 {filteredEvents.length} / {events.length}건 ·{" "}
            {isMobile ? "카드 탭 시 상세 시트" : "행 클릭 시 상세 인스펙터"}
          </span>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="empty-state">
            {events.length === 0
              ? "기록된 MCP 호출 내역이 없습니다."
              : "현재 필터 조건에 일치하는 MCP 호출이 없습니다."}
          </div>
        ) : isMobile ? (
          <div className="mobile-card-feed" data-view="mobile-cards">
            {filteredEvents.map((ev, idx) => {
              const isError = ev.status !== "ok";
              return (
                <button
                  key={`${ev.created_at}-${ev.client_id}-${idx}`}
                  type="button"
                  className={`mobile-feed-card${isError ? " card-error" : ""}`}
                  onClick={() => onInspect({ kind: "mcp", item: ev })}
                >
                  <div className="card-head">
                    <span className="card-title mono">{ev.tool_name || ev.mcp_method}</span>
                    <StatusPill status={ev.status} />
                  </div>
                  <div className="card-meta-row mono">
                    <span>{ev.client_id}</span>
                    <span>{formatMs(ev.latency_ms)}</span>
                    <span>{formatRelativeAge(ev.created_at)}</span>
                  </div>
                  {ev.summary && <div className="card-sub">{ev.summary}</div>}
                </button>
              );
            })}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>시각</th>
                  <th>상태</th>
                  <th>클라이언트</th>
                  <th>도구 / 메서드</th>
                  <th className="td-num">지연</th>
                  <th>요약 / 사유</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.map((ev, idx) => {
                  const isError = ev.status !== "ok";
                  const isSelected = selected?.kind === "mcp" && selected.item === ev;
                  const rowClass = [
                    "clickable-row",
                    isError ? "row-error" : "",
                    isSelected ? "row-selected" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  return (
                    <tr
                      key={`${ev.created_at}-${ev.client_id}-${idx}`}
                      className={rowClass}
                      tabIndex={0}
                      onClick={() => onInspect({ kind: "mcp", item: ev })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onInspect({ kind: "mcp", item: ev });
                        }
                      }}
                    >
                      <td className="mono">{formatDateTime(ev.created_at)}</td>
                      <td>
                        <StatusPill status={ev.status} />
                      </td>
                      <td className="mono">{ev.client_id}</td>
                      <td className="mono">{ev.tool_name || ev.mcp_method}</td>
                      <td className="td-num mono">{formatMs(ev.latency_ms)}</td>
                      <td className="td-wrap">{ev.summary || "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="section-block">
        <div className="section-header">
          <h2>Recent RAG Queries (Last 10)</h2>
          <span className="section-meta">
            표시 {filteredQueries.length} / {queries.length}건 ·{" "}
            {isMobile ? "카드 탭 시 상세 시트" : "행 클릭 시 상세 인스펙터"}
          </span>
        </div>

        {filteredQueries.length === 0 ? (
          <div className="empty-state">
            {queries.length === 0
              ? "기록된 RAG 질의가 없습니다."
              : "현재 필터 조건에 일치하는 RAG 질의가 없습니다."}
          </div>
        ) : isMobile ? (
          <div className="mobile-card-feed" data-view="mobile-cards">
            {filteredQueries.map((q, idx) => (
              <button
                key={`${q.created_at ?? "q"}-${idx}`}
                type="button"
                className={`mobile-feed-card${q.abstained ? " card-error" : ""}`}
                onClick={() => onInspect({ kind: "rag", item: q })}
              >
                <div className="card-head">
                  <span className="card-title mono">{q.workspace_id || "default"}</span>
                  <StatusPill
                    status={q.abstained ? "warn" : "ok"}
                    label={q.abstained ? "보류" : "응답"}
                  />
                </div>
                <div className="card-sub">{q.query_preview || "—"}</div>
                <div className="card-meta-row mono">
                  <span>{formatMs(q.total_ms)}</span>
                  <span>{formatRelativeAge(q.created_at)}</span>
                  {q.abstain_reason && <span>사유: {q.abstain_reason}</span>}
                </div>
              </button>
            ))}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>시각</th>
                  <th>결과</th>
                  <th>워크스페이스</th>
                  <th className="td-num">지연</th>
                  <th>질의 요약</th>
                </tr>
              </thead>
              <tbody>
                {filteredQueries.map((q, idx) => {
                  const isSelected = selected?.kind === "rag" && selected.item === q;
                  const rowClass = [
                    "clickable-row",
                    q.abstained ? "row-error" : "",
                    isSelected ? "row-selected" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  return (
                    <tr
                      key={`${q.created_at ?? "q"}-${idx}`}
                      className={rowClass}
                      tabIndex={0}
                      onClick={() => onInspect({ kind: "rag", item: q })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onInspect({ kind: "rag", item: q });
                        }
                      }}
                    >
                      <td className="mono">{formatDateTime(q.created_at)}</td>
                      <td>
                        <StatusPill
                          status={q.abstained ? "warn" : "ok"}
                          label={q.abstained ? "보류" : "응답"}
                        />
                      </td>
                      <td className="mono">{q.workspace_id || "—"}</td>
                      <td className="td-num mono">{formatMs(q.total_ms)}</td>
                      <td className="td-wrap">
                        {q.query_preview || "—"}
                        {q.abstain_reason && (
                          <div className="section-meta">사유: {q.abstain_reason}</div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
