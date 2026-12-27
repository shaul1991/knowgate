import { useMemo, useState } from "react";
import type { ViewportMode } from "../hooks/useViewportMode";
import type { OversightLevel, StatusApiResponse } from "../types/status";
import { formatCount, formatDateTime, formatRelativeAge, shortCommit } from "../utils/format";
import { ExecutionStatus } from "../components/ExecutionStatus";
import { StatusPill } from "../components/StatusPill";

type OversightFilter = "all" | OversightLevel;

const OVERSIGHT_FILTER_OPTIONS: ReadonlyArray<readonly [OversightFilter, string]> = [
  ["all", "전체"],
  ["hitl", "HITL"],
  ["hotl", "HOTL"],
  ["hootl", "HOOTL"],
];

export function ClientsTab({
  status,
  layout,
}: {
  status: StatusApiResponse;
  layout: ViewportMode;
}) {
  const { clients_7d, version_summary, task_sessions } = status.activity;
  const [oversightFilter, setOversightFilter] = useState<OversightFilter>("all");
  const isMobile = layout === "mobile";

  const oversightCounts = useMemo(
    () => ({
      all: task_sessions.length,
      hitl: task_sessions.filter((s) => s.oversight === "hitl").length,
      hotl: task_sessions.filter((s) => s.oversight === "hotl").length,
      hootl: task_sessions.filter((s) => s.oversight === "hootl").length,
    }),
    [task_sessions],
  );

  const filteredSessions = useMemo(
    () =>
      oversightFilter === "all"
        ? task_sessions
        : task_sessions.filter((s) => s.oversight === oversightFilter),
    [task_sessions, oversightFilter],
  );

  return (
    <div id="panel-clients" role="tabpanel" aria-labelledby="tab-clients" className="tab-panel">
      <section className="section-block" id="clients-version-summary">
        <div className="section-header">
          <h2>Connected Clients &amp; Devices (7d)</h2>
          <span className="section-meta">
            서버 스키마 해시 <span className="mono">{status.runtime.tools_hash || "—"}</span>
          </span>
        </div>

        <div className="card-grid-dense mb-sm">
          <div className="surface-card">
            <div className="section-meta">전체 기기 (7d)</div>
            <div className="hud-value">{formatCount(version_summary.total_clients)}</div>
            <div className="section-meta">
              식별 {version_summary.labeled_clients} · 미식별 {version_summary.unlabeled_clients}
            </div>
          </div>
          <div className="surface-card">
            <div className="section-meta">구버전 클라이언트</div>
            <div className="hud-value">{formatCount(version_summary.outdated_clients)}</div>
            <div className="section-meta">동일 에이전트 최신 버전 기준</div>
          </div>
          <div className="surface-card">
            <div className="section-meta">Schema Sync 구버전</div>
            <div className="hud-value">{formatCount(version_summary.stale_schema_clients)}</div>
            <div className="section-meta">현재 tools_hash 불일치</div>
          </div>
          <div className="surface-card">
            <div className="section-meta">에이전트별 최신 버전</div>
            <div className="chip-list mt-xs">
              {Object.entries(version_summary.latest_by_agent).length === 0 ? (
                <span className="section-meta">—</span>
              ) : (
                Object.entries(version_summary.latest_by_agent).map(([agent, ver]) => (
                  <span key={agent} className="chip mono">
                    {agent} {ver}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>

        {clients_7d.length === 0 ? (
          <div className="empty-state">최근 7일간 기록된 MCP 클라이언트가 없습니다.</div>
        ) : isMobile ? (
          <div className="mobile-card-feed" data-view="mobile-cards">
            {clients_7d.map((c) => (
              <article
                key={c.client_id}
                className={`surface-card${c.errors_24h > 0 ? " card-error" : ""}`}
              >
                <div className="card-head">
                  <h3 className="card-title mono">{c.client_id}</h3>
                  <StatusPill status={c.schema_status ?? "legacy"} />
                </div>
                <div className="card-meta-row mono">
                  <span>
                    {c.client_name || "—"} {c.client_version || ""}
                  </span>
                  <StatusPill status={c.version_status ?? "unknown"} />
                </div>
                <div className="card-meta-row mono">
                  <span>
                    24h {formatCount(c.calls_24h)} (오류 {formatCount(c.errors_24h)})
                  </span>
                  <span>7d {formatCount(c.calls_7d)}</span>
                  <span>{formatRelativeAge(c.last_seen_at)}</span>
                </div>
                <div className="card-sub mono">최근: {c.last_tool || c.last_method || "—"}</div>
              </article>
            ))}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Client ID</th>
                  <th>Agent / Version</th>
                  <th>Schema Sync</th>
                  <th className="td-num">24h / 7d 호출</th>
                  <th className="td-num">24h 오류</th>
                  <th>최근 도구</th>
                  <th>최근 접속</th>
                </tr>
              </thead>
              <tbody>
                {clients_7d.map((c) => (
                  <tr key={c.client_id} className={c.errors_24h > 0 ? "row-error" : undefined}>
                    <td className="mono">{c.client_id}</td>
                    <td>
                      <div className="mono">
                        {c.client_name || "—"} {c.client_version || ""}
                      </div>
                      <div className="mt-2xs">
                        <StatusPill status={c.version_status ?? "unknown"} />
                      </div>
                    </td>
                    <td>
                      <StatusPill status={c.schema_status ?? "legacy"} />
                      <div className="section-meta mono mt-2xs">
                        {shortCommit(c.last_schema_commit)} · {c.protocol_version || "—"}
                      </div>
                    </td>
                    <td className="td-num mono">
                      {formatCount(c.calls_24h)} / {formatCount(c.calls_7d)}
                    </td>
                    <td className="td-num mono">{formatCount(c.errors_24h)}</td>
                    <td className="mono">{c.last_tool || c.last_method || "—"}</td>
                    <td>
                      <div>{formatRelativeAge(c.last_seen_at)}</div>
                      <div className="section-meta mono">{formatDateTime(c.last_seen_at)}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ExecutionStatus refreshKey={status} />

      <section className="section-block" id="task-sessions-section">
        <div className="section-header">
          <h2>Task Hub Sessions &amp; Leases</h2>
          <span className="section-meta">
            표시 {filteredSessions.length} / {task_sessions.length}건 · 활성 선점{" "}
            {task_sessions.filter((s) => s.active_lease).length}건
          </span>
        </div>

        <div className="toolbar" role="region" aria-label="승인 수준 필터">
          <div className="seg-group" role="group" aria-label="승인 수준">
            {OVERSIGHT_FILTER_OPTIONS.map(([key, label]) => (
              <button
                key={key}
                type="button"
                className="seg-btn"
                aria-pressed={oversightFilter === key}
                onClick={() => setOversightFilter(key)}
              >
                {label} ({oversightCounts[key]})
              </button>
            ))}
          </div>
        </div>

        {filteredSessions.length === 0 ? (
          <div className="empty-state">
            {task_sessions.length === 0
              ? "기록된 Task Hub 세션이 없습니다."
              : "선택한 승인 수준에 해당하는 Task Hub 세션이 없습니다."}
          </div>
        ) : isMobile ? (
          <div className="mobile-card-feed" data-view="mobile-cards">
            {filteredSessions.map((s) => (
              <article key={s.task_key} className="surface-card">
                <div className="card-head">
                  <h3 className="card-title mono">{s.task_key}</h3>
                  <div className="chip-list">
                    {s.oversight && <StatusPill status={s.oversight} />}
                    <StatusPill
                      status={s.active_lease ? "active" : "off"}
                      label={s.active_lease ? "선점 중" : "해제됨"}
                    />
                  </div>
                </div>
                <div className="card-meta-row mono">
                  <span>{[s.device, s.agent].filter(Boolean).join(" / ") || "—"}</span>
                  <span>갱신 {formatRelativeAge(s.updated_at)}</span>
                </div>
                {s.summary_preview && <div className="card-sub">{s.summary_preview}</div>}
              </article>
            ))}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Task Key</th>
                  <th>승인 수준</th>
                  <th>Lease</th>
                  <th>Device / Agent</th>
                  <th>Lease 만료</th>
                  <th>최근 갱신</th>
                  <th>인계 요약</th>
                </tr>
              </thead>
              <tbody>
                {filteredSessions.map((s) => (
                  <tr key={s.task_key}>
                    <td className="mono">{s.task_key}</td>
                    <td>
                      {s.oversight ? (
                        <StatusPill status={s.oversight} />
                      ) : (
                        <span className="section-meta">—</span>
                      )}
                    </td>
                    <td>
                      <StatusPill
                        status={s.active_lease ? "active" : "off"}
                        label={s.active_lease ? "선점 중" : "해제됨"}
                      />
                    </td>
                    <td className="mono">
                      {[s.device, s.agent].filter(Boolean).join(" / ") || "—"}
                    </td>
                    <td className="mono">{formatDateTime(s.lease_until)}</td>
                    <td className="mono">{formatDateTime(s.updated_at)}</td>
                    <td className="td-wrap">{s.summary_preview || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
