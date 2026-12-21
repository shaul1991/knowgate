import type { StatusApiResponse } from "../types/status";
import { formatCount, formatDateTime, formatRelativeAge, shortCommit } from "../utils/format";
import { StatusPill } from "../components/StatusPill";

export function ClientsTab({ status }: { status: StatusApiResponse }) {
  const { clients_7d, version_summary, task_sessions } = status.activity;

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

      <section className="section-block">
        <div className="section-header">
          <h2>Task Hub Sessions &amp; Leases</h2>
          <span className="section-meta">
            최근 {task_sessions.length}건 · 활성 선점{" "}
            {task_sessions.filter((s) => s.active_lease).length}건
          </span>
        </div>

        {task_sessions.length === 0 ? (
          <div className="empty-state">기록된 Task Hub 세션이 없습니다.</div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Task Key</th>
                  <th>Lease</th>
                  <th>Device / Agent</th>
                  <th>Lease 만료</th>
                  <th>최근 갱신</th>
                  <th>인계 요약</th>
                </tr>
              </thead>
              <tbody>
                {task_sessions.map((s) => (
                  <tr key={s.task_key}>
                    <td className="mono">{s.task_key}</td>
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
