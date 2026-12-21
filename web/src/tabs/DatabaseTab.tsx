import type { ViewportMode } from "../hooks/useViewportMode";
import type { StatusApiResponse } from "../types/status";
import { formatCount, formatDateTime, formatMs } from "../utils/format";
import { StatusPill } from "../components/StatusPill";

export function DatabaseTab({
  status,
  layout,
}: {
  status: StatusApiResponse;
  layout: ViewportMode;
}) {
  const db = status.database;
  const extensions = Object.entries(db.extensions ?? {});
  const indexes = db.indexes ?? [];
  const isMobile = layout === "mobile";

  return (
    <div id="panel-database" role="tabpanel" aria-labelledby="tab-database" className="tab-panel">
      <section className="section-block">
        <div className="section-header">
          <h2>PostgreSQL &amp; Search Indexes</h2>
          <span className="section-meta">
            백엔드: <span className="mono">{db.backend}</span> · 지연{" "}
            <span className="mono">{formatMs(db.latency_ms)}</span>
          </span>
        </div>

        {db.error && <div className="alert-banner">DB 오류: {db.error}</div>}

        <div className="card-grid-dense mb-sm">
          <div className="surface-card">
            <div className="section-meta">DB 상태</div>
            <div className="mt-xs">
              <StatusPill status={db.status} />
            </div>
            <div className="section-meta mt-xs">
              Forced RLS: {db.forced_rls ? "활성화됨" : "미확인/비활성"}
            </div>
          </div>

          <div className="surface-card">
            <div className="section-meta">24h 질의 트레이스</div>
            <div className="hud-value">{formatCount(db.traces_24h?.total ?? 0)}</div>
            <div className="section-meta">
              응답 {db.traces_24h?.answered ?? 0} · 보류 {db.traces_24h?.abstained ?? 0} · 평균{" "}
              {formatMs(db.traces_24h?.avg_total_ms)}
            </div>
          </div>

          <div className="surface-card">
            <div className="section-meta">확장 모듈</div>
            <div className="chip-list mt-xs">
              {extensions.length === 0 ? (
                <span className="section-meta">—</span>
              ) : (
                extensions.map(([name, ver]) => (
                  <span key={name} className="chip mono">
                    {name} {ver}
                  </span>
                ))
              )}
            </div>
          </div>

          <div className="surface-card">
            <div className="section-meta">검색 인덱스 ({indexes.length})</div>
            <div className="chip-list mt-xs">
              {indexes.length === 0 ? (
                <span className="section-meta">—</span>
              ) : (
                indexes.map((idx) => (
                  <span key={idx} className="chip mono">
                    {idx}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>

        {db.workspaces.length === 0 ? (
          <div className="empty-state">색인된 워크스페이스가 없습니다.</div>
        ) : isMobile ? (
          <div className="mobile-card-feed" data-view="mobile-cards">
            {db.workspaces.map((ws) => (
              <article key={ws.workspace_id} className="surface-card">
                <div className="card-head">
                  <h3 className="card-title mono">{ws.workspace_id}</h3>
                  <span className="mono">{formatCount(ws.active_docs)}문서</span>
                </div>
                <div className="card-meta-row mono">
                  <span>청크 {formatCount(ws.active_chunks)}</span>
                  <span>태그 {formatCount(ws.tagged_docs)}</span>
                  <span>날짜 {formatCount(ws.dated_docs)}</span>
                  <span>아카이브 {formatCount(ws.archived_docs)}</span>
                </div>
                <div className="card-sub mono">갱신: {formatDateTime(ws.last_updated_at)}</div>
              </article>
            ))}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Workspace</th>
                  <th className="td-num">활성 문서</th>
                  <th className="td-num">활성 청크</th>
                  <th className="td-num">태그 문서</th>
                  <th className="td-num">날짜 문서</th>
                  <th className="td-num">아카이브</th>
                  <th>최근 갱신</th>
                </tr>
              </thead>
              <tbody>
                {db.workspaces.map((ws) => (
                  <tr key={ws.workspace_id}>
                    <td className="mono">{ws.workspace_id}</td>
                    <td className="td-num mono">{formatCount(ws.active_docs)}</td>
                    <td className="td-num mono">{formatCount(ws.active_chunks)}</td>
                    <td className="td-num mono">{formatCount(ws.tagged_docs)}</td>
                    <td className="td-num mono">{formatCount(ws.dated_docs)}</td>
                    <td className="td-num mono">{formatCount(ws.archived_docs)}</td>
                    <td className="mono">{formatDateTime(ws.last_updated_at)}</td>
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
