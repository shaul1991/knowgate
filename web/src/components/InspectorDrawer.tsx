import { useEffect, useRef, useState } from "react";
import type { ViewportMode } from "../hooks/useViewportMode";
import type { InspectorSubject } from "../types/status";
import { formatDateTime, formatMs } from "../utils/format";
import { StatusPill } from "./StatusPill";

export function InspectorDrawer({
  subject,
  layout,
  onClose,
}: {
  subject: InspectorSubject | null;
  layout: ViewportMode;
  onClose: () => void;
}) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setCopied(false);
    if (subject) {
      closeBtnRef.current?.focus();
    }
  }, [subject]);

  if (!subject) return null;

  const rawJson = JSON.stringify(subject.item, null, 2);
  const isMobile = layout === "mobile";

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(rawJson);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div
      className={isMobile ? "sheet-backdrop" : "drawer-backdrop"}
      role="dialog"
      aria-modal="true"
      aria-labelledby="inspector-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        className={isMobile ? "bottom-sheet inspector-sheet" : "drawer-panel"}
        id="activity-inspector"
        data-presentation={isMobile ? "bottom-sheet" : "side-drawer"}
      >
        {isMobile && <div className="sheet-handle" aria-hidden="true" />}
        <div className="drawer-header">
          <div>
            <h3 id="inspector-title">
              {subject.kind === "mcp" ? "MCP 호출 상세 인스펙터" : "RAG 질의 상세 인스펙터"}
            </h3>
            <div className="section-meta">{isMobile ? "바깥 탭으로 닫기" : "Esc 키로 닫기"}</div>
          </div>
          <div className="row-actions">
            <button type="button" className="btn btn-sm" onClick={handleCopy}>
              {copied ? "JSON 복사됨" : "JSON 복사"}
            </button>
            <button
              ref={closeBtnRef}
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={onClose}
              aria-label="인스펙터 닫기"
            >
              닫기
            </button>
          </div>
        </div>

        <div className="drawer-body">
          {subject.kind === "mcp" ? (
            <div className="kv-grid">
              <div className="kv-key">상태</div>
              <div className="kv-val">
                <StatusPill status={subject.item.status} />
              </div>

              <div className="kv-key">시각</div>
              <div className="kv-val mono">{formatDateTime(subject.item.created_at)}</div>

              <div className="kv-key">클라이언트</div>
              <div className="kv-val mono">
                {subject.item.client_id}
                {subject.item.client_name ? ` (${subject.item.client_name})` : ""}
              </div>

              <div className="kv-key">메서드 / 도구</div>
              <div className="kv-val mono">
                {subject.item.mcp_method}
                {subject.item.tool_name ? ` → ${subject.item.tool_name}` : ""}
              </div>

              <div className="kv-key">워크스페이스</div>
              <div className="kv-val mono">{subject.item.workspace_id || "—"}</div>

              <div className="kv-key">지연 시간</div>
              <div className="kv-val mono">{formatMs(subject.item.latency_ms)}</div>

              <div className="kv-key">클라이언트 IP</div>
              <div className="kv-val mono">{subject.item.client_ip || "—"}</div>

              <div className="kv-key">요약 / 사유</div>
              <div className="kv-val">{subject.item.summary || "—"}</div>
            </div>
          ) : (
            <div className="kv-grid">
              <div className="kv-key">결과</div>
              <div className="kv-val">
                <StatusPill
                  status={subject.item.abstained ? "warn" : "ok"}
                  label={subject.item.abstained ? "보류 (Abstained)" : "응답 완료"}
                />
              </div>

              <div className="kv-key">시각</div>
              <div className="kv-val mono">{formatDateTime(subject.item.created_at)}</div>

              <div className="kv-key">워크스페이스</div>
              <div className="kv-val mono">{subject.item.workspace_id || "—"}</div>

              <div className="kv-key">총 지연 시간</div>
              <div className="kv-val mono">{formatMs(subject.item.total_ms)}</div>

              <div className="kv-key">보류 사유</div>
              <div className="kv-val">{subject.item.abstain_reason || "—"}</div>

              <div className="kv-key">질의 요약</div>
              <div className="kv-val">{subject.item.query_preview || "—"}</div>
            </div>
          )}

          <div>
            <div className="kv-key mb-xs">원본 JSON 페이로드</div>
            <pre className="code-block">{rawJson}</pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
