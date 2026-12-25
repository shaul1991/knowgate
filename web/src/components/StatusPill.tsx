import type { HealthStatus } from "../types/status";

const LABELS: Record<string, { icon: string; text: string; tone: string }> = {
  ok: { icon: "●", text: "OK", tone: "ok" },
  current: { icon: "●", text: "최신", tone: "ok" },
  latest: { icon: "●", text: "최신", tone: "ok" },
  configured: { icon: "◆", text: "설정됨", tone: "configured" },
  active: { icon: "●", text: "활성", tone: "active" },
  hitl: { icon: "▲", text: "HITL", tone: "warn" },
  hotl: { icon: "◆", text: "HOTL", tone: "info" },
  hootl: { icon: "●", text: "HOOTL", tone: "ok" },
  warn: { icon: "▲", text: "주의", tone: "warn" },
  degraded: { icon: "▲", text: "일부 저하", tone: "degraded" },
  outdated: { icon: "▲", text: "구버전", tone: "warn" },
  stale: { icon: "▲", text: "스키마 구버전", tone: "warn" },
  pending: { icon: "▲", text: "대기", tone: "warn" },
  held: { icon: "▲", text: "보류", tone: "warn" },
  fail: { icon: "■", text: "장애", tone: "fail" },
  down: { icon: "■", text: "중단", tone: "down" },
  error: { icon: "■", text: "오류", tone: "error" },
  off: { icon: "○", text: "꺼짐", tone: "off" },
  legacy: { icon: "○", text: "레거시", tone: "off" },
  unknown: { icon: "○", text: "미확인", tone: "off" },
  offline: { icon: "○", text: "오프라인", tone: "off" },
};

export function StatusPill({
  status,
  label,
}: {
  status: HealthStatus;
  label?: string;
}) {
  const normalized = (status || "unknown").toLowerCase();
  const meta = LABELS[normalized] ?? { icon: "○", text: status.toUpperCase(), tone: "off" };
  return (
    <span className={`pill ${meta.tone}`}>
      <span className="pill-icon" aria-hidden="true">
        {meta.icon}
      </span>
      <span>{label ?? meta.text}</span>
    </span>
  );
}
