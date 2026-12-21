import type { InstructionDevice } from "../types/status";
import { StatusPill } from "./StatusPill";

export function InstructionNotice({
  devices,
}: {
  devices: InstructionDevice[] | null;
}) {
  if (!devices || devices.length === 0) return null;
  const attention = devices.some((d) => d.state !== "current");

  return (
    <div
      id="instruction-notice"
      role="status"
      className={`instruction-banner${attention ? " attention" : ""}`}
    >
      <div>
        <strong>전역 지침 동기화 상태</strong>{" "}
        <span className="section-meta">
          ({devices.filter((d) => d.state === "current").length}/{devices.length} 최신
          {attention ? " · 필요 기기에서 ai-rules-sync 실행" : ""})
        </span>
      </div>
      <div className="instruction-devices">
        {devices.map((d) => (
          <span key={d.device} className="chip">
            <span className="mono">{d.device}</span>
            <StatusPill
              status={d.state}
              label={d.state === "pending" && d.pending ? `대기 ${d.pending}` : undefined}
            />
          </span>
        ))}
      </div>
    </div>
  );
}
