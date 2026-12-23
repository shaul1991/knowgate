import { useEffect, useState } from "react";
import "./weekly.css";

export const weeklyEnabled = document.getElementById("root")?.dataset.weekly === "on";
type Bot = {
  label: string;
  state: "pending" | "missing" | "received";
  received: string | null;
  result: Record<string, string>;
};
type Week = { week: string; start: string; end: string; submitted: number; bots: Bot[] };
type Report = { as_of: string; weeks: Week[] };

const labels: Record<string, string> = {
  pending: "연결 대기", missing: "미제출", received: "제출 완료",
  evaluation: "4단계 평가", improvement: "5단계 개선·복원", monthly: "6단계 월간 보완",
  execution: "실행 상태", improved: "향상", stable: "유지", regressed: "하락",
  unmeasured: "미측정", verified: "변경 검증 완료", restored: "복원 완료",
  unchanged: "변경 없음", not_due: "대상 주 아님", completed: "완료", skipped: "건너뜀", failed: "실패",
};
const stamp = (iso: string) => iso.slice(0, 19).replace("T", " ");

export function WeeklyTab({ refreshSeq }: { refreshSeq: number }) {
  const [report, setReport] = useState<Report>();
  const [selected, setSelected] = useState("");
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setError(false);
    fetch("/status/api/weekly-reports", { signal: controller.signal, cache: "no-store" })
      .then(response => {
        if (!response.ok) throw new Error();
        return response.json();
      })
      .then(data => { if (!controller.signal.aborted) setReport(data); })
      .catch(() => {
        if (!controller.signal.aborted) {
          setReport(undefined);
          setError(true);
        }
      });
    return () => controller.abort();
  }, [refreshSeq, retry]);

  if (error) return <div role="alert" className="alert-banner">
    주간 리포트를 불러오지 못했습니다.
    <button className="btn" onClick={() => setRetry(n => n + 1)}>다시 시도</button>
  </div>;
  if (!report) return <p role="status">주간 리포트를 집계하고 있습니다.</p>;
  const index = Math.max(0, report.weeks.findIndex(w => w.week === selected));
  const current = report.weeks[index];
  const previous = report.weeks[index + 1];
  const connected = current.bots.filter(b => b.state !== "pending").length;
  return <section className="weekly tab-panel" aria-label="주간 리포트">
    <header>
      <div>
        <h2>자가개선 주간 리포트</h2>
        <p>한국 시간(KST) 월요일 00시부터 일요일 종료까지 · 일요일 23시부터 접수</p>
      </div>
      <select className="select" aria-label="회고 주차" value={selected}
        onChange={event => setSelected(event.target.value)}>
        {report.weeks.map((w, i) => <option key={w.week} value={i ? w.week : ""}>
          {i === 0 ? "최신 · " : ""}{w.week} ({w.start} ~ {w.end})
        </option>)}
      </select>
    </header>
    <div className="weekly-summary" aria-live="polite">
      <strong>{connected ? "연결된 봇 " + connected + "개 중 " + current.submitted + "개 제출" : "모든 봇 연결 대기"}</strong>
      <span>{previous ? "전주 제출 " + previous.submitted + "개" : "전주 기록 없음"}</span>
      <span>집계 {stamp(report.as_of)} KST</span>
    </div>
    {current.bots.map((bot, i) => {
      const prior = previous?.bots[i];
      return <article key={i}>
        <div>
          <h3>{bot.label}</h3>
          <p data-state={bot.state}>{labels[bot.state]}</p>
          {bot.received && <small>접수 {stamp(bot.received)} KST</small>}
        </div>
        {bot.state === "pending" ? <p>승인 후 연결할 수 있습니다.</p> :
          bot.state === "missing" ? <p>이 주차에 접수된 결과가 없습니다.</p> :
          Object.entries(bot.result).map(([key, value]) => {
            const old = prior?.result[key];
            return <div key={key}>
              <p>{labels[key]}</p>
              <strong>{labels[value]}</strong>
              <small>{old ? "전주 " + labels[old] : "전주 결과 없음"}</small>
            </div>;
          })}
      </article>;
    })}
  </section>;
}
