import { ApprovalRecord, ApprovalStatus, HistoryFilter } from "../types/approval";

export function getRemainingSeconds(expiresAtIso: string, nowMs: number = Date.now()): number {
  const expiresMs = Date.parse(expiresAtIso);
  if (Number.isNaN(expiresMs)) {
    return 0;
  }
  const diffSeconds = Math.ceil((expiresMs - nowMs) / 1000);
  return Math.max(0, diffSeconds);
}

export function getEffectiveStatus(
  record: ApprovalRecord,
  nowMs: number = Date.now(),
): ApprovalStatus {
  if (record.status === "pending" && getRemainingSeconds(record.expires_at, nowMs) === 0) {
    return "expired";
  }
  return record.status;
}

export function isRecordPending(record: ApprovalRecord, nowMs: number = Date.now()): boolean {
  return getEffectiveStatus(record, nowMs) === "pending";
}

export function formatCountdown(remainingSeconds: number): string {
  const safe = Math.max(0, Math.floor(remainingSeconds));
  if (safe === 0) {
    return "만료됨";
  }
  const minutes = Math.floor(safe / 60);
  const seconds = safe % 60;
  if (minutes === 0) {
    return `${seconds}초 남음`;
  }
  return `${minutes}분 ${String(seconds).padStart(2, "0")}초`;
}

export function applyApprovalUpdate(
  existing: ApprovalRecord[],
  updated: ApprovalRecord,
): ApprovalRecord[] {
  const index = existing.findIndex((item) => item.id === updated.id);
  if (index === -1) {
    return [updated, ...existing];
  }
  const next = [...existing];
  next[index] = updated;
  return next;
}

export function filterHistoryRecords(
  records: ApprovalRecord[],
  filter: HistoryFilter,
  nowMs: number = Date.now(),
): ApprovalRecord[] {
  const nonPending = records.filter((record) => getEffectiveStatus(record, nowMs) !== "pending");

  const filtered = nonPending.filter((record) => {
    const status = getEffectiveStatus(record, nowMs);
    switch (filter) {
      case "all":
        return true;
      case "approved":
        return status === "approved_once" || status === "approved_10m";
      case "denied":
        return status === "denied";
      case "expired":
        return status === "expired";
      case "notice":
        return status === "auto_notified";
    }
  });

  return filtered.sort((a, b) => {
    const timeA = Date.parse(a.decided_at ?? a.created_at) || 0;
    const timeB = Date.parse(b.decided_at ?? b.created_at) || 0;
    return timeB - timeA;
  });
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) {
    return "-";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  const seconds = String(date.getSeconds()).padStart(2, "0");
  return `${month}-${day} ${hours}:${minutes}:${seconds}`;
}

export function getStatusLabel(status: ApprovalStatus): string {
  switch (status) {
    case "pending":
      return "대기 중";
    case "approved_once":
      return "1회 허용";
    case "approved_10m":
      return "10분 허용";
    case "denied":
      return "거부됨";
    case "expired":
      return "만료됨";
    case "auto_notified":
      return "자동 알림";
  }
}
