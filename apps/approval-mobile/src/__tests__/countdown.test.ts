import { describe, expect, it } from "vitest";

import { ApprovalRecord } from "../types/approval";
import {
  applyApprovalUpdate,
  filterHistoryRecords,
  formatCountdown,
  getEffectiveStatus,
  getRemainingSeconds,
} from "../utils/countdown";

function makeRecord(overrides: Partial<ApprovalRecord> = {}): ApprovalRecord {
  return {
    id: "rec-1",
    item_name: "github-deploy-bot",
    requester: "mac-agent",
    target: "github.com",
    mode: "browser",
    reason: "PR login",
    ttl_seconds: 120,
    status: "pending",
    approved: false,
    created_at: "2026-12-23T00:00:00.000Z",
    expires_at: "2026-12-23T00:02:00.000Z",
    decided_at: null,
    decided_by_channel: null,
    decision_scope: null,
    grant_expires_at: null,
    ...overrides,
  };
}

describe("countdown and approval state helpers", () => {
  it("computes remaining seconds and formats countdown labels", () => {
    const nowMs = Date.parse("2026-12-23T00:00:55.000Z");
    expect(getRemainingSeconds("2026-12-23T00:02:00.000Z", nowMs)).toBe(65);
    expect(formatCountdown(65)).toBe("1분 05초");
    expect(formatCountdown(19)).toBe("19초 남음");
    expect(formatCountdown(0)).toBe("만료됨");
    expect(formatCountdown(-5)).toBe("만료됨");
  });

  it("transitions pending records to expired once expires_at passes", () => {
    const pending = makeRecord();
    expect(getEffectiveStatus(pending, Date.parse("2026-12-23T00:01:59.000Z"))).toBe("pending");
    expect(getEffectiveStatus(pending, Date.parse("2026-12-23T00:02:00.000Z"))).toBe("expired");

    const approved = makeRecord({ status: "approved_once", approved: true });
    expect(getEffectiveStatus(approved, Date.parse("2026-12-23T00:10:00.000Z"))).toBe(
      "approved_once",
    );
  });

  it("updates or inserts records immutably via applyApprovalUpdate", () => {
    const first = makeRecord({ id: "a" });
    const second = makeRecord({ id: "b" });
    const updatedA = makeRecord({ id: "a", status: "approved_10m", approved: true });

    const replaced = applyApprovalUpdate([first, second], updatedA);
    expect(replaced).toHaveLength(2);
    expect(replaced[0]?.status).toBe("approved_10m");
    expect(first.status).toBe("pending");

    const inserted = applyApprovalUpdate([second], updatedA);
    expect(inserted.map((r) => r.id)).toEqual(["a", "b"]);
  });

  it("filters history records by category and sorts newest first", () => {
    const nowMs = Date.parse("2026-12-23T00:05:00.000Z");
    const records: ApprovalRecord[] = [
      makeRecord({
        id: "active-pending",
        status: "pending",
        expires_at: "2026-12-23T00:06:00.000Z",
      }),
      makeRecord({
        id: "approved-1",
        status: "approved_once",
        approved: true,
        decided_at: "2026-12-23T00:01:00.000Z",
      }),
      makeRecord({
        id: "approved-2",
        status: "approved_10m",
        approved: true,
        decided_at: "2026-12-23T00:04:00.000Z",
      }),
      makeRecord({
        id: "denied-1",
        status: "denied",
        decided_at: "2026-12-23T00:03:00.000Z",
      }),
      makeRecord({
        id: "expired-local",
        status: "pending",
        created_at: "2026-12-23T00:00:30.000Z",
        expires_at: "2026-12-23T00:02:30.000Z",
      }),
      makeRecord({
        id: "notice-1",
        status: "auto_notified",
        created_at: "2026-12-23T00:02:00.000Z",
      }),
    ];

    expect(filterHistoryRecords(records, "all", nowMs).map((r) => r.id)).toEqual([
      "approved-2",
      "denied-1",
      "notice-1",
      "approved-1",
      "expired-local",
    ]);
    expect(filterHistoryRecords(records, "approved", nowMs).map((r) => r.id)).toEqual([
      "approved-2",
      "approved-1",
    ]);
    expect(filterHistoryRecords(records, "denied", nowMs).map((r) => r.id)).toEqual(["denied-1"]);
    expect(filterHistoryRecords(records, "expired", nowMs).map((r) => r.id)).toEqual([
      "expired-local",
    ]);
    expect(filterHistoryRecords(records, "notice", nowMs).map((r) => r.id)).toEqual(["notice-1"]);
  });
});
