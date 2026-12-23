import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { WeeklyTab } from "../tabs/WeeklyTab";

afterEach(() => vi.unstubAllGlobals());

it("keeps unmeasured, unchanged, absent and waiting results distinct across weeks", async () => {
  const pending = { label: "가족", state: "pending", result: {} };
  const missing = { label: "개인", state: "missing", result: {} };
  const received = { label: "개인", state: "received",
    result: { evaluation: "unmeasured", improvement: "unchanged", monthly: "not_due" } };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({
    as_of: "2026-12-20T23:03:00+09:00",
    weeks: [
      { week: "2026-W51", submitted: 1, bots: [received, pending] },
      { week: "2026-W50", submitted: 0, bots: [missing, pending] },
    ],
  }) }));
  render(<WeeklyTab refreshSeq={1} />);
  expect(await screen.findByText("미측정")).toBeVisible();
  expect(screen.getByText("변경 없음")).toBeVisible();
  expect(screen.getByText("연결 대기")).toBeVisible();
  await userEvent.selectOptions(screen.getByRole("combobox"), "2026-W50");
  expect(screen.getByText("미제출")).toBeVisible();
  expect(screen.queryByText("변경 없음")).toBeNull();
});
