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

it("requires fresh confirmation and sends only the selected family week and execution", async () => {
  const family = { label: "가족", state: "pending", confirm_source: "family", result: {} };
  const report = (bot: object) => ({ ok: true, json: async () => ({
    as_of: "2026-12-20T23:03:00+09:00", weeks: [{ week: "2026-W51", submitted: 0, bots: [bot] }],
  }) });
  const fetch = vi.fn().mockResolvedValueOnce(report(family)).mockResolvedValueOnce({ status: 409 })
    .mockResolvedValueOnce({ status: 204 }).mockResolvedValueOnce(report({
      ...family, state: "received", confirm_source: null, owner_confirmed: true, result: { execution: "failed" },
    }));
  vi.stubGlobal("fetch", fetch);
  render(<WeeklyTab refreshSeq={1} />);
  const button = await screen.findByRole("button", { name: "가족 결과 제출" });
  const confirm = screen.getByRole("checkbox");
  expect(confirm).toBeDisabled();
  const select = screen.getByLabelText("실행 상태");
  await userEvent.selectOptions(select, "completed");
  await userEvent.click(confirm);
  await userEvent.selectOptions(select, "failed");
  expect(button).toBeDisabled();
  await userEvent.click(confirm);
  await userEvent.click(button);
  expect(await screen.findByRole("alert")).toHaveTextContent("이미 다른 결과");
  expect(fetch.mock.calls[1][0]).toBe("/status/api/weekly-reports/family");
  expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({ week: "2026-W51", execution: "failed" });
  await userEvent.click(button);
  expect(await screen.findByText("소유자 확인 제출")).toBeVisible();
});
