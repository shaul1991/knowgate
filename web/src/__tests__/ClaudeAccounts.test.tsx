import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { UsageTab } from "../tabs/UsageTab";
import type { ClaudeUsageResponse, ClaudeUsageRow } from "../types/status";

function row(date: string, account: string, changes: Partial<ClaudeUsageRow> = {}): ClaudeUsageRow {
  return {
    date,
    account,
    model: "claude-opus-5-6",
    agent: "main",
    responses: 2,
    input_tokens: 1000,
    cached_tokens: 700,
    cache_write_tokens: 200,
    output_tokens: 30,
    ...changes,
  };
}

const USAGE: ClaudeUsageResponse = {
  days: 7,
  last_received_at: "2026-12-30T03:00:00+00:00",
  storage: "memory",
  rows: [
    row("2026-12-30", "업무"),
    row("2026-12-30", "업무", { agent: "subagent", responses: 5, output_tokens: 70 }),
    row("2026-12-29", "업무", { model: "claude-sonnet-5-6", input_tokens: 5000 }),
    row("2026-12-30", "구분 안 됨", { responses: 1 }),
  ],
};

describe("Claude 계정별 전체 사용량", () => {
  let reply: () => Response;
  const fetchMock = vi.fn((input: RequestInfo | URL) =>
    String(input).startsWith("/status/api/claude-usage") ? Promise.resolve(reply()) : new Promise<Response>(() => {}),
  );

  beforeEach(() => {
    reply = () => new Response(JSON.stringify(USAGE), { status: 200 });
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    fetchMock.mockClear();
  });

  async function open(layout: "desktop" | "mobile" = "desktop") {
    const user = userEvent.setup();
    render(<UsageTab orchestrationEnabled layout={layout} refreshSeq={0} />);
    await user.click(screen.getByRole("button", { name: "Claude 계정별" }));
    return user;
  }

  it("계정별 합계와 날짜별·모델별 내역, 마지막 수집 시각을 보여 준다", async () => {
    const user = await open();
    const card = await screen.findByRole("article", { name: "업무 합계" });
    expect(card).toHaveTextContent("7,130");
    expect(card).toHaveTextContent("응답 9건 (하위 에이전트 5건)");
    expect(card).toHaveTextContent("출력 130 (하위 에이전트 70)");
    expect(screen.getByRole("article", { name: "구분 안 됨 합계" })).toHaveTextContent("근거가 없는");
    expect(screen.getByText(/마지막 수집 12/)).toBeInTheDocument();
    expect(screen.getByText(/서로 더하지 마세요/)).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "집계 기간" })).not.toBeInTheDocument();

    const cells = () => within(screen.getByRole("table")).getAllByRole("row").slice(1).map((r) => r.textContent);
    expect(cells().map((t) => t?.slice(0, 10))).toEqual(["2026-12-30", "2026-12-30", "2026-12-29"]);
    await user.click(screen.getByRole("button", { name: "모델별" }));
    expect(cells()).toHaveLength(3);
    expect(cells()[2]).toContain("claude-sonnet-5-6업무5,000");

    await user.click(screen.getByRole("button", { name: "30일" }));
    expect(fetchMock).toHaveBeenLastCalledWith("/status/api/claude-usage?days=30", expect.anything());
  });

  it("휴대폰 너비에서는 카드로 보여 준다", async () => {
    await open("mobile");
    await screen.findByRole("article", { name: "업무 합계" });
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 3 })).toHaveLength(3);
  });

  it("수집 전과 조회 실패를 0으로 표시하지 않는다", async () => {
    reply = () => new Response(JSON.stringify({ ...USAGE, last_received_at: null, rows: [] }), { status: 200 });
    const user = await open();
    expect(await screen.findByText("아직 수집된 기록이 없습니다")).toBeInTheDocument();
    reply = () => new Response("{}", { status: 503 });
    await user.click(screen.getByRole("button", { name: "오늘" }));
    expect(await screen.findByText(/503/)).toBeInTheDocument();
    expect(screen.queryByText("아직 수집된 기록이 없습니다")).not.toBeInTheDocument();
  });
});
