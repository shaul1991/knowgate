import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ExecutionStatus } from "../components/ExecutionStatus";
import { ClientsTab } from "../tabs/ClientsTab";
import type { StatusApiResponse } from "../types/status";

// Vite refuses to import files outside web/, and this project has no Node types.
const { readFileSync } = await vi.importActual<{ readFileSync: (path: string, encoding: "utf8") => string }>("node:fs");
const asset = (name: string) => readFileSync(`../src/knowgate/approvals/inbox_assets/${name}`, "utf8");

const DTO = {
  version: 1,
  mode: "enforce",
  nodes: { pending: 3, running: 1, expired: 4, blocked: 5, done: 1200, failed: 6 },
  open_stops: 7,
  unconfirmed_effects: 8,
};
const STATUS = {
  runtime: { tools_hash: "abc" },
  activity: {
    clients_7d: [],
    version_summary: {
      total_clients: 0,
      labeled_clients: 0,
      unlabeled_clients: 0,
      outdated_clients: 0,
      stale_schema_clients: 0,
      latest_by_agent: {},
    },
    task_sessions: [
      { task_key: "EXE-1", oversight: "hitl", active_lease: true },
      { task_key: "EXE-2", oversight: "hotl", active_lease: false },
    ],
  },
} as unknown as StatusApiResponse;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const count = (name: string) => within(screen.getByRole("group", { name })).getByText(/^[\d,]+$/).textContent;
const root = document.documentElement;
let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  root.dataset.execution = "on";
  fetchMock = vi.fn(async () => json(DTO));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  cleanup();
  delete root.dataset.execution;
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("ExecutionStatus", () => {
  it.each(["desktop", "mobile"] as const)("shows labelled counts in the %s clients tab and no way to decide", async (layout) => {
    render(<ClientsTab status={STATUS} layout={layout} />);
    await screen.findByRole("group", { name: "대기" });
    expect(
      ["대기", "실행 중", "선점 만료", "막힘", "완료", "실패", "중단된 작업", "미확인 외부 작업"].map(count),
    ).toEqual(["3", "1", "4", "5", "1,200", "6", "7", "8"]);
    const section = screen.getByRole("region", { name: "작업 실행 현황" });
    expect(within(section).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual(["실행 현황 새로고침"]);
    expect(within(section).queryByRole("link")).toBeNull();
    expect(document.querySelectorAll("[style]")).toHaveLength(0);

    // The existing oversight filter still works next to it.
    await userEvent.click(screen.getByRole("button", { name: "HITL (1)" }));
    expect(screen.getByText("EXE-1")).toBeVisible();
    expect(screen.queryByText("EXE-2")).toBeNull();
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(["/status/api/execution"]);
  });

  it("renders and requests nothing without the marker", () => {
    delete root.dataset.execution;
    render(<ClientsTab status={STATUS} layout="desktop" />);
    expect(screen.queryByText("작업 실행 현황")).toBeNull();
    expect(screen.getByText("EXE-1")).toBeVisible();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ["401", () => json({ detail: "x" }, 401), /권한/],
    ["403", () => json({ detail: "x" }, 403), /권한/],
    ["503", () => json({ detail: "x" }, 503), /지금 확인할 수 없습니다/],
    ["not JSON", () => new Response("<html>"), /지금 확인할 수 없습니다/],
    ["null", () => json(null), /지금 확인할 수 없습니다/],
    ["another version", () => json({ ...DTO, version: 2 }), /지금 확인할 수 없습니다/],
    ["an unknown mode", () => json({ ...DTO, mode: "off" }), /지금 확인할 수 없습니다/],
    ["no nodes", () => json({ ...DTO, nodes: undefined }), /지금 확인할 수 없습니다/],
    ["a missing count", () => json({ ...DTO, nodes: { ...DTO.nodes, failed: undefined } }), /지금 확인할 수 없습니다/],
    ["a negative count", () => json({ ...DTO, open_stops: -1 }), /지금 확인할 수 없습니다/],
    ["a text count", () => json({ ...DTO, unconfirmed_effects: "8" }), /지금 확인할 수 없습니다/],
  ])("clears the old counts after %s, keeps the tab usable and recovers", async (_name, answer, text) => {
    render(<ClientsTab status={STATUS} layout="desktop" />);
    await screen.findByRole("group", { name: "대기" });
    fetchMock.mockImplementationOnce(async () => answer());
    await userEvent.click(screen.getByRole("button", { name: "실행 현황 새로고침" }));
    expect(await screen.findByRole("status")).toHaveTextContent(text);
    expect(screen.queryByRole("group", { name: "대기" })).toBeNull();
    expect(screen.getByText("EXE-1")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "실행 현황 새로고침" }));
    expect(await screen.findByRole("group", { name: "대기" })).toBeVisible();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("follows the console refresh, drops a superseded answer and cancels on unmount", async () => {
    const pending: Array<{ signal: AbortSignal; resolve: (r: Response) => void }> = [];
    fetchMock.mockImplementation(
      (_url: string, init: RequestInit) =>
        new Promise((resolve) => pending.push({ signal: init.signal as AbortSignal, resolve })),
    );
    const view = render(<ExecutionStatus refreshKey={{}} />);
    view.rerender(<ExecutionStatus refreshKey={{}} />);
    expect(pending.map((p) => p.signal.aborted)).toEqual([true, false]);
    await act(async () => pending[1].resolve(json({ ...DTO, open_stops: 2 })));
    await waitFor(() => expect(count("중단된 작업")).toBe("2"));
    await act(async () => pending[0].resolve(json({ ...DTO, open_stops: 9 })));
    expect(count("중단된 작업")).toBe("2");
    view.rerender(<ExecutionStatus refreshKey={{}} />);
    view.unmount();
    expect(pending[2].signal.aborted).toBe(true);
  });
});

describe("owner inbox page", () => {
  const items = [{ id: "id-1", target: "example.org", requester: "m4", mode: "browser", expires: 4102444800 }];
  const wait = (task_key: string) => ({ task_key, node_id: "<b>n1</b>", kind: "awaiting_decision" });
  const waits = () => document.getElementById("execution-waits") as HTMLElement;
  const credentials = () => document.getElementById("items") as HTMLElement;
  let list: () => Promise<Response>;

  async function open() {
    vi.useFakeTimers();
    document.body.innerHTML = new DOMParser().parseFromString(asset("index.html"), "text/html").body.innerHTML;
    vi.stubGlobal("PublicKeyCredential", class {});
    const credential = { response: {}, id: "k", rawId: new ArrayBuffer(1), type: "public-key" };
    vi.stubGlobal("navigator", { credentials: { get: async () => credential } });
    fetchMock.mockImplementation(async (_url: string, init: RequestInit) => {
      const { action, proof } = JSON.parse(String(init.body));
      if (action.kind === "list") return list();
      if (action.kind === "logout") return new Promise(() => undefined);
      if (action.kind === "open") return json(proof ? { view: "v" } : { challenge: "AAAA" });
      return json({ enroll: false, vapid: "" });
    });
    new Function(asset("inbox.js"))();
    await vi.advanceTimersByTimeAsync(10);
    document.getElementById("unlock")?.click();
    await vi.advanceTimersByTimeAsync(10);
  }
  const poll = () => vi.advanceTimersByTimeAsync(4000);

  afterEach(() => {
    vi.clearAllTimers();
    document.body.innerHTML = "";
  });

  it("renders waits as separate text-only cards and follows a change to waits alone", async () => {
    list = async () => json({ items, now: 0, execution_waits: [wait("EXE-1")] });
    await open();
    expect(waits().hidden).toBe(false);
    expect(waits().querySelectorAll("article")).toHaveLength(1);
    expect(waits().textContent).toContain("<b>n1</b>"); // text, not markup
    expect(waits().querySelectorAll("button, a, input, time, b")).toHaveLength(0);
    expect(credentials().querySelectorAll("button")).toHaveLength(2);
    const card = credentials().firstElementChild;

    list = async () => json({ items, now: 0, execution_waits: [wait("EXE-1"), wait("EXE-2")] });
    await poll();
    expect([...waits().querySelectorAll("article h2")].map((n) => n.textContent)).toEqual(["EXE-1", "EXE-2"]);
    expect(credentials().firstElementChild).toBe(card); // the credential card was not rebuilt

    list = async () => json({ items: [], now: 0, execution_waits: [wait("EXE-2")] });
    await poll();
    expect(credentials().textContent).toBe("대기 중인 요청이 없습니다.");
    expect(waits().querySelectorAll("article")).toHaveLength(1);

    list = async () => json({ items: [], now: 0, execution_waits: [] });
    await poll();
    expect(waits().hidden).toBe(true);
  });

  it("hides waits when they are unavailable or off and keeps the credential cards", async () => {
    list = async () => json({ items, now: 0, execution_waits: [wait("EXE-1")] });
    await open();
    list = async () => json({ items, now: 0, execution_waits: null });
    await poll();
    expect(waits().textContent).toBe("결정을 기다리는 작업을 지금 확인할 수 없습니다.");
    expect(credentials().querySelectorAll("button:not(:disabled)")).toHaveLength(2);
    list = async () => json({ items, now: 0 });
    await poll();
    expect(waits().hidden).toBe(true);
    expect(waits().childElementCount).toBe(0);
    expect(credentials().querySelectorAll("article")).toHaveLength(1);
  });

  it.each(["a failed refresh", "logout"])("clears every card on %s", async (event) => {
    list = async () => json({ items, now: 0, execution_waits: [wait("EXE-1")] });
    await open();
    expect(waits().childElementCount).toBeGreaterThan(0);
    if (event === "logout") {
      document.getElementById("logout")?.click(); // the server has not answered yet
    } else {
      list = async () => json({ ok: false }, 503);
      await poll();
    }
    await vi.advanceTimersByTimeAsync(10);
    expect(waits().hidden).toBe(true);
    expect(waits().childElementCount).toBe(0);
    expect(credentials().childElementCount).toBe(0);
  });
});
