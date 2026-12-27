import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ComponentProps } from "react";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DesktopShell } from "../components/DesktopShell";
import { MobileShell } from "../components/MobileShell";
import type { ViewportMode } from "../hooks/useViewportMode";
import { ClientsTab } from "../tabs/ClientsTab";
import type { ExecutionStatusResponse, StatusApiResponse } from "../types/status";

// The answers of the status API, rendered in the Clients tab. An ordinary run uses the fixtures below. With
// KG_REQUIRE_CYCLE_DTO=1 the same tests use the files that tests/test_execution_4f.py wrote to KG_CYCLE_DTO_DIR,
// and any doubt about those files fails the run: there is no way back to the fixtures.

// This project has no Node types.
const fs = await vi.importActual<{
  mkdtempSync: (prefix: string) => string;
  readdirSync: (dir: string) => string[];
  readFileSync: (path: string, encoding: "utf8") => string;
  rmSync: (path: string, options: { recursive: boolean; force: boolean }) => void;
  writeFileSync: (path: string, text: string) => void;
}>("node:fs");
const { tmpdir } = await vi.importActual<{ tmpdir: () => string }>("node:os");
const { execFileSync } = await vi.importActual<{
  execFileSync: (file: string, args: string[], options: { encoding: "utf8" }) => string;
}>("node:child_process");
const { env } = await vi.importActual<{ env: Record<string, string | undefined> }>("node:process");

const CASES = ["success", "held", "degraded"] as const;
type Case = (typeof CASES)[number];
type Answer = { http_status: 200; code: "counts"; dto: ExecutionStatusResponse } | { http_status: 503; code: "unavailable"; dto: null };
type Identity = { candidate_sha: string; run_id: string };

const counts = (nodes: Partial<ExecutionStatusResponse["nodes"]>, stops = 0, effects = 0): Answer => ({
  http_status: 200,
  code: "counts",
  dto: {
    version: 1,
    mode: "enforce",
    nodes: { pending: 0, running: 0, expired: 0, blocked: 0, done: 0, failed: 0, ...nodes },
    open_stops: stops,
    unconfirmed_effects: effects,
  },
});
const FIXTURES: Record<Case, Answer> = {
  success: counts({ done: 1 }),
  held: counts({ pending: 1, expired: 1, blocked: 1, done: 1, failed: 1 }, 1, 1),
  degraded: { http_status: 503, code: "unavailable", dto: null },
};

/** The commit under test and this run, found in the same way as the exporter does. */
function candidate(): Identity {
  const run = env.GITHUB_RUN_ID;
  return {
    candidate_sha: execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
    run_id: run ? `${run}-${env.GITHUB_RUN_ATTEMPT ?? "1"}` : "local",
  };
}

/** Reads all three files. Every key and value is compared, so an unknown field fails like a missing one. */
function readExported(dir: string | undefined, identity: Identity): Record<Case, Answer> {
  if (!dir) throw new Error("KG_CYCLE_DTO_DIR is not set");
  expect(fs.readdirSync(dir).sort()).toEqual(CASES.map((name) => `${name}.json`).sort());
  const read = (name: Case): Answer => {
    const raw: unknown = JSON.parse(fs.readFileSync(`${dir}/${name}.json`, "utf8"));
    expect(raw).toStrictEqual({ format: "knowgate.cycle-dto.v1", ...identity, case: name, ...FIXTURES[name] });
    const { http_status, code, dto } = raw as Answer;
    return { http_status, code, dto } as Answer; // what the API sent, not the fixture
  };
  return { success: read("success"), held: read("held"), degraded: read("degraded") };
}

const flag = env.KG_REQUIRE_CYCLE_DTO ?? "";
if (!["", "0", "1"].includes(flag)) throw new Error("KG_REQUIRE_CYCLE_DTO must be 0 or 1");
const ANSWERS = flag === "1" ? readExported(env.KG_CYCLE_DTO_DIR, candidate()) : FIXTURES;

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
    task_sessions: [{ task_key: "EXE-1", oversight: "hitl", active_lease: true }],
  },
} as unknown as StatusApiResponse;
const LAYOUTS: ViewportMode[] = ["desktop", "mobile"];
const TILES = ["대기", "실행 중", "선점 만료", "막힘", "완료", "실패", "중단된 작업", "미확인 외부 작업"];
const UNAVAILABLE = "실행 상태를 지금 확인할 수 없습니다.";
const REJECTED = "실행 상태를 볼 권한을 확인하지 못했습니다. 다시 로그인하세요.";

const reply = ({ http_status, dto }: Answer) =>
  new Response(JSON.stringify(dto ?? { detail: "Execution status temporarily unavailable" }), { status: http_status });
const values = ({ nodes, open_stops, unconfirmed_effects }: ExecutionStatusResponse) =>
  [nodes.pending, nodes.running, nodes.expired, nodes.blocked, nodes.done, nodes.failed, open_stops, unconfirmed_effects].map(String);
const section = () => screen.getByRole("region", { name: "작업 실행 현황" });
const shown = () =>
  within(section())
    .queryAllByRole("group")
    .map((tile) => tile.querySelector(".hud-value")?.textContent);
const refresh = () => userEvent.click(screen.getByRole("button", { name: "실행 현황 새로고침" }));
const root = document.documentElement;

let answer: (signal: AbortSignal) => Promise<Response>;
let strayed: string[];
let asked: number;

beforeEach(() => {
  root.dataset.execution = "on";
  strayed = [];
  asked = 0;
  answer = async () => reply(ANSWERS.success);
  vi.stubGlobal("fetch", async (url: unknown, init?: RequestInit) => {
    if (url !== "/status/api/execution" || (init?.method ?? "GET") !== "GET") {
      strayed.push(String(url));
      throw new Error("unexpected request");
    }
    asked += 1;
    return answer(init?.signal as AbortSignal);
  });
  for (const name of ["XMLHttpRequest", "WebSocket", "EventSource"]) {
    vi.stubGlobal(
      name,
      class {
        constructor() {
          strayed.push(name);
          throw new Error("unexpected connection");
        }
      },
    );
  }
});
afterEach(() => {
  cleanup();
  delete root.dataset.execution;
  delete root.dataset.inbox;
  vi.unstubAllGlobals();
  expect(strayed).toEqual([]);
});

describe.each(LAYOUTS)("execution answers in the %s Clients tab", (layout) => {
  const open = () => render(<ClientsTab status={STATUS} layout={layout} />);

  it("is loading until the first answer, then ready", async () => {
    let send: (response: Response) => void = () => undefined;
    answer = () => new Promise((resolve) => (send = resolve));
    open();
    expect(section()).toHaveAttribute("aria-busy", "true");
    expect(section()).toHaveTextContent("실행 현황을 불러오는 중입니다.");
    expect(shown()).toEqual([]);
    await act(async () => send(reply(ANSWERS.success)));
    await waitFor(() => expect(section()).toHaveAttribute("aria-busy", "false"));
    expect(section()).toHaveTextContent("정책 적용 중");
    expect(section()).not.toHaveTextContent("불러오는 중");
    expect(shown()).toEqual(values(ANSWERS.success.dto as ExecutionStatusResponse));
    expect(asked).toBe(1);
  });

  it("shows held work, with an expired lease apart from running work, and offers no decision", async () => {
    answer = async () => reply(ANSWERS.held);
    open();
    await screen.findByRole("group", { name: "막힘" });
    expect(within(section()).getAllByRole("group").map((tile) => tile.firstElementChild?.textContent)).toEqual(TILES);
    expect(shown()).toEqual(values(ANSWERS.held.dto as ExecutionStatusResponse));
    expect(screen.getByRole("group", { name: "선점 만료" })).toHaveTextContent(/1/);
    expect(screen.getByRole("group", { name: "실행 중" })).toHaveTextContent(/0/);
    expect(within(section()).getAllByRole("button")).toHaveLength(1); // refresh
    expect(within(section()).queryByRole("link")).toBeNull();
  });

  it("drops the old counts when the API is unavailable and shows them again later", async () => {
    open();
    await screen.findByRole("group", { name: "완료" });
    answer = async () => reply(ANSWERS.degraded);
    await refresh();
    expect(await screen.findByRole("status")).toHaveTextContent(UNAVAILABLE);
    expect(shown()).toEqual([]);
    expect(screen.getByText("EXE-1")).toBeVisible();
    answer = async () => reply(ANSWERS.held);
    await refresh();
    await screen.findByRole("group", { name: "막힘" });
    expect(screen.queryByRole("status")).toBeNull();
  });

  it.each([401, 403])("asks for a new login when the viewer is rejected with %i", async (status) => {
    answer = async () => new Response("{}", { status });
    open();
    expect(await screen.findByRole("status")).toHaveTextContent(REJECTED);
    expect(shown()).toEqual([]);
  });

  it("cancels a request that a newer refresh or leaving the tab replaces", async () => {
    const pending: Array<{ signal: AbortSignal; send: (response: Response) => void }> = [];
    answer = (signal) => new Promise((send) => pending.push({ signal, send }));
    const view = open();
    view.rerender(<ClientsTab status={{ ...STATUS }} layout={layout} />);
    expect(pending.map(({ signal }) => signal.aborted)).toEqual([true, false]);
    await act(async () => pending[1].send(reply(ANSWERS.held)));
    await screen.findByRole("group", { name: "막힘" });
    await act(async () => pending[0].send(reply(ANSWERS.success)));
    expect(shown()).toEqual(values(ANSWERS.held.dto as ExecutionStatusResponse));
    await refresh();
    view.unmount();
    expect(pending[2].signal.aborted).toBe(true);
  });

  it.each([true, false])("links to the owner's inbox only when the server has one: %s", async (configured) => {
    if (configured) root.dataset.inbox = "on";
    answer = async () => reply(ANSWERS.held);
    const props: ComponentProps<typeof DesktopShell> = {
      status: null,
      activeTab: "clients",
      navItems: [],
      loading: false,
      liveProbing: false,
      autoRefresh: { intervalSec: 0, setIntervalSec: vi.fn(), secondsLeft: 0, pausedByHidden: false, resetCountdown: vi.fn() },
      theme: { preference: "dark", resolved: "dark", setPreference: vi.fn(), cycleTheme: vi.fn() },
      onSelectTab: vi.fn(),
      onRefresh: vi.fn(),
      onLiveProbe: vi.fn(),
      onOpenShortcuts: vi.fn(),
      children: <ClientsTab status={STATUS} layout={layout} />,
    };
    render(layout === "desktop" ? <DesktopShell {...props} /> : <MobileShell {...props} />);
    await screen.findByRole("group", { name: "막힘" });
    if (layout === "mobile") await userEvent.click(screen.getByRole("button", { name: "제어 및 메뉴 열기" }));
    const links = screen.queryAllByRole("link", { name: /승인함/ });
    expect(links.map((link) => link.getAttribute("href"))).toEqual(configured ? ["/inbox/"] : []);
    expect(asked).toBe(1); // a waiting task never makes this page read the inbox
  });
});

describe("exported answers", () => {
  const identity: Identity = { candidate_sha: "a".repeat(40), run_id: "1-1" };
  const made: string[] = [];
  const file = (name: Case, changes: object = {}) =>
    JSON.stringify({ format: "knowgate.cycle-dto.v1", ...identity, case: name, ...FIXTURES[name], ...changes });
  function exported(changes: Record<string, string | null> = {}) {
    const dir = fs.mkdtempSync(`${tmpdir()}/cycle-dto-`);
    made.push(dir);
    const files = { ...Object.fromEntries(CASES.map((name) => [`${name}.json`, file(name)])), ...changes };
    for (const [name, text] of Object.entries(files)) if (text !== null) fs.writeFileSync(`${dir}/${name}`, text);
    return dir;
  }
  afterAll(() => made.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true })));

  it("are used as they are when they belong to this commit and run", () => {
    expect(readExported(exported(), identity)).toEqual(FIXTURES);
  });

  it.each<[string, Record<string, string | null>]>([
    ["a missing file", { "held.json": null }],
    ["an extra file", { "inbox.json": "{}" }],
    ["a file that is not JSON", { "held.json": "{" }],
    ["another commit", { "held.json": file("held", { candidate_sha: "b".repeat(40) }) }],
    ["another run", { "held.json": file("held", { run_id: "1-2" }) }],
    ["another case", { "held.json": file("success") }],
    ["an unknown field", { "held.json": file("held", { viewer: "x" }) }],
    ["an unknown count", { "success.json": file("success", { dto: { ...FIXTURES.success.dto, waits: 1 } }) }],
    ["a missing count", { "success.json": file("success", { dto: { ...FIXTURES.success.dto, open_stops: undefined } }) }],
    ["an answer where there was none", { "degraded.json": file("degraded", { dto: FIXTURES.success.dto }) }],
  ])("are refused with %s", (_name, changes) => {
    expect(() => readExported(exported(changes), identity)).toThrow();
  });

  it("are refused without a directory", () => {
    expect(() => readExported(undefined, identity)).toThrow("KG_CYCLE_DTO_DIR");
    expect(() => readExported(`${exported()}/absent`, identity)).toThrow();
  });
});
