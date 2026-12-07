"use strict";

const byId = (id) => document.getElementById(id);
const labels = {pass: "통과", fail: "실패", needs_review: "판단 보류"};
const verdicts = new Set(Object.keys(labels));
const pageSize = 25;
const timestamp = new Intl.DateTimeFormat("ko-KR", {dateStyle: "medium", timeStyle: "short"});
let session = null;
let expiryTimer;
let email = "";
let offset = 0;
let activeEmail = "";
let draft = null;

const filters = new Set(["all", "reported", "pending"]);
const count = new Intl.NumberFormat("ko-KR");
const adminView = () => location.pathname.replace(/\/$/, "").endsWith("/admin");
const reviewFilter = () => {
  const candidate = new URLSearchParams(location.search).get("filter");
  return filters.has(candidate) ? candidate : "all";
};

function namePage() {
  const title = adminView() ? "관리자" : "질의 평가";
  byId("page-title").textContent = title;
  document.title = "KnowGate · " + title;
}

namePage();

class RequestError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function request(path, payload, authenticated = false, method = payload === undefined ? "GET" : "POST") {
  const headers = {"X-KnowGate-Browser": "1"};
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  if (authenticated && !session) throw new RequestError("이메일 인증이 필요합니다.", 401);
  const response = await fetch(path, {
    method,
    headers,
    body: payload === undefined ? undefined : JSON.stringify(payload),
    credentials: "same-origin",
    cache: "no-store",
  });
  if (!response.ok) {
    let message = "요청을 처리하지 못했습니다. 다시 시도하세요.";
    if (response.status === 409 || response.status === 422) {
      const error = await response.json().catch(() => ({}));
      if (typeof error.detail === "string") message = error.detail;
    }
    throw new RequestError(message, response.status);
  }
  return response.json();
}

function signOut(message = "", preserveDraft = false) {
  if (!preserveDraft) draft = null;
  activeEmail = "";
  session = null;
  clearTimeout(expiryTimer);
  email = "";
  offset = 0;
  byId("email").value = "";
  byId("code").value = "";
  byId("verify").hidden = true;
  byId("traces").replaceChildren();
  byId("queue").hidden = true;
  byId("admin-dashboard").hidden = true;
  clearProjectCatalog();
  byId("workspace-rows").replaceChildren();
  for (const id of ["metric-recent", "metric-reports", "metric-reviewed", "metric-indexed"]) {
    byId(id).textContent = "—";
  }
  byId("admin-link").hidden = true;
  byId("evaluate-link").hidden = !adminView();
  byId("logout").hidden = true;
  byId("login").hidden = false;
  byId("message").textContent = message;
}

function showError(error, destination = byId("message")) {
  if (error.status === 401) signOut("인증이 만료됐습니다. 다시 인증해 주세요.", true);
  else if (error.status === 403) signOut("관리자 권한이 필요합니다.");
  else if (error.status === 429) destination.textContent = "인증 요청이 많습니다. 잠시 후 다시 시도하세요.";
  else if (error.status === 400) destination.textContent = "입력한 인증 코드를 확인하세요.";
  else destination.textContent = error.message;
}

function bindForm(id, handler) {
  byId(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button");
    button.disabled = true;
    try {
      await handler();
    } catch (error) {
      showError(error);
    } finally {
      button.disabled = false;
    }
  });
}

bindForm("send", async () => {
  email = byId("email").value.trim();
  await request("./auth/login/request", {email});
  byId("verify").hidden = false;
  byId("message").textContent = "등록 가능한 이메일이면 인증 코드가 발송됩니다.";
  byId("code").focus();
});

bindForm("verify", async () => {
  const result = await request("./auth/login/verify", {
    email, code: byId("code").value, purpose: "manage", browser: true,
  });
  useSession(result);
  if (draft && draft.email !== activeEmail) draft = null;
  byId("code").value = "";
  offset = 0;
  await load();
});

function renderOverview(result) {
  const values = {
    "metric-recent": result.recent_queries,
    "metric-reports": result.reported_queries,
    "metric-reviewed": result.reviewed_by_you,
    "metric-indexed": result.active_documents,
  };
  for (const [id, value] of Object.entries(values)) byId(id).textContent = count.format(value);
  const rows = result.workspaces.map((workspace) => {
    const row = document.createElement("tr");
    const date = workspace.last_document_update ? timestamp.format(new Date(workspace.last_document_update)) : "—";
    for (const value of [workspace.workspace_id, count.format(workspace.active_documents),
        count.format(workspace.flagged_documents), date]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    return row;
  });
  byId("workspace-rows").replaceChildren(...rows);
  byId("workspace-status").textContent = !rows.length ? "열람 가능한 색인 문서가 없습니다." :
    (result.workspace_count > rows.length ? count.format(result.workspace_count) + "곳 중 " + rows.length + "곳 표시" : "");
}

async function load() {
  const requestedOffset = offset;
  const requestedSession = session;
  const requestedURL = location.href;
  const isAdmin = adminView();
  const filter = reviewFilter();
  const path = isAdmin ? "./admin/overview" : "./evaluation/traces?" +
    new URLSearchParams({offset: String(requestedOffset), filter}).toString();
  const result = await request(path, undefined, true);
  if (session !== requestedSession || offset !== requestedOffset || location.href !== requestedURL) return;
  if (isAdmin) renderOverview(result);
  else {
    clearProjectCatalog();
    renderQueue(result, filter);
  }
  byId("login").hidden = true;
  byId("logout").hidden = false;
  byId("admin-dashboard").hidden = !isAdmin;
  byId("queue").hidden = isAdmin;
  byId("admin-link").hidden = isAdmin || !result.admin;
  byId("evaluate-link").hidden = !isAdmin;
  byId("message").textContent = "";
  if (isAdmin) {
    byId("project-management").hidden = false;
    await Promise.all([loadProjects().catch(projectError), loadMembers().catch(memberError)]);
  }
}

function renderQueue(result, filter) {
  byId("scope").textContent = result.admin ? "회사 전체 질의" : "내 질의";
  byId("trace-filter").value = filter;
  byId("traces").replaceChildren(...result.traces.map((trace) => renderTrace(trace, result.admin)));
  if (!result.traces.length) byId("traces").textContent = "이 범위에 표시할 질의가 없습니다.";
  byId("previous").disabled = offset === 0;
  byId("next").disabled = !result.has_more;
  byId("page-number").textContent = Math.floor(offset / pageSize) + 1 + "페이지";
}

function renderTrace(trace, admin) {
  const node = byId("trace-template").content.cloneNode(true);
  const field = (selector) => node.querySelector(selector);
  const title = field(".trace-title");
  const meta = field(".trace-meta");
  const summary = trace.query_text.replace(/\s+/g, " ").trim();
  title.textContent = summary.length > 110 ? summary.slice(0, 110) + "…" : summary || "(빈 질문)";
  const renderMeta = (verdict) => {
    const items = [trace.workspace_id, timestamp.format(new Date(trace.created_at))];
    if (admin) items.unshift(trace.user_id);
    items.push(labels[verdict] || "미평가");
    meta.textContent = items.join(" · ");
  };
  renderMeta(trace.verdict);
  field(".question").textContent = trace.query_text;
  field(".answer").textContent = trace.mcp_answer ?? "보관된 MCP 답변이 없거나 현재 열람 권한이 없습니다.";
  const sources = (trace.mcp_citations || []).map((citation) => citation.title).filter(Boolean);
  field(".citation").textContent = sources.length ? "인용 · " + sources.join(", ") : "저장된 인용 없음";
  field(".feedback").textContent = [
    trace.abstained ? "답변 유보" : "",
    trace.feedback === "down" ? "오답 신고" + (trace.feedback_reason ? " · " + trace.feedback_reason : "") : "",
  ].filter(Boolean).join(" / ");
  const form = field(".review-form");
  if (verdicts.has(trace.verdict)) form.elements.verdict.value = trace.verdict;
  form.elements.issue.value = trace.issue || "";
  form.elements.note.value = trace.note || "";
  const status = field(".save-message");
  if (draft && draft.traceId === trace.trace_id && draft.email === activeEmail) {
    form.elements.verdict.value = draft.data.verdict;
    form.elements.issue.value = draft.data.issue;
    form.elements.note.value = draft.data.note;
    field("details").open = true;
    status.textContent = "저장하지 못한 판정을 복원했습니다.";
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    const data = Object.fromEntries(new FormData(form));
    const attempt = {traceId: trace.trace_id, email: activeEmail, data};
    try {
      await request("./evaluation/traces/" + encodeURIComponent(trace.trace_id), data, true);
      if (draft && draft.traceId === trace.trace_id && draft.email === attempt.email) draft = null;
      renderMeta(data.verdict);
      status.textContent = "판정을 저장했습니다.";
    } catch (error) {
      if (error.status === 401 && attempt.email === activeEmail) draft = attempt;
      showError(error, status);
    } finally {
      button.disabled = false;
    }
  });
  return node;
}

for (const [id, delta] of [["refresh", 0], ["previous", -pageSize], ["next", pageSize]]) {
  byId(id).addEventListener("click", async () => {
    const previousOffset = offset;
    offset = delta === 0 ? 0 : Math.max(0, offset + delta);
    try {
      await load();
    } catch (error) {
      offset = previousOffset;
      showError(error);
    }
  });
}
function changeView() {
  namePage();
  offset = 0;
  byId("queue").hidden = true;
  byId("admin-dashboard").hidden = true;
  clearProjectCatalog();
  if (session) load().catch(showError);
  else byId("evaluate-link").hidden = !adminView();
}

for (const link of document.querySelectorAll(".navigation")) {
  link.addEventListener("click", (event) => {
    if (!session || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    history.pushState(null, "", link.href);
    changeView();
  });
}
window.addEventListener("popstate", changeView);
byId("trace-filter").addEventListener("change", (event) => {
  const url = new URL(location.href);
  url.searchParams.set("filter", event.target.value);
  history.replaceState(null, "", url);
  changeView();
});
byId("refresh-admin").addEventListener("click", () => load().catch(showError));
function useSession(result) {
  session = {};
  activeEmail = result.email;
  clearTimeout(expiryTimer);
  expiryTimer = setTimeout(() => signOut("18시간이 지나 다시 이메일 인증이 필요합니다."), result.session_remaining_ms);
}

byId("logout").addEventListener("click", async () => {
  const button = byId("logout");
  button.disabled = true;
  try {
    await request("./auth/browser/logout", {});
    signOut("로그아웃했습니다.");
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
});

window.addEventListener("DOMContentLoaded", async () => {
  try {
    const result = await request("./auth/browser/session");
    if (!result.authenticated || session) return;
    useSession(result);
    await load();
  } catch (error) {
    showError(error);
  }
});
if (adminView()) byId("evaluate-link").hidden = false;
