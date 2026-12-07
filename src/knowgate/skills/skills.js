"use strict";

const byId = (id) => document.getElementById(id);
const view = document.body.dataset.view;
const root = new URL(document.body.dataset.skills, location.href);
const params = new URLSearchParams(location.search);
const listKeys = ["scope", "role_id", "project_id", "repo_id", "matching", "page"];
const scopeNames = {company: "회사 공통", role: "전문영역", project: "프로젝트", repo: "저장소"};
const notices = {draft: "초안을 저장했습니다.", publish: "스킬을 게시했습니다.", unpublish: "게시를 해제했습니다.", deleted: "스킬을 삭제했습니다."};
const limit = 10;
let catalog;
let repositories = [];
let filters;
let listRequest;
let editingRole = "";

function url(path = "", query = {}) {
  const target = new URL(root);
  target.pathname += path;
  target.search = new URLSearchParams(query);
  return target;
}

function listParams(values) {
  return new URLSearchParams(listKeys.filter((key) => values.has(key)).map((key) => [key, values.get(key)]));
}

function itemUrl(path, item, from, {published = false, notice} = {}) {
  const query = new URLSearchParams(item);
  if (from.size) query.set("from", from.toString());
  if (published) query.set("published", "1");
  if (notice) query.set("notice", notice);
  return url(path, query);
}

function status(message = "", error = false) {
  const element = byId("status");
  element.textContent = message;
  element.toggleAttribute("data-error", error);
}

function showError(error) {
  if (error.name === "AbortError") return;
  if (error.status === 401) {
    for (const id of ["library", "detail", "editor", "create", "admin"]) byId(id).hidden = true;
    byId("auth-required").hidden = false;
  }
  status(error.message, true);
}

async function request(path, {data, signal} = {}) {
  let response;
  try {
    const [endpoint, query] = path.split("?", 2);
    response = await fetch(url("/api/" + endpoint, query), {
      method: data === undefined ? "GET" : "POST",
      headers: data === undefined ? {} : {"Content-Type": "application/json", "X-KnowGate-Browser": "1"},
      body: data === undefined ? undefined : JSON.stringify(data),
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new Error("연결이 끊겼습니다. 잠시 후 다시 시도하세요.");
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(typeof body.detail === "string" ? body.detail : "요청을 처리하지 못했습니다.");
    error.status = response.status;
    throw error;
  }
  return body;
}

function queryPath(path, values) {
  return path + "?" + new URLSearchParams(values);
}

function options(select, entries, value, empty) {
  select.replaceChildren(...entries.map(([id, label]) => new Option(label, id)));
  if (!entries.length) select.add(new Option(empty, ""));
  else if (entries.some(([id]) => id === value)) select.value = value;
  select.disabled = !entries.length;
}

function choiceButtons(id, entries, select) {
  byId(id).replaceChildren(...entries.map(([value, label]) => {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.value = value;
    button.textContent = label;
    button.addEventListener("click", () => select(value));
    return button;
  }));
}

function selectChoice(id, value) {
  for (const button of byId(id).querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.value === value));
  }
}

function scopeTarget() {
  const scope = filters.get("scope");
  const ids = {company: "", role: "role_id", project: "project_id", repo: "repo_id"};
  return {scope, scope_id: filters.get(ids[scope]) || ""};
}

function chooseFilter(key, value) {
  if (filters.get(key) === value) return;
  if (value) filters.set(key, value); else filters.delete(key);
  filters.delete("page");
  if (key === "project_id") filters.delete("repo_id");
  refreshList({historyMode: "push"});
}

function skillState(item) {
  const badge = document.createElement("span");
  badge.className = "skill-state";
  badge.dataset.state = !item.published_revision ? "draft" : item.published_revision !== item.revision ? "changes" : "published";
  badge.textContent = {draft: "초안", changes: "미게시 변경", published: "게시됨"}[badge.dataset.state];
  return badge;
}

function scopeLabel(item) {
  if (item.scope === "role") return catalog.roles.find((role) => role.role_id === item.scope_id)?.name ?? item.scope_id;
  if (item.scope === "project") return catalog.projects.find((project) => project.project_id === item.scope_id)?.name ?? item.scope_id;
  if (item.scope === "repo") return repositories.find((repo) => repo.repo_id === item.scope_id)?.github_path ?? "저장소";
  return scopeNames.company;
}

function skillRow(item, target, matching) {
  const identity = matching ? {scope: item.scope, scope_id: item.scope_id} : target;
  const row = document.createElement("li");
  const link = document.createElement("a");
  link.href = itemUrl("/detail", {...identity, skill_key: item.skill_key}, filters, {published: matching});
  const label = document.createElement("span");
  label.className = "skill-label";
  const title = document.createElement("strong");
  title.textContent = item.title;
  const meta = document.createElement("span");
  meta.className = "muted";
  meta.textContent = [matching ? scopeLabel(item) : "", item.skill_key, "버전 " + item.revision].filter(Boolean).join(" · ");
  label.append(title, meta);
  const end = document.createElement("span");
  end.className = "skill-row-end";
  const chevron = document.createElement("span");
  chevron.textContent = "›";
  chevron.className = "skill-chevron";
  chevron.setAttribute("aria-hidden", "true");
  end.append(skillState(matching ? {...item, published_revision: item.revision} : item), chevron);
  link.append(label, end);
  row.append(link);
  return row;
}

function updateRepoRoles(selected) {
  byId("repo-management").hidden = !catalog.admin || !selected;
  byId("repo-management").open = false;
  byId("repo-role-list").replaceChildren(...catalog.roles.map((item) => {
    const box = document.createElement("input");
    box.type = "checkbox";
    box.name = "role";
    box.value = item.role_id;
    box.checked = selected?.skill_role_ids.includes(item.role_id) ?? false;
    const label = document.createElement("label");
    label.className = "checkbox-label";
    label.append(box, item.name);
    return label;
  }));
}

async function refreshList({historyMode = "replace", focusResults = false, message = ""} = {}) {
  listRequest?.abort();
  const controller = new AbortController();
  listRequest = controller;
  const {signal} = controller;
  const scope = Object.hasOwn(scopeNames, filters.get("scope")) ? filters.get("scope") : "company";
  const useProject = ["project", "repo"].includes(scope);
  const useRole = scope === "role";
  const useRepo = scope === "repo";
  const matching = scope !== "company" && filters.get("matching") === "1";
  const page = Math.min(214748365, Math.max(1, Number.parseInt(filters.get("page"), 10) || 1));
  filters.set("scope", scope);
  if (page === 1) filters.delete("page"); else filters.set("page", String(page));
  if (useRole && !catalog.roles.some((item) => item.role_id === filters.get("role_id"))) {
    if (catalog.roles.length) filters.set("role_id", catalog.roles[0].role_id);
    else filters.delete("role_id");
  }

  selectChoice("scope", scope);
  selectChoice("role", filters.get("role_id"));
  byId("role-context").hidden = !useRole;
  byId("project-context").hidden = !useProject;
  byId("repo-context").hidden = !useRepo;
  byId("match-control").hidden = scope === "company";
  byId("matching").checked = matching;
  options(byId("project"), catalog.projects.map((item) => [item.project_id, item.name]),
    filters.get("project_id"), "등록된 프로젝트가 없습니다");
  if (useProject && byId("project").value) filters.set("project_id", byId("project").value);
  byId("repo-management").hidden = true;
  const syncUrl = (mode) => {
    const next = url("", filters);
    if (location.href !== next.href) history[mode + "State"](null, "", next);
  };
  syncUrl(historyMode);

  const list = byId("skills-list");
  list.setAttribute("aria-busy", "true");
  list.replaceChildren();
  byId("list-empty").hidden = true;
  byId("skills-pages").hidden = true;
  byId("create").hidden = true;
  byId("result-status").textContent = "불러오는 중…";
  status(message);

  try {
    if (useRepo) {
      options(byId("repo"), [], "", "불러오는 중…");
      const projectId = byId("project").value;
      const result = projectId
        ? await request(queryPath("repositories", {project_id: projectId}), {signal})
        : {repositories: []};
      if (signal.aborted) return;
      repositories = result.repositories;
      options(byId("repo"), repositories.map((item) => [item.repo_id, item.github_path]),
        filters.get("repo_id"), "등록된 저장소가 없습니다");
      if (byId("repo").value) filters.set("repo_id", byId("repo").value);
      else filters.delete("repo_id");
      syncUrl("replace");
      updateRepoRoles(repositories.find((item) => item.repo_id === byId("repo").value));
    }

    const target = scopeTarget();
    const offset = (page - 1) * limit;
    let result = {skills: [], editable: false, has_more: false};
    if (scope === "company" || target.scope_id) {
      const query = {offset, summary: true};
      if (matching) {
        if (useRole) query.role_id = target.scope_id;
        else query.project_id = byId("project").value;
        if (useRepo) query.github_repo = repositories.find((item) => item.repo_id === target.scope_id).github_path;
      } else Object.assign(query, target);
      result = await request(queryPath(matching ? "matching" : "items", query), {signal});
    }
    if (signal.aborted) return;
    if (!result.skills.length && page > 1) {
      filters.set("page", String(page - 1));
      if (page > 2) filters.delete("page");
      return refreshList({focusResults, message});
    }
    const empty = byId("list-empty");
    list.replaceChildren(...result.skills.map((item) => skillRow(item, target, matching)));
    empty.hidden = !!result.skills.length;
    empty.textContent = matching ? "함께 적용되는 게시 스킬이 없습니다." : "이 범위에 표시할 스킬이 없습니다.";
    const range = result.skills.length === 1 ? String(offset + 1) : `${offset + 1}–${offset + result.skills.length}`;
    byId("result-status").textContent = result.skills.length ? `${range}개 표시` : "";
    byId("prev").disabled = page === 1;
    byId("next").disabled = !result.has_more;
    byId("page-number").textContent = `${page} 페이지`;
    byId("skills-pages").hidden = page === 1 && !result.has_more;
    byId("create").href = itemUrl("/new", target, filters);
    byId("create").hidden = !result.editable;
    if (focusResults) byId("results-title").focus();
  } catch (error) {
    if (!signal.aborted) {
      byId("result-status").textContent = "";
      showError(error);
    }
  } finally {
    if (!signal.aborted) list.setAttribute("aria-busy", "false");
  }
}

function bindSave(form, save) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const buttons = [...form.querySelectorAll("button")];
    const data = new FormData(form);
    buttons.forEach((button) => { button.disabled = true; });
    status("저장하는 중…");
    try {
      await save(data, event.submitter);
    } catch (error) {
      showError(error);
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
  });
}

function initRoleManagement(value = "") {
  const form = byId("role-editor");
  const entries = catalog.roles.map((item) => [item.role_id, item.name]);
  choiceButtons("role-edit-choices", [["", "+ 새 전문영역"], ...entries], editRole);
  editRole(value);
  function editRole(id) {
    editingRole = id;
    const item = catalog.roles.find((entry) => entry.role_id === id);
    selectChoice("role-edit-choices", id);
    form.elements.role_id.value = item?.role_id ?? "";
    form.elements.role_id.readOnly = !!item;
    form.elements.name.value = item?.name ?? "";
    form.elements.editors.value = (item?.editor_emails ?? []).join("\n");
  }
}

function initRoleButtons() {
  choiceButtons("role", catalog.roles.map((item) => [item.role_id, item.name]), (value) => chooseFilter("role_id", value));
  byId("no-roles").hidden = !!catalog.roles.length;
}

async function initList(message) {
  filters = listParams(params);
  byId("library").hidden = false;
  byId("role-admin").hidden = !catalog.admin;
  initRoleButtons();
  initRoleManagement();

  for (const button of byId("scope").querySelectorAll("button")) {
    button.addEventListener("click", () => chooseFilter("scope", button.dataset.value));
  }
  byId("project").addEventListener("change", (event) => chooseFilter("project_id", event.target.value));
  byId("repo").addEventListener("change", (event) => chooseFilter("repo_id", event.target.value));
  byId("matching").addEventListener("change", (event) => chooseFilter("matching", event.target.checked ? "1" : ""));
  for (const [id, step] of [["prev", -1], ["next", 1]]) {
    byId(id).addEventListener("click", () => {
      filters.set("page", String((Number(filters.get("page")) || 1) + step));
      refreshList({historyMode: "push", focusResults: true});
    });
  }
  addEventListener("popstate", () => {
    filters = listParams(new URLSearchParams(location.search));
    refreshList();
  });
  bindSave(byId("role-editor"), async (data) => {
    const roleId = data.get("role_id");
    await request("roles", {data: {
      role_id: roleId, name: data.get("name"),
      editor_emails: data.get("editors").split(/\n/).map((email) => email.trim()).filter(Boolean),
    }});
    catalog = await request("catalog");
    initRoleButtons();
    initRoleManagement(editingRole === roleId || !editingRole ? roleId : editingRole);
    await refreshList({message: "전문영역과 편집자를 저장했습니다."});
  });
  bindSave(byId("repo-roles"), async (data) => {
    await request("repository-roles", {data: {repo_id: byId("repo").value, role_ids: data.getAll("role")}});
    await refreshList({message: "저장소 전문영역을 저장했습니다."});
  });
  await refreshList({message});
}

function identity() {
  const scope = params.get("scope");
  const id = {scope, scope_id: params.get("scope_id") || ""};
  if (!Object.hasOwn(scopeNames, scope)) throw new Error("스킬 목록에서 범위를 선택하세요.");
  if (view !== "create") {
    id.skill_key = params.get("skill_key");
    if (!id.skill_key) throw new Error("스킬 목록에서 스킬을 선택하세요.");
  }
  return id;
}

function confirmAction(title, message, label, danger = false) {
  const dialog = byId("confirm");
  byId("confirm-title").textContent = title;
  byId("confirm-message").textContent = message;
  byId("confirm-action").textContent = label;
  byId("confirm-action").classList.toggle("danger", danger);
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), {once: true}));
}

async function initDetail(item, back, message) {
  const published = params.get("published") === "1";
  const data = await request(queryPath("items/detail", {...item, published}));
  const skill = data.skill;
  byId("page-title").textContent = skill.title;
  document.title = "KnowGate · " + skill.title;
  byId("detail-meta").append(skillState(skill), document.createTextNode(
    [data.scope_name, skill.skill_key, "버전 " + skill.revision].join(" · ")
  ));
  // HTML is generated by the server's Markdown renderer with raw HTML disabled.
  byId("markdown-view").innerHTML = skill.rendered;
  byId("markdown-source").textContent = skill.markdown;
  byId("detail").hidden = false;
  status(message);

  if (!data.editable) return;
  const switchView = byId("version-link");
  if (published || (skill.published_revision && skill.revision !== skill.published_revision)) {
    switchView.textContent = published ? "편집본 보기" : "현재 게시본 보기";
    switchView.href = itemUrl("/detail", item, back, {published: !published});
    switchView.hidden = false;
  }
  if (published) return;
  byId("edit").href = itemUrl("/edit", item, back);
  byId("edit").hidden = false;
  byId("detail-actions").hidden = false;
  byId("unpublish").hidden = !skill.published_revision;
  for (const action of ["unpublish", "delete"]) {
    byId(action).addEventListener("click", async () => {
      const deleting = action === "delete";
      const label = deleting ? "스킬 삭제" : "게시 해제";
      const prompt = deleting
        ? `‘${skill.title}’을 삭제하면 목록과 게시본에서 사라지며 같은 ID는 다시 사용할 수 없습니다.`
        : `‘${skill.title}’의 게시본을 숨깁니다. 편집본은 초안으로 남습니다.`;
      if (!(await confirmAction(label, prompt, label, deleting))) return;
      byId("unpublish").disabled = byId("delete").disabled = true;
      status("처리하는 중…");
      try {
        if (deleting) {
          await request("items/delete", {data: {...item, revision: skill.revision}});
          const returnUrl = url("", back);
          returnUrl.searchParams.set("notice", "deleted");
          location.assign(returnUrl);
        } else {
          await request("items", {data: {
            ...item, revision: skill.revision, title: skill.title, markdown: skill.markdown, action,
          }});
          location.replace(itemUrl("/detail", item, back, {notice: action}));
        }
      } catch (error) {
        showError(error);
        byId("unpublish").disabled = byId("delete").disabled = false;
      }
    });
  }
}

async function initEditor(item, back) {
  const updating = view === "edit";
  const data = await request(queryPath(updating ? "items/detail" : "items", updating ? item : {...item, summary: true}));
  if (!data.editable) throw new Error("이 범위의 스킬 편집 권한이 필요합니다.");
  const form = byId("skill-editor");
  const skill = data.skill;
  byId("page-summary").textContent = [scopeNames[item.scope], item.scope === "company" ? "" : data.scope_name].filter(Boolean).join(" · ");
  byId("page-summary").hidden = false;
  if (updating) {
    form.elements.skill_key.value = skill.skill_key;
    form.elements.skill_key.readOnly = true;
    byId("skill-key-hint").textContent = "저장된 스킬의 ID는 고정됩니다.";
    form.elements.title.value = skill.title;
    form.elements.markdown.value = skill.markdown;
  }
  byId("editor").hidden = false;
  byId("cancel").href = updating ? itemUrl("/detail", item, back) : url("", back);
  status("");

  const inputs = [...form.querySelectorAll("input, textarea")];
  const initial = inputs.map((input) => input.value);
  function protectDraft(event) {
    if (inputs.some((input, index) => input.value !== initial[index])) {
      event.preventDefault();
      event.returnValue = true;
    }
  }
  addEventListener("beforeunload", protectDraft);
  function updateCount() {
    byId("markdown-count").textContent = `${form.elements.markdown.value.length.toLocaleString("ko-KR")} / 8,000자`;
  }
  form.elements.markdown.addEventListener("input", updateCount);
  updateCount();

  bindSave(form, async (fields, button) => {
    const action = button?.value ?? "draft";
    const skillKey = fields.get("skill_key");
    await request("items", {data: {
      ...item, ...Object.fromEntries(fields), revision: skill?.revision ?? 0, action,
    }});
    removeEventListener("beforeunload", protectDraft);
    location.replace(itemUrl("/detail", {...item, skill_key: skillKey}, back, {notice: action}));
  });
}

async function init() {
  const back = listParams(new URLSearchParams(params.get("from") || ""));
  byId("back").href = url("", back);
  byId("back").hidden = view === "list";
  catalog = await request("catalog");
  byId("admin").hidden = !catalog.admin;

  const message = Object.hasOwn(notices, params.get("notice")) ? notices[params.get("notice")] : "";
  if (params.has("notice")) {
    const cleanUrl = new URL(location.href);
    cleanUrl.searchParams.delete("notice");
    history.replaceState(null, "", cleanUrl);
  }
  if (view === "list") return initList(message);
  const item = identity();
  if (!back.size) {
    const filter = new URLSearchParams({scope: item.scope});
    if (item.scope === "role") filter.set("role_id", item.scope_id);
    if (item.scope === "project") filter.set("project_id", item.scope_id);
    for (const [key, value] of filter) back.set(key, value);
    byId("back").href = url("", back);
  }
  if (view === "detail") return initDetail(item, back, message);
  return initEditor(item, back);
}

init().catch(showError);
