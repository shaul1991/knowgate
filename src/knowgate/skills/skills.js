"use strict";

const byId = (id) => document.getElementById(id);
const scope = byId("scope");
const role = byId("role");
const project = byId("project");
const repo = byId("repo");
const matching = byId("matching");
const form = byId("skill-editor");
const roleForm = byId("role-editor");
const LIMIT = 10;
const scopeNames = {company: "회사", role: "전문영역", project: "프로젝트", repo: "저장소"};
let catalog;
let repositories = [];
let selectionGeneration = 0;
let listGeneration = 0;
let offset = 0;
let editing = null;

function status(message) {
  byId("status").textContent = message;
}

function errorMessage(error) {
  if (error.status === 401) {
    byId("library").hidden = true;
    byId("admin").hidden = true;
    byId("auth-required").hidden = false;
  }
  status(error.message);
}

async function request(path, data) {
  const response = await fetch("./skills/api/" + path, {
    method: data === undefined ? "GET" : "POST",
    headers: data === undefined ? {} : {"Content-Type": "application/json", "X-KnowGate-Browser": "1"},
    body: data === undefined ? undefined : JSON.stringify(data),
    credentials: "same-origin",
    cache: "no-store",
  });
  const body = await response.json();
  if (!response.ok) {
    const error = new Error(typeof body.detail === "string" ? body.detail : "요청을 처리하지 못했습니다.");
    error.status = response.status;
    throw error;
  }
  return body;
}

function options(select, entries, label) {
  const value = select.value;
  select.replaceChildren(...entries.map(([display, id]) => new Option(display, id)));
  if (entries.some(([, id]) => id === value)) select.value = value;
  if (!entries.length) select.add(new Option(label, ""));
  select.disabled = !entries.length;
}

async function loadCatalog() {
  catalog = await request("catalog");
  byId("admin").hidden = !catalog.admin;
  byId("role-admin").hidden = !catalog.admin;
  options(role, catalog.roles.map((item) => [item.name, item.role_id]), "전문영역을 먼저 추가하세요");
  options(project, catalog.projects.map((item) => [item.name, item.project_id]), "등록된 프로젝트가 없습니다");
  options(byId("role-edit-select"), [["새 전문영역", ""], ...catalog.roles.map((item) => [item.name, item.role_id])]);
  byId("library").hidden = false;
}

function currentTarget() {
  const ids = {company: "", role: role.value, project: project.value, repo: repo.value};
  return {scope: scope.value, scope_id: ids[scope.value]};
}

function resetEditor() {
  editing = null;
  form.reset();
  form.elements.skill_key.readOnly = false;
  byId("editor-title").textContent = "스킬 추가";
  byId("unpublish").hidden = true;
  byId("new-skill").hidden = true;
}

function edit(item) {
  editing = item;
  form.elements.skill_key.value = item.skill_key;
  form.elements.skill_key.readOnly = true;
  form.elements.title.value = item.title;
  form.elements.markdown.value = item.markdown;
  byId("editor-title").textContent = "스킬 수정";
  byId("unpublish").hidden = item.published_revision === null;
  byId("new-skill").hidden = false;
  form.elements.title.focus();
}

function skillCard(item, editable) {
  const card = document.createElement("article");
  card.className = "panel skill-card";
  const heading = document.createElement("h2");
  heading.textContent = item.title;
  const meta = document.createElement("p");
  meta.className = "muted";
  const state = item.published_revision === null ? "초안" :
    item.published_revision && item.published_revision !== item.revision ? "게시본 있음 · 수정 중" : "게시됨";
  const targetNames = {
    role: catalog.roles.find((entry) => entry.role_id === item.scope_id)?.name,
    project: catalog.projects.find((entry) => entry.project_id === item.scope_id)?.name,
    repo: repositories.find((entry) => entry.repo_id === item.scope_id)?.github_path,
  };
  const origin = item.scope ? (targetNames[item.scope] ?? scopeNames[item.scope]) + " · " : "";
  meta.textContent = origin + item.skill_key + " · 버전 " + item.revision + " · " + state;
  const content = document.createElement("pre");
  content.textContent = item.markdown;
  card.append(heading, meta, content);
  if (editable) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.textContent = "수정";
    button.setAttribute("aria-label", item.title + " 수정");
    button.addEventListener("click", () => edit(item));
    card.append(button);
  }
  return card;
}

async function loadSkills() {
  const generation = ++listGeneration;
  const target = currentTarget();
  if (target.scope !== "company" && !target.scope_id) {
    byId("skills-list").replaceChildren();
    byId("skills-pages").hidden = true;
    form.hidden = true;
    return;
  }
  const query = new URLSearchParams({offset: String(offset)});
  if (matching.checked && target.scope !== "company") {
    if (target.scope === "role") query.set("role_id", role.value);
    else query.set("project_id", project.value);
    if (target.scope === "repo") {
      query.set("github_repo", repositories.find((entry) => entry.repo_id === repo.value).github_path);
    }
  } else {
    query.set("scope", target.scope);
    query.set("scope_id", target.scope_id);
  }
  const result = await request((matching.checked && target.scope !== "company" ? "matching?" : "items?") + query);
  if (generation !== listGeneration) return;
  form.hidden = !result.editable;
  const list = byId("skills-list");
  list.replaceChildren(...result.skills.map((item) => skillCard(item, result.editable)));
  if (!result.skills.length) list.textContent = "이 범위에 표시할 스킬이 없습니다.";
  byId("prev").disabled = offset === 0;
  byId("next").disabled = !result.has_more;
  byId("skills-pages").hidden = offset === 0 && !result.has_more;
}

function updateRepoRoles() {
  const selected = repositories.find((entry) => entry.repo_id === repo.value);
  byId("repo-roles").hidden = !catalog.admin || scope.value !== "repo" || !selected;
  byId("repo-role-list").replaceChildren(...catalog.roles.map((item) => {
    const box = document.createElement("input");
    box.type = "checkbox";
    box.name = "role";
    box.value = item.role_id;
    box.checked = selected?.skill_role_ids.includes(item.role_id) ?? false;
    const label = document.createElement("label");
    label.append(box, " " + item.name);
    return label;
  }));
}

async function changeTarget() {
  const generation = ++selectionGeneration;
  listGeneration++;
  offset = 0;
  resetEditor();
  form.hidden = true;
  byId("skills-list").replaceChildren();
  byId("skills-pages").hidden = true;
  byId("role-context").hidden = scope.value !== "role";
  byId("project-context").hidden = !["project", "repo"].includes(scope.value);
  byId("repo-context").hidden = scope.value !== "repo";
  byId("match-control").hidden = scope.value === "company";
  byId("repo-roles").hidden = true;
  if (scope.value === "repo") {
    const result = project.value
      ? await request("repositories?" + new URLSearchParams({project_id: project.value}))
      : {repositories: []};
    if (generation !== selectionGeneration) return;
    repositories = result.repositories;
    options(repo, repositories.map((item) => [item.github_path + " · " + item.purpose, item.repo_id]),
      "등록된 저장소가 없습니다");
  }
  updateRepoRoles();
  await loadSkills();
}

for (const id of ["scope", "role", "project", "repo", "matching"]) {
  byId(id).addEventListener("change", () => {
    status("");
    changeTarget().catch(errorMessage);
  });
}

for (const [id, step] of [["prev", -LIMIT], ["next", LIMIT]]) {
  byId(id).addEventListener("click", () => {
    offset = Math.max(0, offset + step);
    resetEditor();
    loadSkills().catch(errorMessage);
  });
}

function bindSave(editor, save) {
  editor.addEventListener("submit", async (event) => {
    event.preventDefault();
    const buttons = [...editor.querySelectorAll("button")];
    buttons.forEach((button) => { button.disabled = true; });
    status("");
    try {
      await save(new FormData(editor), event.submitter);
    } catch (error) {
      errorMessage(error);
    } finally {
      buttons.forEach((button) => { button.disabled = false; });
    }
  });
}

byId("new-skill").addEventListener("click", resetEditor);
bindSave(form, async (data, button) => {
  const generation = selectionGeneration;
  await request("items", {
    ...currentTarget(), ...Object.fromEntries(data), revision: editing?.revision ?? 0,
    action: button?.value ?? "draft",
  });
  if (generation !== selectionGeneration) return;
  resetEditor();
  await loadSkills();
  status(button?.value === "publish" ? "스킬을 게시했습니다." : "스킬을 저장했습니다.");
});

byId("role-edit-select").addEventListener("change", (event) => {
  const item = catalog.roles.find((entry) => entry.role_id === event.target.value);
  roleForm.elements.role_id.value = item?.role_id ?? "";
  roleForm.elements.role_id.readOnly = !!item;
  roleForm.elements.name.value = item?.name ?? "";
  roleForm.elements.editors.value = (item?.editor_emails ?? []).join("\n");
});

bindSave(roleForm, async (data) => {
  await request("roles", {
    role_id: data.get("role_id"), name: data.get("name"),
    editor_emails: data.get("editors").split(/\n/).map((email) => email.trim()).filter(Boolean),
  });
  await loadCatalog();
  byId("role-edit-select").value = data.get("role_id");
  byId("role-edit-select").dispatchEvent(new Event("change"));
  await changeTarget();
  status("전문영역과 편집자를 저장했습니다.");
});

bindSave(byId("repo-roles"), async (data) => {
  await request("repository-roles", {repo_id: repo.value, role_ids: data.getAll("role")});
  await changeTarget();
  status("저장소 전문영역을 저장했습니다.");
});

loadCatalog().then(changeTarget).catch(errorMessage);
