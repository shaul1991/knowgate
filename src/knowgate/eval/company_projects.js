"use strict";

const catalog = {
  projects: [],
  projectOffset: 0,
  repositoryOffset: 0,
  managerOffset: 0,
  managerRequests: 0,
  selected: "",
  editing: "",
  requests: 0,
};

const catalogPath = "./admin/projects";
const catalogMessage = (message) => { byId("project-message").textContent = message; };
const selectedPath = () => catalogPath + "/" + encodeURIComponent(catalog.selected);

function projectError(error) {
  if (error.status === 401 || error.status === 403) {
    showError(error);
  } else if (error.status === 409) {
    catalogMessage("이미 등록된 프로젝트 ID 또는 저장소입니다.");
  } else if (error.status === 422) {
    catalogMessage(error.message);
  } else {
    catalogMessage(error.message);
  }
}

function resetRepositoryForm() {
  catalog.editing = "";
  byId("repository-form").reset();
  byId("repository-mode").textContent = "저장소 등록";
  byId("repository-save").textContent = "저장소 등록";
  byId("repository-cancel").hidden = true;
}

function clearProjectCatalog() {
  catalog.requests++;
  catalog.projects = [];
  catalog.projectOffset = 0;
  catalog.repositoryOffset = 0;
  catalog.managerOffset = 0;
  catalog.managerRequests++;
  catalog.selected = "";
  byId("project-management").hidden = true;
  byId("project-details").hidden = true;
  byId("project-create").reset();
  byId("project-select").replaceChildren();
  byId("repository-list").replaceChildren();
  byId("manager-list").replaceChildren();
  byId("manager-form").reset();
  resetEmployeeLookup();
  clearMembers();
  resetRepositoryForm();
  catalogMessage("");
}

async function loadProjects(preferred = catalog.selected) {
  const sequence = ++catalog.requests;
  const result = await request(catalogPath + "?offset=" + catalog.projectOffset, undefined, true);
  if (sequence !== catalog.requests || !adminView()) return;
  catalog.projects = result.projects;
  const select = byId("project-select");
  select.replaceChildren(...result.projects.map((project) =>
    new Option(project.name + " · " + project.repository_count + "개", project.project_id)));
  byId("project-empty").hidden = result.projects.length > 0;
  byId("project-prev").disabled = catalog.projectOffset === 0;
  byId("project-next").disabled = !result.has_more;
  byId("project-page").textContent = Math.floor(catalog.projectOffset / 25) + 1 + "페이지";

  const project = result.projects.find((item) => item.project_id === preferred) || result.projects[0];
  byId("project-details").hidden = !project;
  if (!project) {
    catalog.selected = "";
    return;
  }
  if (catalog.selected !== project.project_id) {
    catalog.repositoryOffset = 0;
    resetManagerList();
    resetRepositoryForm();
  }
  catalog.selected = project.project_id;
  select.value = project.project_id;
  byId("project-name").value = project.name;
  await Promise.all([loadRepositories(), loadManagers()]);
}

async function loadRepositories() {
  const sequence = ++catalog.requests;
  const result = await request(
    selectedPath() + "/repositories?offset=" + catalog.repositoryOffset, undefined, true,
  );
  if (sequence !== catalog.requests || !adminView()) return;
  const list = byId("repository-list");
  list.replaceChildren(...result.repositories.map(repositoryRow));
  if (!result.repositories.length) {
    const empty = document.createElement("li");
    empty.textContent = "등록된 저장소가 없습니다.";
    list.append(empty);
  }
  byId("repo-prev").disabled = catalog.repositoryOffset === 0;
  byId("repo-next").disabled = !result.has_more;
  byId("repo-page").textContent = Math.floor(catalog.repositoryOffset / 25) + 1 + "페이지";
}

function repositoryRow(repository) {
  const row = document.createElement("li");
  const summary = document.createElement("div");
  const link = document.createElement("a");
  const url = new URL(repository.github_url);
  link.href = url.href;
  link.textContent = url.pathname.slice(1);
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  const role = document.createElement("p");
  role.textContent = repository.role;
  summary.append(link, role);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary";
  button.textContent = "수정";
  button.setAttribute("aria-label", link.textContent + " 수정");
  button.addEventListener("click", () => {
    catalog.editing = repository.repository_id;
    const form = byId("repository-form");
    form.elements.github_url.value = repository.github_url;
    form.elements.role.value = repository.role;
    byId("repository-mode").textContent = "저장소 수정";
    byId("repository-save").textContent = "변경 저장";
    byId("repository-cancel").hidden = false;
    form.elements.github_url.focus();
  });
  row.append(summary, button);
  return row;
}

function bindCatalogForm(id, submit) {
  byId(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button:not([type=button])");
    const submittedSession = session;
    button.disabled = true;
    catalogMessage("");
    const data = Object.fromEntries(new FormData(form));
    try {
      const refresh = await submit(data);
      if (session === submittedSession && adminView()) await refresh();
    } catch (error) {
      if (session === submittedSession && adminView()) projectError(error);
    } finally {
      button.disabled = false;
    }
  });
}

bindCatalogForm("project-create", async (data) => {
  await request(catalogPath, data, true);
  return async () => {
    byId("project-create").reset();
    await loadProjects(data.project_id);
    catalogMessage("프로젝트를 등록했습니다.");
  };
});

bindCatalogForm("project-edit", async (data) => {
  const id = catalog.selected;
  await request(selectedPath(), data, true, "PATCH");
  return async () => {
    await loadProjects(catalog.selected === id ? id : catalog.selected);
    catalogMessage("프로젝트 이름을 저장했습니다.");
  };
});

bindCatalogForm("repository-form", async (data) => {
  const id = catalog.selected;
  const repository = catalog.editing;
  const base = selectedPath() + "/repositories";
  await request(repository ? base + "/" + encodeURIComponent(repository) : base,
    data, true, repository ? "PATCH" : "POST");
  return async () => {
    if (catalog.selected === id) resetRepositoryForm();
    await loadProjects();
    catalogMessage(repository ? "저장소를 수정했습니다." : "저장소를 등록했습니다.");
  };
});

byId("project-select").addEventListener("change", (event) => {
  const project = catalog.projects.find((item) => item.project_id === event.target.value);
  if (!project) return;
  catalog.selected = project.project_id;
  catalog.repositoryOffset = 0;
  byId("project-name").value = project.name;
  resetManagerList();
  resetRepositoryForm();
  catalogMessage("");
  Promise.all([loadRepositories(), loadManagers()]).catch(projectError);
});
byId("repository-cancel").addEventListener("click", resetRepositoryForm);

for (const [name, offsetKey, load] of [
  ["project", "projectOffset", loadProjects], ["repo", "repositoryOffset", loadRepositories],
]) {
  for (const [direction, step] of [["prev", -25], ["next", 25]]) {
    byId(name + "-" + direction).addEventListener("click", () => {
      catalog[offsetKey] = Math.max(0, catalog[offsetKey] + step);
      load().catch(projectError);
    });
  }
}


function resetManagerList() {
  catalog.managerOffset = 0;
  catalog.managerRequests++;
  byId("manager-list").replaceChildren();
  byId("manager-pages").hidden = true;
  byId("manager-form").reset();
}

async function loadManagers() {
  const sequence = ++catalog.managerRequests;
  const path = selectedPath() + "/managers";
  const result = await request(path + "?offset=" + catalog.managerOffset, undefined, true);
  if (sequence !== catalog.managerRequests || !adminView()) return;
  if (!result.managers.length && catalog.managerOffset > 0) {
    catalog.managerOffset -= 25;
    await loadManagers();
    return;
  }
  const list = byId("manager-list");
  list.replaceChildren(...result.managers.map((manager) => {
    const row = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = manager.email + (manager.disabled ? " · 비활성화" : "");
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "담당 해제";
    remove.className = "secondary";
    remove.setAttribute("aria-label", manager.email + " 담당 해제");
    remove.addEventListener("click", async () => {
      const previousSession = session;
      remove.disabled = true;
      try {
        await request(path, {email: manager.email, assigned: false}, true, "PATCH");
        if (session === previousSession && selectedPath() + "/managers" === path) await loadManagers();
      } catch (error) {
        if (session === previousSession) projectError(error);
      } finally {
        remove.disabled = false;
      }
    });
    row.append(label, remove);
    return row;
  }));
  if (!result.managers.length) {
    const empty = document.createElement("li");
    empty.textContent = "지정된 담당자가 없습니다.";
    list.append(empty);
  }
  byId("manager-prev").disabled = catalog.managerOffset === 0;
  byId("manager-next").disabled = !result.has_more;
  byId("manager-pages").hidden = catalog.managerOffset === 0 && !result.has_more;
  byId("manager-page").textContent = Math.floor(catalog.managerOffset / 25) + 1 + "페이지";
}

bindCatalogForm("manager-form", async (data) => {
  const id = catalog.selected;
  await request(selectedPath() + "/managers", {...data, assigned: true}, true, "PATCH");
  return async () => {
    if (catalog.selected !== id) return;
    byId("manager-form").reset();
    await loadManagers();
    catalogMessage("프로젝트 담당자를 저장했습니다.");
  };
});

for (const [direction, step] of [["prev", -25], ["next", 25]]) {
  byId("manager-" + direction).addEventListener("click", () => {
    catalog.managerOffset = Math.max(0, catalog.managerOffset + step);
    loadManagers().catch(projectError);
  });
}

const employeePath = "./admin/employees/status";
let employeeResult = null;

function resetEmployeeLookup() {
  employeeResult = null;
  byId("employee-lookup").reset();
  byId("employee-status-form").hidden = true;
  byId("employee-state").textContent = "";
  byId("employee-message").textContent = "";
}

function renderEmployee(result) {
  employeeResult = result;
  byId("employee-status-form").hidden = false;
  byId("employee-state").textContent = result.email + (result.disabled ? " · 비활성화" : " · 접근 허용");
  const action = byId("employee-action");
  action.textContent = result.disabled ? "접근 다시 허용" : "접근 비활성화";
  action.hidden = result.protected && !result.disabled;
  byId("employee-message").textContent = action.hidden ? "관리자 지정이 해제된 뒤 접근을 비활성화할 수 있습니다." : "";
}

function employeeError(error) {
  if (error.status === 401 || error.status === 403) showError(error);
  else byId("employee-message").textContent = error.message;
}

byId("employee-lookup").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const previousSession = session;
  const email = form.elements.email.value;
  byId("employee-status-form").hidden = true;
  byId("employee-message").textContent = "";
  employeeResult = null;
  button.disabled = true;
  try {
    const result = await request(employeePath, {email}, true);
    if (session === previousSession && adminView() && form.elements.email.value === email) renderEmployee(result);
  } catch (error) {
    if (session === previousSession && adminView()) employeeError(error);
  } finally {
    button.disabled = false;
  }
});

byId("employee-lookup").elements.email.addEventListener("input", () => {
  employeeResult = null;
  byId("employee-status-form").hidden = true;
  byId("employee-message").textContent = "";
});

byId("employee-status-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const target = employeeResult;
  if (!target) return;
  const disabled = !target.disabled;
  if (disabled && !window.confirm(target.email + "의 웹과 MCP 접근을 비활성화할까요? 기존 토큰은 회수됩니다.")) return;
  const button = byId("employee-action");
  const previousSession = session;
  button.disabled = true;
  try {
    const result = await request(employeePath, {email: target.email, disabled}, true, "PATCH");
    if (session !== previousSession || !adminView()) return;
    if (employeeResult === target) renderEmployee(result);
    if (catalog.selected) await loadManagers();
    await loadMembers();
  } catch (error) {
    if (session === previousSession && adminView()) employeeError(error);
  } finally {
    button.disabled = false;
  }
});

const membersPath = "./admin/members";
let memberOffset = 0;
let memberRequests = 0;

function clearMembers() {
  memberRequests++;
  memberOffset = 0;
  byId("member-management").hidden = true;
  byId("members-link").hidden = true;
  byId("member-list").replaceChildren();
  byId("member-message").textContent = "";
}

function memberError(error) {
  if (error.status === 401 || error.status === 403) {
    clearMembers();
    showError(error);
  } else {
    byId("member-message").textContent = error.message;
  }
}

async function loadMembers() {
  const sequence = ++memberRequests;
  const result = await request(membersPath + "?offset=" + memberOffset, undefined, true);
  if (sequence !== memberRequests || !adminView()) return;
  byId("member-management").hidden = false;
  byId("members-link").hidden = false;
  const list = byId("member-list");
  list.replaceChildren(...result.members.map(memberRow));
  if (!result.members.length) {
    const empty = document.createElement("li");
    empty.textContent = "가입한 사용자가 없습니다.";
    list.append(empty);
  }
  byId("member-prev").disabled = memberOffset === 0;
  byId("member-next").disabled = !result.has_more;
  byId("member-page").textContent = Math.floor(memberOffset / 25) + 1 + "페이지";
}

function memberRow(member) {
  const row = document.createElement("li");
  const form = document.createElement("form");
  form.className = "line";
  const name = document.createElement("strong");
  name.textContent = member.email + (member.disabled ? " · 비활성화" : "");
  const labels = document.createElement("label");
  labels.textContent = "분류 역할 (쉼표로 구분)";
  const tags = document.createElement("input");
  tags.type = "text";
  tags.value = member.tags.join(", ");
  tags.maxLength = 2100;
  labels.append(tags);
  const admin = document.createElement("input");
  admin.type = "checkbox";
  admin.checked = member.is_admin;
  admin.disabled = member.disabled;
  const adminLabel = document.createElement("label");
  adminLabel.append(admin, " admin");
  const save = document.createElement("button");
  save.textContent = "역할 저장";
  form.append(name, labels, adminLabel, save);
  row.append(form);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const previousSession = session;
    save.disabled = true;
    byId("member-message").textContent = "";
    try {
      const roles = tags.value.split(",").map((tag) => tag.trim()).filter(Boolean);
      await request(membersPath, {email: member.email, admin: admin.checked, tags: roles}, true, "PATCH");
      if (session !== previousSession || !adminView()) return;
      if (!admin.checked && member.email === activeEmail) {
        clearProjectCatalog();
        await load().catch(showError);
        return;
      }
      byId("member-message").textContent = member.email + " 역할을 저장했습니다.";
      await loadMembers();
    } catch (error) {
      if (session === previousSession && adminView()) memberError(error);
    } finally {
      save.disabled = false;
    }
  });
  return row;
}

for (const [direction, step] of [["prev", -25], ["next", 25]]) {
  byId("member-" + direction).addEventListener("click", () => {
    memberOffset = Math.max(0, memberOffset + step);
    loadMembers().catch(memberError);
  });
}
