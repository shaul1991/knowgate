"use strict";

const catalog = {
  projects: [],
  projectOffset: 0,
  repositoryOffset: 0,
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
    catalogMessage("프로젝트 ID, 이름 또는 GitHub 저장소 주소와 역할을 확인해 주세요.");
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
  catalog.selected = "";
  byId("project-management").hidden = true;
  byId("project-details").hidden = true;
  byId("project-create").reset();
  byId("project-select").replaceChildren();
  byId("repository-list").replaceChildren();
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
    resetRepositoryForm();
  }
  catalog.selected = project.project_id;
  select.value = project.project_id;
  byId("project-name").value = project.name;
  await loadRepositories();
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
  resetRepositoryForm();
  catalogMessage("");
  loadRepositories().catch(projectError);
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
