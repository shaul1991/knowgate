(function () {
  "use strict";

  const PERSONAS = {
    dev_general: { user: "dev_alex", roles: "dev_general" },
    ops_oncall: { user: "ops_hana", roles: "ops_oncall" },
    sec_admin: { user: "sec_lead", roles: "sec_admin" },
    dev_minsu: { user: "dev_minsu", roles: "dev_general" },
  };

  const SAMPLES = [
    { label: "구버전 배제 (쿠폰 정책)", query: "2026년 현재 쿠폰 부분 취소 환불 정책이 어떻게 되나요?" },
    { label: "권한 격리 (Breakglass)", query: "프로덕션 Breakglass 긴급 권한 상승 절차를 알려줘" },
    { label: "에러코드 (ERR_SETTLE_409)", query: "ERR_SETTLE_409 정산 충돌 수동 보정 런북 절차는?" },
    { label: "실시간 기권 (L4_LIVE)", query: "지금 현재 프로덕션 API 에러율 몇 퍼센트야?" },
    { label: "개인 메모 격리 (L1)", query: "민수 로컬 개발 팁 메모 내용을 알려줘" },
  ];

  const UUID_RE = /\[([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\]/gi;
  let currentTraceId = null;

  function demoHeaders() {
    const key = document.getElementById("persona-select").value;
    const p = PERSONAS[key] || PERSONAS.dev_general;
    return {
      "Content-Type": "application/json",
      "X-Demo-User": p.user,
      "X-Demo-Roles": p.roles,
    };
  }

  function showBanner(msg, isError) {
    const el = document.getElementById("banner");
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.hidden = false;
    el.textContent = msg;
    el.style.borderColor = isError ? "rgba(239,68,68,0.6)" : "rgba(59,130,246,0.5)";
  }

  function makePill(kind, label) {
    const s = document.createElement("span");
    s.className = "pill " + kind;
    s.textContent = label;
    return s;
  }

  function activateTab(tabName) {
    for (const btn of document.querySelectorAll(".tab-btn")) {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const panel of document.querySelectorAll(".panel")) {
      panel.hidden = panel.id !== "panel-" + tabName;
    }
    if (tabName === "docs") loadDocuments();
    if (tabName === "eval") {
      loadEvalLatest(false);
      loadTraces();
    }
  }

  function highlightCitation(chunkId) {
    for (const el of document.querySelectorAll(".cite-item")) {
      const match = el.dataset.chunkId === chunkId;
      el.classList.toggle("highlighted", match);
      if (match) el.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  function renderAnswerWithCitations(answerText, citations) {
    const box = document.getElementById("answer-box");
    box.textContent = "";
    const idxById = new Map();
    citations.forEach((c, idx) => idxById.set(String(c.chunk_id).toLowerCase(), idx + 1));

    let last = 0;
    let m;
    UUID_RE.lastIndex = 0;
    while ((m = UUID_RE.exec(answerText)) !== null) {
      if (m.index > last) {
        box.appendChild(document.createTextNode(answerText.slice(last, m.index)));
      }
      const cid = m[1].toLowerCase();
      const num = idxById.get(cid);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cite-inline";
      btn.textContent = num ? "[" + num + "]" : "[" + cid.slice(0, 8) + "]";
      btn.title = "원문 청크 하이라이트: " + cid;
      btn.addEventListener("click", () => highlightCitation(cid));
      box.appendChild(btn);
      last = m.index + m[0].length;
    }
    if (last < answerText.length) {
      box.appendChild(document.createTextNode(answerText.slice(last)));
    }
  }

  function renderCitations(citations) {
    const list = document.getElementById("citations-list");
    document.getElementById("cite-count").textContent = String(citations.length);
    list.textContent = "";
    if (!citations.length) {
      const d = document.createElement("div");
      d.className = "empty";
      d.textContent = "인용된 청크가 없습니다 (기권 또는 근거 없음).";
      list.appendChild(d);
      return;
    }
    citations.forEach((c, idx) => {
      const card = document.createElement("div");
      card.className = "cite-item";
      card.dataset.chunkId = String(c.chunk_id).toLowerCase();

      const head = document.createElement("div");
      head.className = "card-head";
      const title = document.createElement("strong");
      title.textContent = "[" + (idx + 1) + "] " + c.document_title;
      head.appendChild(title);
      head.appendChild(makePill(c.drift_status === "synced" ? "ok" : "warn", String(c.tier).toUpperCase() + " · " + c.drift_status));
      card.appendChild(head);

      const meta = document.createElement("div");
      meta.className = "meta mono";
      meta.textContent = (c.section_path || "-") + " · chunk=" + String(c.chunk_id).slice(0, 8);
      card.appendChild(meta);

      const snip = document.createElement("div");
      snip.className = "cite-snippet";
      snip.textContent = c.snippet || "";
      card.appendChild(snip);

      list.appendChild(card);
    });
  }

  async function runAsk() {
    const query = document.getElementById("query-input").value.trim();
    if (!query) return;
    let ctx = {};
    try {
      ctx = JSON.parse(document.getElementById("context-input").value.trim() || "{}");
    } catch (_e) {
      showBanner("Context JSON 형식이 올바르지 않습니다.", true);
      return;
    }
    showBanner("");
    const btn = document.getElementById("btn-ask");
    btn.disabled = true;
    try {
      const resp = await fetch("/api/v1/ask", {
        method: "POST",
        headers: demoHeaders(),
        body: JSON.stringify({ query, context: ctx }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showBanner("질의 실패: " + (data.detail || resp.status), true);
        return;
      }
      currentTraceId = data.trace_id;
      const pill = document.getElementById("ask-status-pill");
      pill.className = "pill " + (data.abstained ? "warn" : "ok");
      pill.textContent = data.abstained ? "기권 (" + (data.abstain_reason || "ABSTAIN") + ")" : "인용 응답";

      const lat = data.latency_ms || {};
      document.getElementById("ask-meta").textContent =
        "trace=" + String(data.trace_id).slice(0, 8) +
        " · layers=[" + (data.knowledge_layers_used || []).join(",") + "]" +
        " · total=" + (lat.total_ms ?? "-") + "ms · cost=$" + Number(data.cost_usd || 0).toFixed(6);

      const warnBox = document.getElementById("drift-warnings");
      warnBox.textContent = "";
      for (const w of data.drift_warnings || []) {
        const div = document.createElement("div");
        div.className = "warn-item";
        div.textContent = w;
        warnBox.appendChild(div);
      }

      renderAnswerWithCitations(data.answer || "", data.citations || []);
      renderCitations(data.citations || []);
      document.getElementById("feedback-bar").hidden = false;
      document.getElementById("fb-result").textContent = "";
    } catch (err) {
      showBanner("요청 오류: " + String(err), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function sendFeedback(vote) {
    if (!currentTraceId) return;
    const resp = await fetch("/api/v1/traces/" + encodeURIComponent(currentTraceId) + "/feedback", {
      method: "POST",
      headers: demoHeaders(),
      body: JSON.stringify({ feedback: vote, note: "demo-console" }),
    });
    document.getElementById("fb-result").textContent = resp.ok ? "저장됨 (" + vote + ")" : "실패 (" + resp.status + ")";
  }

  async function loadDocuments() {
    const resp = await fetch("/api/v1/documents", { headers: demoHeaders() });
    const body = document.getElementById("docs-body");
    body.textContent = "";
    if (!resp.ok) {
      showBanner("문서 목록 조회 실패: " + resp.status, true);
      return;
    }
    const docs = await resp.json();
    for (const d of docs) {
      const tr = document.createElement("tr");
      const tdTitle = document.createElement("td");
      tdTitle.textContent = d.title;
      tr.appendChild(tdTitle);

      const tdTier = document.createElement("td");
      tdTier.className = "mono";
      tdTier.textContent = d.tier;
      tr.appendChild(tdTier);

      const tdRoles = document.createElement("td");
      tdRoles.className = "mono";
      tdRoles.textContent = (d.allowed_roles || []).join(", ") || "-";
      tr.appendChild(tdRoles);

      const tdStatus = document.createElement("td");
      tdStatus.appendChild(makePill(d.status === "active" ? "ok" : "off", d.status));
      tr.appendChild(tdStatus);

      const tdDrift = document.createElement("td");
      tdDrift.appendChild(makePill(d.drift_status === "synced" ? "ok" : "warn", d.drift_status));
      if (d.drift_summary) {
        const sub = document.createElement("div");
        sub.className = "meta";
        sub.textContent = d.drift_summary;
        tdDrift.appendChild(sub);
      }
      tr.appendChild(tdDrift);

      const tdAct = document.createElement("td");
      tdAct.className = "actions";
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn small";
      const nextStatus = d.status === "active" ? "deprecated" : "active";
      toggleBtn.textContent = nextStatus === "deprecated" ? "Deprecated" : "Active 복원";
      toggleBtn.addEventListener("click", async () => {
        const r = await fetch("/api/v1/documents/" + encodeURIComponent(d.id), {
          method: "PATCH",
          headers: demoHeaders(),
          body: JSON.stringify({ status: nextStatus }),
        });
        if (!r.ok) {
          const e = await r.json().catch(() => ({}));
          showBanner("문서 수정 거부 (" + r.status + "): " + (e.detail || "sec_admin 역할 필요"), true);
          return;
        }
        showBanner("문서 상태 변경 완료: " + d.title + " → " + nextStatus);
        loadDocuments();
      });
      tdAct.appendChild(toggleBtn);

      if (d.status !== "archived") {
        const archBtn = document.createElement("button");
        archBtn.type = "button";
        archBtn.className = "btn small";
        archBtn.textContent = "보관(Archive)";
        archBtn.addEventListener("click", async () => {
          const r = await fetch("/api/v1/documents/" + encodeURIComponent(d.id), {
            method: "PATCH",
            headers: demoHeaders(),
            body: JSON.stringify({ status: "archived" }),
          });
          if (!r.ok) {
            const e = await r.json().catch(() => ({}));
            showBanner("보관 전환 거부 (" + r.status + "): " + (e.detail || "sec_admin 역할 필요"), true);
            return;
          }
          showBanner("문서 보관(Archive) 완료: " + d.title);
          loadDocuments();
        });
        tdAct.appendChild(archBtn);
      }

      if (d.drift_status !== "synced") {
        const verBtn = document.createElement("button");
        verBtn.type = "button";
        verBtn.className = "btn small primary";
        verBtn.textContent = "검증 완료";
        verBtn.addEventListener("click", async () => {
          const r = await fetch("/api/v1/documents/" + encodeURIComponent(d.id) + "/verify", {
            method: "POST",
            headers: demoHeaders(),
            body: JSON.stringify({ commit_sha: d.latest_code_sha || "demo-verified" }),
          });
          if (!r.ok) {
            showBanner("검증 승인 실패 (" + r.status + ")", true);
            return;
          }
          showBanner("Code–Doc Drift 검증 완료: " + d.title);
          loadDocuments();
        });
        tdAct.appendChild(verBtn);
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  async function createDocument() {
    const title = document.getElementById("new-doc-title").value.trim();
    const tier = document.getElementById("new-doc-tier").value;
    const rawRoles = document.getElementById("new-doc-roles").value;
    const content = document.getElementById("new-doc-content").value.trim();
    if (!title || !content) {
      showBanner("제목과 본문을 모두 입력해 주세요.", true);
      return;
    }
    const allowedRoles = rawRoles.split(",").map((r) => r.trim()).filter(Boolean);
    const resp = await fetch("/api/v1/documents", {
      method: "POST",
      headers: demoHeaders(),
      body: JSON.stringify({ title, tier, allowed_roles: allowedRoles, content }),
    });
    if (!resp.ok) {
      const e = await resp.json().catch(() => ({}));
      showBanner("문서 등록 실패 (" + resp.status + "): " + (e.detail || "권한 확인 필요"), true);
      return;
    }
    document.getElementById("new-doc-title").value = "";
    document.getElementById("new-doc-content").value = "";
    showBanner("문서 등록 완료: " + title + " (" + tier + ")");
    loadDocuments();
  }

  async function simulateDrift() {
    const resp = await fetch("/api/v1/signals/git-sync", {
      method: "POST",
      headers: demoHeaders(),
      body: JSON.stringify({
        repo: "org/pricing-api",
        commit_sha: "demo9999",
        changed_paths: ["src/coupon/refund_policy.py", "src/refund/partial_cancel.py"],
        pr_title: "Demo: 쿠폰 부분 취소 환불 정책 변경",
        is_hotfix: true,
      }),
    });
    if (!resp.ok) {
      const e = await resp.json().catch(() => ({}));
      showBanner("Git Drift 시그널 실패 (" + resp.status + "): " + (e.detail || "sec_admin 역할 필요"), true);
      return;
    }
    const data = await resp.json();
    showBanner("Git Drift 감지 완료: 영향 문서 " + (data.affected_count ?? 0) + "건 → stale_suspected 전환");
    loadDocuments();
  }

  async function loadEvalLatest(refresh) {
    const url = refresh ? "/api/v1/evals/latest?suite=eng_ops&refresh=true" : "/api/v1/evals/latest?suite=eng_ops";
    const resp = await fetch(url, { headers: demoHeaders() });
    const body = document.getElementById("eval-body");
    body.textContent = "";
    if (!resp.ok) {
      const e = await resp.json().catch(() => ({}));
      document.getElementById("eval-summary").textContent = "평가 조회 실패 (" + resp.status + "): " + (e.detail || "sec_admin 역할 필요");
      return;
    }
    const d = await resp.json();
    document.getElementById("eval-summary").textContent =
      "Suite=" + d.suite +
      " · Gate=" + (d.gate_passed ? "PASSED" : "FAILED") +
      " · Naive=" + d.naive.passed + "/" + d.naive.total + " (" + d.naive.pass_rate + "%, P95 " + d.naive.p95_ms + "ms)" +
      " · KnowGate=" + d.knowgate.passed + "/" + d.knowgate.total + " (" + d.knowgate.pass_rate + "%, P95 " + d.knowgate.p95_ms + "ms)";

    for (const cat of d.categories || []) {
      const tr = document.createElement("tr");
      const nTxt = cat.metric_type === "leak_rate" ? "leak " + cat.naive_leak_rate + "%" : cat.naive_pass_rate + "%";
      const kTxt = cat.metric_type === "leak_rate" ? "leak " + cat.knowgate_leak_rate + "%" : cat.knowgate_pass_rate + "%";
      const gTxt = cat.metric_type === "leak_rate"
        ? "leak <= " + cat.gate.max_leak_rate + "%"
        : ">= " + cat.gate.min_pass_rate + "%";
      for (const val of [cat.category, String(cat.count), nTxt, kTxt, gTxt]) {
        const td = document.createElement("td");
        td.className = "mono";
        td.textContent = val;
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }

    const tax = d.naive.failure_taxonomy || {};
    const taxParts = Object.entries(tax).map(([k, v]) => k + ": " + v + "건");
    document.getElementById("eval-failures").textContent =
      "Baseline A 실패 분류 (" + d.naive.failure_count + "건): " + (taxParts.join(", ") || "없음") +
      " | KnowGate 실패: " + d.knowgate.failure_count + "건";
  }

  async function loadTraces() {
    const resp = await fetch("/api/v1/traces?limit=15", { headers: demoHeaders() });
    const body = document.getElementById("traces-body");
    body.textContent = "";
    if (!resp.ok) return;
    const traces = await resp.json();
    for (const t of traces) {
      const tr = document.createElement("tr");
      const lat = (t.latency_breakdown || {}).total_ms;
      for (const val of [
        String(t.trace_id).slice(0, 8),
        t.user_id + " (" + (t.user_roles || []).join(",") + ")",
        (t.query_text || "").slice(0, 48),
        t.abstained ? "ABSTAIN:" + (t.abstain_reason || "-") : "OK (" + (t.cited_chunk_ids || []).length + " cites)",
        lat != null ? String(lat) : "-",
        t.feedback || "-",
      ]) {
        const td = document.createElement("td");
        td.className = "mono";
        td.textContent = val;
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
  }

  // Bootstrap
  const samplesEl = document.getElementById("sample-queries");
  for (const s of SAMPLES) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "chip-btn";
    b.textContent = s.label;
    b.addEventListener("click", () => {
      document.getElementById("query-input").value = s.query;
      runAsk();
    });
    samplesEl.appendChild(b);
  }

  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  }
  document.getElementById("btn-ask").addEventListener("click", runAsk);
  document.getElementById("query-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runAsk();
  });
  document.getElementById("btn-fb-up").addEventListener("click", () => sendFeedback("up"));
  document.getElementById("btn-fb-down").addEventListener("click", () => sendFeedback("down"));
  document.getElementById("btn-create-doc").addEventListener("click", createDocument);
  document.getElementById("btn-reload-docs").addEventListener("click", loadDocuments);
  document.getElementById("btn-sim-drift").addEventListener("click", simulateDrift);
  document.getElementById("btn-run-eval").addEventListener("click", () => loadEvalLatest(true));
  document.getElementById("btn-reload-traces").addEventListener("click", loadTraces);
  document.getElementById("persona-select").addEventListener("change", () => {
    if (!document.getElementById("panel-docs").hidden) loadDocuments();
    if (!document.getElementById("panel-eval").hidden) loadEvalLatest(false);
  });
})();
