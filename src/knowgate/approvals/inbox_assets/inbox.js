"use strict";
const el = (id) => document.getElementById(id);
const message = (text) => (el("message").textContent = text);
const bytes = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
    c.charCodeAt(0),
  );
const b64 = (b) =>
  btoa(String.fromCharCode(...new Uint8Array(b)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
let unlockKind,
  view,
  vapid,
  reg,
  busy = false,
  polling = false,
  offset = 0,
  last = "",
  lastWaits,
  generation = 0;
async function api(action, extra = {}) {
  const res = await fetch("/inbox/action", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-KnowGate-Browser": "1" },
    signal: AbortSignal.timeout(12000),
    body: JSON.stringify({ action, ...extra }),
  });
  if (!res.ok) throw res.status;
  return res.json();
}
async function verify(action) {
  const publicKey = await api(action);
  const challenge = publicKey.challenge;
  publicKey.challenge = bytes(challenge);
  if (publicKey.user) publicKey.user.id = bytes(publicKey.user.id);
  for (const entry of publicKey.allowCredentials || [])
    entry.id = bytes(entry.id);
  const cred = await navigator.credentials[publicKey.user ? "create" : "get"]({
    publicKey,
  });
  const response = {};
  for (const name of [
    "clientDataJSON",
    "attestationObject",
    "authenticatorData",
    "signature",
    "userHandle",
  ]) {
    if (cred.response[name]) response[name] = b64(cred.response[name]);
  }
  return api(action, {
    challenge,
    proof: { response, id: cred.id, rawId: b64(cred.rawId), type: cred.type },
  });
}
function lock() {
  generation++;
  view = null;
  last = "";
  el("comparison").hidden = true;
  el("fingerprint").textContent = "";
  el("items").replaceChildren();
  showWaits(undefined);
  el("refresh").hidden = true;
  el("unlock").hidden = false;
}
async function run(fn) {
  if (busy) return;
  busy = true;
  document.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    await fn();
  } catch (err) {
    if (err === 429) {
      message(
        "요청이 많습니다. 받은 코드는 지금 입력할 수 있습니다. 재발송은 1분 뒤 시도하세요.",
      );
      return;
    } else if (err === 403 && !el("login").hidden) {
      message(
        "코드를 확인하세요. 5분이 지났거나 5회 틀렸다면 새 코드를 받으세요.",
      );
      return;
    } else if (err === 403) {
      lock();
      el("unlock").hidden = true;
      message(
        unlockKind === "enroll"
          ? "등록 상태를 다시 확인하세요. 등록을 취소했다면 90초 후 다시 시도하세요."
          : "접근할 수 없습니다. 소유자 계정 로그인과 패스키를 확인하세요.",
      );
    } else if ([404, 409, 410].includes(err))
      message("만료되었거나 이미 처리된 요청입니다.");
    else
      message("처리하지 못했습니다. 연결과 권한을 확인한 뒤 다시 시도하세요.");
    el("retry").hidden = false;
  } finally {
    busy = false;
    document.querySelectorAll("button").forEach((b) => (b.disabled = false));
    if (view) void refresh();
  }
}
function card(item) {
  const node = document.createElement("article");
  const footer = document.createElement("footer");
  for (const label of ["거부", "1회 허용"]) {
    const button = document.createElement("button");
    button.textContent = label;
    if (label === "1회 허용") button.className = "primary";
    footer.append(button);
  }
  node.append(
    document.createElement("time"),
    document.createElement("h2"),
    document.createElement("p"),
    footer,
  );
  node.querySelector("time").dataset.end = String(item.expires);
  node.querySelector("h2").textContent = item.target;
  node.querySelector("p").textContent =
    item.requester + " · " + (item.mode === "browser" ? "브라우저" : "CLI");
  node.querySelectorAll("button").forEach((button, i) => {
    button.addEventListener("click", () =>
      run(async () => {
        generation++;
        await verify({ kind: i ? "approved_once" : "denied", id: item.id });
        message(i ? "한 번 허용했습니다." : "거부했습니다.");
        el("refresh").focus();
      }),
    );
  });
  return node;
}
function textNode(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}
// Not a card(): an answer here decides a credential request, never a task.
// The field is absent when the feature is off and null when it cannot be read.
function showWaits(waits) {
  const version = JSON.stringify(waits);
  if (lastWaits === version) return;
  const box = el("execution-waits");
  if (waits === undefined || (Array.isArray(waits) && !waits.length))
    box.replaceChildren();
  else if (!Array.isArray(waits))
    box.replaceChildren(
      textNode("p", "결정을 기다리는 작업을 지금 확인할 수 없습니다."),
    );
  else
    box.replaceChildren(
      textNode("h2", "결정을 기다리는 작업"),
      textNode(
        "p",
        "여기서는 결정할 수 없습니다. 작업을 요청한 원래 대화에서 답하세요.",
      ),
      ...waits.map((wait) => {
        const node = document.createElement("article");
        node.append(
          textNode("h2", wait.task_key),
          textNode("p", wait.node_id + " · 결정 대기"),
        );
        return node;
      }),
    );
  box.hidden = !box.childElementCount;
  lastWaits = version;
}
function tick() {
  let expired = false;
  for (const clock of document.querySelectorAll("time")) {
    const left = Math.max(
      0,
      Math.ceil(Number(clock.dataset.end) - Date.now() / 1000 - offset),
    );
    clock.textContent = left ? left + "초 남음" : "만료됨";
    if (!left) {
      expired = true;
      clock.parentElement
        .querySelectorAll("button")
        .forEach((b) => (b.disabled = true));
    }
  }
  if (expired) void refresh();
}
async function refresh() {
  if (!view || busy || polling || document.hidden) return;
  polling = true;
  const seq = generation;
  try {
    const data = await api({ kind: "list" }, { view });
    if (seq !== generation || busy) return;
    offset = data.now - Date.now() / 1000;
    const version = JSON.stringify(data.items);
    if (last !== version) {
      el("items").replaceChildren(...data.items.map(card));
      last = version;
      tick();
      if (!data.items.length)
        el("items").textContent = "대기 중인 요청이 없습니다.";
    }
    showWaits(data.execution_waits);
    el("retry").hidden = true;
  } catch (e) {
    if (seq !== generation) return;
    lock();
    message(
      e === 403
        ? "다시 본인 확인이 필요합니다."
        : "목록을 불러오지 못했습니다.",
    );
    el("retry").hidden = false;
  } finally {
    polling = false;
  }
}
async function setup() {
  lock();
  el("unlock").hidden = true;
  el("enable").hidden = true;
  el("disable").hidden = true;
  el("retry").hidden = true;
  el("login").hidden = true;
  el("code").value = "";
  el("logout").hidden = true;
  el("logout-all").hidden = true;
  el("notifications").hidden = true;
  let data;
  try {
    data = await api({ kind: "status" });
  } catch (err) {
    if (err !== 403) throw err;
    el("login").hidden = false;
    message(
      "등록된 소유자만 로그인할 수 있습니다. 코드는 요청한 브라우저에서 입력하세요.",
    );
    return;
  }
  el("logout").hidden = false;
  el("logout-all").hidden = false;
  if (!window.PublicKeyCredential) {
    message("패스키를 지원하는 브라우저로 접속하세요.");
    return;
  }
  unlockKind = data.enroll ? data.registration : "open";
  if (!["open", "enroll", "recheck"].includes(unlockKind)) {
    message(
      "등록 상태를 확인할 수 없습니다. 패스키를 삭제하거나 다시 등록하지 말고 운영자에게 문의하세요.",
    );
    return;
  }
  el("unlock").hidden = false;
  if (data.enroll) {
    const existing = unlockKind === "recheck";
    el("unlock").textContent = existing
      ? "패스키로 지문 다시 확인"
      : "소유자 패스키 등록";
    message(
      existing
        ? "저장한 패스키를 선택하고 본인 확인을 마치면 등록 지문이 표시됩니다. 전환 전까지 기존 메일에서 승인하세요."
        : "처음 등록하는 경우에만 진행하세요. 이미 저장한 패스키가 있다면 다시 등록하지 말고 운영자에게 문의하세요.",
    );
    return;
  }
  el("unlock").textContent = "패스키로 열기";
  message("본인 확인 후 5분 동안 새 요청을 확인합니다.");
  el("notifications").hidden = false;
  vapid = data.vapid;
  if (
    !(
      "serviceWorker" in navigator &&
      "PushManager" in window &&
      "Notification" in window
    )
  ) {
    el("hint").textContent =
      "이 환경은 알림을 지원하지 않습니다. 승인함에 직접 접속하세요.";
    return;
  }
  await navigator.serviceWorker.register("/inbox/sw.js", { scope: "/inbox/" });
  reg = await Promise.race([
    navigator.serviceWorker.ready,
    new Promise((_, reject) => setTimeout(reject, 8000)),
  ]);
  const sub = await reg.pushManager.getSubscription();
  el("disable").hidden = !sub;
  el("enable").hidden = !vapid || Notification.permission === "denied";
  el("enable").textContent = sub ? "알림 갱신" : "알림 켜기";
  el("hint").textContent = !vapid
    ? "알림 전송이 설정되지 않았습니다."
    : Notification.permission === "denied"
      ? "알림이 차단되었습니다. 브라우저 설정에서 허용하거나 직접 접속하세요."
      : sub
        ? "브라우저 구독이 있습니다. 90일 이내에 갱신하세요."
        : "알림 없이도 승인함을 직접 열 수 있습니다.";
}
el("unlock").addEventListener("click", () =>
  run(async () => {
    const result = await verify({ kind: unlockKind });
    el("unlock").hidden = true;
    if (unlockKind !== "open") {
      message(
        "본인 확인을 마쳤습니다. 화면을 다시 열면 기존 패스키로 지문을 확인할 수 있습니다.",
      );
      el("fingerprint").textContent = result.fingerprint
        .match(/.{16}/g)
        .join("\n");
      el("comparison").hidden = false;
      return;
    }
    view = result.view;
    el("refresh").hidden = false;
    message("요청 기기와 사이트를 확인하세요.");
  }),
);
el("send").addEventListener("click", () =>
  run(async () => {
    if (!el("email").reportValidity()) return;
    await api({ kind: "request_code", email: el("email").value.trim() });
    message(
      "등록된 주소로만 발송합니다. 받은 코드는 5분간 유효합니다. 발송은 1분에 한 번, 시간당 5회까지 가능합니다.",
    );
    el("send").textContent = "코드 다시 받기";
    el("send").classList.remove("primary");
    el("code").focus();
  }),
);
el("confirm").addEventListener("click", () =>
  run(async () => {
    const code = el("code").value.trim();
    el("code").value = "";
    await api({ kind: "verify_code", code });
    el("email").value = "";
    await setup();
  }),
);
for (const [id, kind] of [
  ["logout", "logout"],
  ["logout-all", "logout_all"],
])
  el(id).addEventListener("click", () => {
    if (
      id === "logout-all" &&
      !confirm("모든 기기에서 로그아웃할까요? 다시 쓰려면 메일 코드가 필요합니다.")
    )
      return;
    void run(async () => {
      lock();
      await api({ kind });
      location.reload();
    });
  });
el("enable").addEventListener("click", () =>
  run(async () => {
    if ((await Notification.requestPermission()) !== "granted") {
      el("hint").textContent =
        "알림을 허용하지 않았습니다. 설정을 바꾸거나 직접 접속하세요.";
      return;
    }
    const current = await reg.pushManager.getSubscription();
    if (
      current?.options.applicationServerKey &&
      b64(current.options.applicationServerKey) !== vapid
    ) {
      el("hint").textContent =
        "알림 키가 바뀌었습니다. 알림을 끈 뒤 다시 켜세요.";
      return;
    }
    const sub =
      current ||
      (await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: bytes(vapid),
      }));
    el("disable").hidden = false;
    await verify({ kind: "subscribe", device: sub.toJSON() });
    el("enable").textContent = "알림 갱신";
    el("hint").textContent = "이 기기를 연결했습니다. 90일 이내에 갱신하세요.";
  }),
);
el("disable").addEventListener("click", () =>
  run(async () => {
    const sub = await reg.pushManager.getSubscription();
    if (sub) {
      await verify({ kind: "remove", device: sub.toJSON() });
      await sub.unsubscribe();
    }
    el("disable").hidden = true;
    el("enable").textContent = "알림 켜기";
    el("hint").textContent = "이 기기의 알림을 껐습니다.";
  }),
);
el("retry").addEventListener("click", () => run(setup));
el("refresh").addEventListener("click", refresh);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void refresh();
});
navigator.serviceWorker?.addEventListener("message", (event) => {
  if (event.data === "refresh" && !busy && el("comparison").hidden)
    void (view ? refresh() : run(setup));
});
window.addEventListener("pagehide", () => {
  el("code").value = "";
  lock();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) void run(setup);
});
setInterval(tick, 1000);
setInterval(refresh, 4000);
run(setup);
