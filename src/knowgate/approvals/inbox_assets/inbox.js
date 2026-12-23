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
let view,
  vapid,
  reg,
  busy = false,
  polling = false,
  offset = 0,
  last = "",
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
  el("items").replaceChildren();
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
    if (err === 403) {
      lock();
      el("unlock").hidden = true;
      message("접근할 수 없습니다. 소유자 계정 로그인과 패스키를 확인하세요.");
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
  node.innerHTML =
    '<time></time><h2></h2><p></p><footer><button>거부</button><button class="primary">1회 허용</button></footer>';
  node.querySelector("time").dataset.end = String(item.expires);
  node.querySelector("h2").textContent = item.target;
  node.querySelector("p").textContent =
    item.requester + " · " + (item.mode === "browser" ? "브라우저" : "CLI");
  node.querySelectorAll("button").forEach((button, i) => {
    button.onclick = () =>
      run(async () => {
        generation++;
        await verify({ kind: i ? "approved_once" : "denied", id: item.id });
        message(i ? "한 번 허용했습니다." : "거부했습니다.");
        el("refresh").focus();
      });
  });
  return node;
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
  const data = await api({ kind: "status" });
  if (!window.PublicKeyCredential) {
    message("패스키를 지원하는 브라우저로 접속하세요.");
    return;
  }
  el("unlock").hidden = false;
  el("unlock").textContent = data.enroll
    ? "소유자 패스키 등록"
    : "패스키로 열기";
  message(
    data.enroll
      ? "등록 후 별도 관리자 확인이 필요합니다."
      : "본인 확인 후 5분 동안 새 요청을 확인합니다.",
  );
  el("unlock").onclick = () =>
    run(async () => {
      const result = await verify({ kind: data.enroll ? "enroll" : "open" });
      el("unlock").hidden = true;
      if (data.enroll) {
        message(
          "신뢰하는 기기에서 직접 확인할 등록 지문 " + result.fingerprint,
        );
        return;
      }
      view = result.view;
      el("refresh").hidden = false;
      message("요청 기기와 사이트를 확인하세요.");
    });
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
el("enable").onclick = () =>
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
  });
el("disable").onclick = () =>
  run(async () => {
    const sub = await reg.pushManager.getSubscription();
    if (sub) {
      await verify({ kind: "remove", device: sub.toJSON() });
      await sub.unsubscribe();
    }
    el("disable").hidden = true;
    el("enable").textContent = "알림 켜기";
    el("hint").textContent = "이 기기의 알림을 껐습니다.";
  });
el("retry").onclick = () => run(setup);
el("refresh").onclick = refresh;
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void refresh();
});
navigator.serviceWorker?.addEventListener("message", (event) => {
  if (event.data === "refresh" && !busy) void (view ? refresh() : run(setup));
});
window.addEventListener("pagehide", lock);
window.addEventListener("pageshow", (event) => {
  if (event.persisted) void run(setup);
});
setInterval(tick, 1000);
setInterval(refresh, 4000);
run(setup);
