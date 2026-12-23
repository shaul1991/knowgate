self.addEventListener("push", (event) => {
  const { until } = event.data.json();
  if (until * 1000 <= Date.now()) return;
  event.waitUntil(
    self.registration.showNotification("KnowGate", {
      body: "승인함에서 새 요청을 확인하세요.",
      tag: "approval-inbox",
    }),
  );
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    (async () => {
      const url = new URL("/inbox/", self.location.origin).href;
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      const inbox = windows.find((client) => client.url === url);
      if (inbox) {
        try {
          await inbox.focus();
          inbox.postMessage("refresh");
          return;
        } catch {
          /* The window may have been closed. */
        }
      }
      await self.clients.openWindow(url);
    })(),
  );
});
self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil(
    self.registration.showNotification("KnowGate", {
      body: "승인함에서 알림을 다시 연결하세요.",
      tag: "approval-settings",
    }),
  );
});
