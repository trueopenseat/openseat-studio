// What a script adds to the pages of the Studio. Every page works without it.
"use strict";
(() => {
  const $$ = (selector, root = document) => root.querySelectorAll(selector);

  // Times: the title in the time zone of the person.
  const local = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
  const times = (root) => {
    for (const time of $$("time[datetime]", root)) {
      const at = new Date(time.dateTime);
      if (!Number.isNaN(at.getTime())) time.title = local.format(at);
    }
  };
  times(document);

  // Logs start at their end, where the news is.
  const toEnd = (root) => {
    for (const log of $$(".log", root)) log.scrollTop = log.scrollHeight;
  };
  toEnd(document);

  const copies = (root) => {
    for (const button of $$("[data-copy]", root)) {
      const from = document.getElementById(button.dataset.copy);
      if (!from || !navigator.clipboard) continue;
      button.hidden = false;
      const word = button.textContent;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(from.textContent);
          button.textContent = "Copied";
        } catch {
          getSelection().selectAllChildren(from);
          button.textContent = "Selected";
        }
        setTimeout(() => { button.textContent = word; }, 2000);
      });
    }
  };

  // A part with `data-live` is read again while the server says that it still
  // moves. The page around it, with what somebody types or reads, stays.
  // Nobody asks for that, so it says so and keeps no sign-in alive.
  const wait = (part) => {
    const seconds = Math.max(2, Number(part.dataset.live) || 0);
    setTimeout(() => refresh(part.id), seconds * 1000);
  };
  const refresh = async (id) => {
    const old = document.getElementById(id);
    if (!old?.dataset.live) return;
    if (document.hidden) {
      document.addEventListener("visibilitychange", () => refresh(id), { once: true });
      return;
    }
    let answer;
    let next;
    try {
      const headers = { accept: "text/html", "x-openseat-studio-unattended": "1" };
      answer = await fetch(location.href, { headers, redirect: "manual" });
      // A redirect is a way on: to the session that is ready, or the sign-in.
      if (answer.type === "opaqueredirect") {
        location.reload();
        return;
      }
      const page = new DOMParser().parseFromString(await answer.text(), "text/html");
      next = page.getElementById(id);
      if (!next && answer.status < 500) {
        location.reload();
        return;
      }
    } catch {
      // The network is away. The next question may be answered.
    }
    if (!next) {
      wait(old);
      return;
    }
    const { live } = next.dataset;
    if (next.innerHTML !== seen.get(id)) {
      seen.set(id, next.innerHTML);
      // Whoever stands on a button in the part stays on it.
      const here = old.contains(document.activeElement) ? document.activeElement : null;
      const place = here && placeOf(here);
      times(next);
      old.replaceChildren(...next.childNodes);
      toEnd(old);
      copies(old);
      if (place) [...$$("a, button", old)].find((one) => placeOf(one) === place)?.focus();
    }
    if (live) {
      old.dataset.live = live;
      wait(old);
    } else {
      delete old.dataset.live;
    }
  };
  const seen = new Map();
  const placeOf = (one) => [one.tagName, one.getAttribute("href"), one.form?.getAttribute("action")].join();
  for (const part of $$("[data-live]")) wait(part);

  // A form goes out once, however often its button is pressed.
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (form.dataset.sent) {
      event.preventDefault();
      return;
    }
    form.dataset.sent = "1";
    for (const button of $$("button:not([type])", form)) button.setAttribute("aria-disabled", "true");
  });
  // The page can come back from the cache of the browser.
  addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    for (const form of $$("form[data-sent]")) {
      delete form.dataset.sent;
      for (const button of $$("[aria-disabled]", form)) button.removeAttribute("aria-disabled");
    }
  });

  // Buttons that need a script are hidden until there is one.
  copies(document);
  for (const button of $$("[data-reveal]")) {
    const field = document.getElementById(button.dataset.reveal);
    if (!field) continue;
    button.hidden = false;
    button.addEventListener("click", () => {
      const shown = field.type === "text";
      field.type = shown ? "password" : "text";
      button.textContent = shown ? "Show" : "Hide";
      button.setAttribute("aria-pressed", String(!shown));
    });
    field.form.addEventListener("submit", () => { field.type = "password"; });
  }
})();
