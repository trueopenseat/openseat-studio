// X-06: the products in a browser on the session host and under a prefix, with
// the cookies and response headers they send and the frames they use.
//
//   node pages.mjs CASE...      the cases are in `CASES`, all by default

import fs from "node:fs";
import { ACTIONS, writeWorkspace } from "../X-05/lib/pages.mjs";
import { makeCertificates, openBrowser, watchPage } from "../X-05/lib/browser.mjs";
import { CORRECTED } from "../X-05/lib/corrected.mjs";
import { PERSON, Session, removeAll, sleep } from "../X-05/lib/session.mjs";

const HANDLE = "abcdefghijklmnop";
const PREFIX = `/s/${HANDLE}`;
const COMMON = new Set(["date", "content-type", "content-length", "connection", "etag", "last-modified", "vary",
  "accept-ranges", "keep-alive", "transfer-encoding", "server", "upgrade", "sec-websocket-accept"]);

// A session at the Studio's own host under a prefix. `base` is what the
// product is told; without it the bridge takes the prefix away.
const under = (type, base) => ({ type, prefix: PREFIX, base });

const CASES = {
  "terminal on 443": { type: "terminal", port: 443 },
  "code-server on 443": { type: "code-server", port: 443 },
  "jupyterlab on 443": { type: "jupyterlab", port: 443 },
  "jupyterlab frames": { type: "jupyterlab", frames: true },
  "terminal under a prefix": under("terminal"),
  "code-server under a prefix": under("code-server"),
  "jupyterlab under a prefix, taken away": under("jupyterlab"),
  "jupyterlab under a prefix, base_url set": under("jupyterlab", `${PREFIX}/`),
};

async function run(name, { type, port, prefix, base, frames }, tls) {
  const result = { case: name };
  const session = new Session(type, { port, handle: HANDLE, baseUrl: base,
    definition: CORRECTED[type], proxy: { prefix: prefix ?? "", stripPrefix: !base } });
  if (prefix) {
    session.host = "studio.test";
    session.browserHost = `studio.test:${session.port}`;
    session.origin = `https://${session.browserHost}`;
    // Jupyter asks for the redirect target with the base included.
    if (base) session.definition.entry = `${prefix}/lab`;
  }
  session.prepare();
  writeWorkspace(PERSON.uid, PERSON.gid);
  let browser;
  try {
    await session.start(tls);
    const opened = await openBrowser(tls.home, session);
    browser = opened.browser;
    const page = await opened.context.newPage();
    const seen = watchPage(page);
    // The pages address the product from its root; under a prefix from there.
    const place = { origin: session.origin + (prefix ?? "") };
    await page.goto(`${place.origin}/`, { waitUntil: "load" });
    result.entry = page.url().replace(session.origin, "").replace(/folder=.*/, "folder=...");
    const actions = ACTIONS[type];
    try {
      await actions.open(page, place);
      result.works = type.startsWith("jupyter") ? await actions.run(page, 0) : `shell ${await actions.shell(page, "shell-1")}`;
      if (type === "code-server") result.preview = await actions.preview(page);
    } catch (error) {
      result.works = `no: ${String(error).split("\n")[0].slice(0, 160)}`;
      await page.screenshot({ path: `/tmp/x06-${name.replaceAll(/\W+/g, "-")}.png` });
    }
    if (frames) {
      // A page of the workspace: in the viewer, and in a tab of its own.
      await page.goto(`${place.origin}/lab/tree/page.html`, { waitUntil: "load" });
      await sleep(8000);
      const pictures = [];
      for (const frame of page.frames().slice(1)) {
        pictures.push(await frame.evaluate(() => [document.querySelector("h1")?.textContent, document.querySelector("img")?.naturalWidth]).catch(() => null));
      }
      result.viewer = { frames: page.frames().slice(1).map((f) => f.url().replace(session.origin, "").slice(0, 60)), pictures };
      const tab = await opened.context.newPage();
      const answer = await tab.goto(`${place.origin}/files/page.html`, { waitUntil: "load" });
      await sleep(1000);
      result.ownTab = { title: await tab.title(), policy: answer.headers()["content-security-policy"] };
    }
    const log = session.proxy.log;
    result.refusedByProxy = log.filter((e) => e.refused?.includes(".")).map((e) => `${e.path.slice(0, 80)} ${e.refused} (site ${e.site}, dest ${e.dest})`);
    result.notFound = [...new Set(log.filter((e) => e.status === 404).map((e) => e.path.split("?")[0]))].slice(0, 8);
    const headers = log.flatMap((e) => e.productHeaders ?? []);
    result.setCookie = [...new Set(headers.filter(([n]) => n.toLowerCase() === "set-cookie").map(([, v]) => v.replace(/=("[^"]*"|[^;]*)/, "=...").replace(/expires=[^;]*/i, "expires=...")))];
    result.browserCookies = (await opened.context.cookies()).filter((c) => !c.name.startsWith("__Host-")).map((c) => `${c.name} ${c.domain} ${c.path} secure=${c.secure} httpOnly=${c.httpOnly} ${c.sameSite}`);
    result.responseHeaders = Object.fromEntries([...new Set(headers.map(([n]) => n.toLowerCase()))].filter((n) => !COMMON.has(n) && n !== "set-cookie")
      .map((n) => [n, [...new Set(headers.filter(([h]) => h.toLowerCase() === n).map(([, v]) => v.slice(0, 120)))].slice(0, 4)]));
    result.subprotocols = [...new Set(log.filter((e) => e.upgrade).flatMap((e) => (e.productHeaders ?? []).filter(([n]) => n.toLowerCase() === "sec-websocket-protocol").map(([, v]) => v)))];
    result.exceptions = seen.errors.slice(0, 3);
  } catch (error) {
    result.failed = String(error).slice(0, 400);
  } finally {
    await browser?.close();
    await session.stop();
  }
  return result;
}

const dir = fs.mkdtempSync("/tmp/x06-");
const tls = makeCertificates(dir);
const names = process.argv.length > 2 ? process.argv.slice(2) : Object.keys(CASES);
fs.mkdirSync(new URL("output/", import.meta.url), { recursive: true });
for (const name of names) {
  removeAll();
  const result = await run(name, CASES[name], tls);
  console.log(JSON.stringify(result, null, 1));
  fs.writeFileSync(new URL(`output/${name.replaceAll(/\W+/g, "-")}.json`, import.meta.url), `${JSON.stringify(result, null, 1)}\n`);
}
fs.rmSync(dir, { recursive: true });
removeAll();
