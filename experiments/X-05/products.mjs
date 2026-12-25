// X-05: one product at a time, from its start to its stop.
//
//   node products.mjs TYPE [--as-specified] [--port N]
//
// Without the option the command line has the corrections that the run with it
// showed to be needed (`CORRECTED`).

import fs from "node:fs";
import { ACTIONS, writeWorkspace } from "./lib/pages.mjs";
import { makeCertificates, openBrowser, watchPage } from "./lib/browser.mjs";
import { OTHER, PERSON, Session, listeners, probe, processes, removeAll, sleep, waitFor } from "./lib/session.mjs";
import { CORRECTED } from "./lib/corrected.mjs";

const type = process.argv[2];
const asSpecified = process.argv.includes("--as-specified");
const portAt = process.argv.indexOf("--port");
const port = portAt > 0 ? Number(process.argv[portAt + 1]) : 8443;
const actions = ACTIONS[type];
const jupyterSocket = /^\/api\/kernels\/.*\/channels/;
const MAIN_SOCKET = { terminal: /^\/ws/, "code-server": /reconnectionToken/, jupyterlab: jupyterSocket, "jupyter-notebook": jupyterSocket };
const result = { type, commandLine: asSpecified ? "as specified" : "corrected" };
const note = (name, value) => { result[name] = value; console.log(`${name}:`, JSON.stringify(value)); };
const short = (list) => list.map((p) => p.replace("/dev/shm/openseat-x05", "."));
const listening = () => { const { tcp, unix } = listeners(); return { tcp: tcp.length, unix: short(unix) }; };

removeAll();
const certificates = fs.mkdtempSync("/tmp/x05-");
const tls = makeCertificates(certificates);
const session = new Session(type, { port, definition: asSpecified ? {} : CORRECTED[type] });
let browser;
try {
  session.prepare();
  writeWorkspace(PERSON.uid, PERSON.gid);
  await session.start(tls);
  note("command", session.command.map((a) => a.replaceAll("/dev/shm/openseat-x05", ".")));
  note("readyAfterSeconds", session.readyAfter);
  note("socketMode", { asCreated: session.firstMode, whenReady: (fs.statSync(session.socket).mode & 0o777).toString(8) });
  note("listenersAfterStart", listening());

  const opened = await openBrowser(tls.home, session);
  browser = opened.browser;
  let page = await opened.context.newPage();
  const seen = watchPage(page);
  const first = await page.goto(session.origin + session.definition.entry, { waitUntil: "load" });
  note("entry", { status: first.status(), url: page.url().replace(session.origin, "") });

  const isJupyter = type.startsWith("jupyter");
  await actions.open(page, session);
  if (isJupyter) note("kernel", { first: await actions.run(page, 0), second: await actions.run(page, 1) });
  else {
    note("shell", await actions.shell(page, "shell-1"));
    await actions.edit(page, session);
    note("fileSaved", true);
  }
  if (type === "code-server") note("preview", await actions.preview(page).catch((e) => String(e)));
  await page.screenshot({ path: `${certificates}/1.png` });
  note("listenersInUse", listening());

  // A reload keeps the shell or the kernel.
  await page.reload({ waitUntil: "load" });
  await actions.open(page, session);
  if (isJupyter) note("kernelAfterReload", await actions.run(page, 1));
  else note("shellAfterReload", await actions.shell(page, "shell-2"));

  // The proxy ends the sockets and stays reachable: does the page come back?
  const back = {};
  const mainSockets = () => session.proxy.log.filter((e) => e.upgrade && e.status === 101 && MAIN_SOCKET[type].test(e.path)).length;
  for (const [name, code] of [["1012", 1012], ["1011", 1011], ["1008", 1008], ["lost", null], ["1001", 1001]]) {
    const upgrades = mainSockets();
    session.proxy.drop(code);
    back[`after ${name}`] = await waitFor(() => mainSockets() > upgrades, 10, "a new socket").then(() => true, () => false);
    if (!back[`after ${name}`]) {
      await page.reload({ waitUntil: "load" });
      await actions.open(page, session);
    }
    await sleep(1000);
  }
  note("reconnectsByItself", back);

  // A restart of the Studio: the proxy is away for five seconds.
  const before = session.proxy.log;
  session.proxy.close();
  const restartAt = Date.now();
  await sleep(5000);
  await session.startProxy();
  await sleep(isJupyter ? 15000 : 12000);
  if (type === "terminal") {
    // ttyd offers the new connection to the person instead of making it.
    const overlay = await page.locator("body").innerText();
    note("afterRestart", { upgradesByItself: session.proxy.log.filter((e) => e.upgrade).length, overlay: overlay.trim().slice(-60) });
    await page.focus(".xterm-helper-textarea");
    await page.keyboard.press("Enter");
    await sleep(1500);
  }
  if (isJupyter) {
    // JupyterLab may cover the page with a dialog about the lost server.
    const dialog = page.locator(".jp-Dialog-content");
    const shown = (await dialog.count()) ? (await dialog.first().innerText()).replaceAll("\n", " ").slice(0, 160) : null;
    if (shown) await page.locator(".jp-Dialog button").last().click();
    note("dialogAfterRestart", shown);
    const cell = await actions.run(page, 1).catch((e) => String(e).slice(0, 80));
    note("kernelAfterRestart", { cell, status: (await page.locator("body").innerText()).match(/\| (\w+)\n/)?.[1] });
  }
  else note("shellAfterRestart", await actions.shell(page, "shell-3"));

  if (isJupyter) {
    await actions.edit(page, session);
    note("fileSaved", true);
    await actions.openTerminal(page, session);
    note("shell", await actions.shell(page, "shell-1"));
    await page.reload({ waitUntil: "load" });
    await sleep(1500);
    note("shellAfterReload", await actions.shell(page, "shell-2"));
    session.proxy.drop(1012);
    await sleep(5000);
    note("shellAfterDrop", await actions.shell(page, "shell-3"));
  }

  // Header names with an underscore, from a script in the page.
  await page.evaluate(() => fetch("/?lookalike", { headers: { X_OpenSeat_Studio_User: "a", X_Forwarded_Host: "b", X_Real_IP: "c",
    Sec_WebSocket_Extensions: "d", Content_Length: "1", My_Own_Header: "e" } }));
  const lookalike = session.proxy.log.find((e) => e.path.includes("lookalike"));
  note("underscoreNamesForwarded", lookalike.sentNames.filter((n) => n.includes("_") || n.startsWith("x-")));

  const log = [...before, ...session.proxy.log];
  const sockets = log.filter((e) => e.upgrade && e.status === 101);
  note("extensions", { sockets: sockets.length, offeredByBrowser: [...new Set(sockets.map((e) => e.offered))],
    forwarded: sockets.filter((e) => e.sentNames.includes("sec-websocket-extensions")).length,
    chosenByProduct: sockets.filter((e) => e.productHeaders.some(([n]) => n.toLowerCase() === "sec-websocket-extensions")).length,
    closedWith1002: sockets.filter((e) => e.socket.code === 1002).length, largestMessage: Math.max(...sockets.map((e) => e.socket.largest ?? 0)) });
  note("refusedByProxy", log.filter((e) => e.refused?.includes(".")).map((e) => `${e.method} ${e.path} ${e.refused}`));
  note("productErrors", [...new Set(log.filter((e) => e.status >= 400 && !e.refused?.includes(".")).map((e) => `${e.status} ${e.method} ${e.path.split("?")[0]}`))]);
  const failures = log.filter((e) => e.status === 503);
  if (failures.length > 0) note("channelFailures", { errors: failures.map((e) => `${e.path} ${e.error} ${e.at}`), restartAt, agent: session.agentLog?.slice(-600), studio: session.channelLog?.slice(-600) });
  note("studioCookiesAtProduct", log.reduce((n, e) => n + e.studioCookies, 0));
  note("browser", { failed: seen.failed.length, exceptions: seen.errors, external: [...new Set(seen.external)] });

  note("otherAccount", { productSocket: probe(session.socket, "/", {}, OTHER), itself: probe(session.socket, "/", {}, PERSON) });
  if (session.secret) note("withoutToken", (await probe(session.socket, "/api/kernels", { host: session.browserHost })).status);

  // A crash leaves the socket file; the same command starts over it.
  process.kill(session.children.product.pid, "SIGKILL");
  await session.children.product.exited;
  // A process that the product left behind may still answer on the socket.
  const killed = Date.now();
  await sleep(1500);
  await waitFor(async () => (await probe(session.socket, "/")).status === 0, 15, "the end of the old listener");
  note("afterCrash", { silentAfterSeconds: Math.round((Date.now() - killed) / 1000), socketLeft: fs.existsSync(session.socket), stillRunning: processes().map((p) => p.args[0].split("/").pop()) });
  session.startProduct();
  note("startOverStaleSocket", await session.waitReady().catch((e) => String(e).slice(0, 300)));
  await page.close();
  page = await opened.context.newPage();
  await page.goto(session.origin + session.definition.entry, { waitUntil: "load" });
  await actions.open(page, session);
  if (!isJupyter) note("shellAfterCrash", await actions.shell(page, "shell-4"));

  // The stop: the signal to the product, and what it leaves for the backend.
  const product = session.children.product;
  const asked = Date.now();
  product.kill("SIGTERM");
  note("stop", { ...(await Promise.race([product.exited, sleep(10000).then(() => ({ signal: "none in 10 s" }))])), seconds: (Date.now() - asked) / 1000 });
  await sleep(5000);
  note("leftAfterStop", processes().filter((p) => p.pid !== session.children.agent.pid).map((p) => p.args.slice(0, 2).join(" ").slice(0, 100)));
} catch (error) {
  note("failed", String(error.stack).slice(0, 1200));
  const page = browser?.contexts()[0]?.pages().at(-1);
  await page?.screenshot({ path: `${certificates}/failed.png` }).catch(() => {});
  console.log("pictures in", certificates);
  process.exitCode = 1;
} finally {
  await browser?.close();
  await session.stop();
  const name = `${type}${asSpecified ? "-as-specified" : ""}`;
  fs.mkdirSync(new URL("output/", import.meta.url), { recursive: true });
  fs.writeFileSync(new URL(`output/${name}.json`, import.meta.url), `${JSON.stringify(result, null, 1)}\n`);
  if (!process.exitCode) fs.rmSync(certificates, { recursive: true });
  removeAll();
}
