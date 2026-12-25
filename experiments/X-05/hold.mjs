// X-05: WebSockets that stay open, for all four types at the same time, and a
// terminal whose command of five minutes ends while no browser is connected.
//
//   node hold.mjs [SECONDS [TYPE...]]      600 seconds and all by default;
//                                         the second `terminal` is the one that is left

import fs from "node:fs";
import { makeCertificates, openBrowser } from "./lib/browser.mjs";
import { CORRECTED } from "./lib/corrected.mjs";
import { ACTIONS, writeWorkspace } from "./lib/pages.mjs";
import { PERSON, Session, listeners, processes, removeAll, sleep } from "./lib/session.mjs";

const SECONDS = Number(process.argv[2] ?? 600);
const types = process.argv.length > 3 ? process.argv.slice(3) : ["terminal", "code-server", "jupyterlab", "jupyter-notebook", "terminal"];
const COMMAND = Math.round(SECONDS / 2);
const certificates = fs.mkdtempSync("/tmp/x05-");
const tls = makeCertificates(certificates);
const cgroup = (pid) => fs.readFileSync(`/proc/${pid}/cgroup`, "utf8").trim();
removeAll();

const letters = "abcdefghijklmnopqrstuvwxyz";
const sessions = [];
async function begin(type, index) {
  const session = new Session(type, { port: 8450 + index, handle: letters.slice(index, index + 16), definition: CORRECTED[type] });
  session.prepare();
  if (sessions.length === 0) writeWorkspace(PERSON.uid, PERSON.gid);
  await session.start(tls);
  sessions.push(session);
  const { browser, context } = await openBrowser(tls.home, session);
  const page = await context.newPage();
  await page.goto(session.origin + session.definition.entry, { waitUntil: "load" });
  await ACTIONS[type].open(page, session);
  return { session, browser, context, page, use: (step) => type.startsWith("jupyter")
    ? ACTIONS[type].run(page, step) : ACTIONS[type].shell(page, step ? `held-${index}` : "shell-1") };
}

async function hold(type, held) {
  const { session, use } = held;
  const first = await use(0);
  const open = [...session.proxy.sockets];
  const upgrades = session.proxy.log.filter((e) => e.upgrade).length;
  await sleep(SECONDS * 1000);
  const result = { type, seconds: SECONDS, first, sockets: open.map((p) => ({
    path: p.path.split("?")[0].replace(/[0-9a-f-]{36}/, "ID"), stillOpen: session.proxy.sockets.has(p),
    pongs: { browser: p.near.pongs, product: p.far.pongs }, pingsOfProduct: p.far.pings })),
  newUpgrades: session.proxy.log.filter((e) => e.upgrade).length - upgrades };
  // What the page shows by itself after this time, before anyone touches it.
  const dialog = held.page.locator(".jp-Dialog-content");
  if (await dialog.count()) {
    result.dialog = (await dialog.first().innerText()).replaceAll("\n", " ").slice(0, 160);
    await held.page.locator(".jp-Dialog button").last().click();
  }
  result.after = await use(1).catch(async (e) => {
    await held.page.screenshot({ path: `/tmp/hold-${type}.png` });
    return `failed: ${String(e).slice(0, 200)}`;
  });
  return result;
}

async function away(held) {
  const { session, page, context } = held;
  const shell = await ACTIONS.terminal.shell(page, "away-1");
  await page.keyboard.type(`sleep ${COMMAND}; echo finished-$$-$((6*7))`);
  await page.keyboard.press("Enter");
  await sleep(1000);
  await page.close();
  await sleep((COMMAND + 10) * 1000);
  const open = session.proxy.sockets.size;
  const again = await context.newPage();
  await again.goto(session.origin + "/", { waitUntil: "load" });
  await ACTIONS.terminal.open(again);
  await sleep(1000);
  const shown = (await ACTIONS.terminal.text(again)).includes(`finished-${shell}-42`);
  const tmux = processes(session.handle).filter((p) => p.args[0].startsWith("tmux")).map((p) => p.pid);
  const groups = [session.children.agent.pid, shell, ...tmux].map(cgroup);
  return { type: "terminal, away", commandSeconds: COMMAND, socketsWhileAway: open, outputShown: shown, shell,
    shellAfter: await ACTIONS.terminal.shell(again, "away-2"), oneCgroup: new Set(groups).size === 1 };
}

const started = [];
try {
  // One after another, because they share the workspace and the processor.
  for (const [index, type] of types.entries()) started.push([type, await begin(type, index)]);
  const results = await Promise.allSettled(started.map(([type, held], i) => (type === "terminal" && i > 0 ? away(held) : hold(type, held))));
  const lines = results.map((r) => JSON.stringify(r.value ?? { failed: String(r.reason).slice(0, 500) }));
  const { tcp } = listeners();
  lines.push(JSON.stringify({ tcpListenersOfPerson: tcp.length }));
  console.log(lines.join("\n"));
  fs.writeFileSync(new URL(`output/hold${process.argv.length > 3 ? `-${process.argv.slice(3).join("-")}` : ""}.jsonl`, import.meta.url), `${lines.join("\n")}\n`);
} finally {
  for (const [, held] of started) await held.browser.close();
  for (const session of sessions) await session.stop();
  fs.rmSync(certificates, { recursive: true });
  removeAll();
}
