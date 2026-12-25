// X-08, the silent job: a computation that prints nothing for three hours, in
// a session of each type, with no browser connected. Each interval notes the
// signals that a session reports and the verdict of the detector on them.
//
//   node silent.mjs DIR JUPYTER_BIN [MINUTES]     > output/silent.json

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import { Product, sleep } from "./product.mjs";

const [dir, jupyterBin, minutes = "180"] = process.argv.slice(2);
const INTERVAL = 30000; // `agent.activity_interval`
const LIMIT = 5; // `idle.cpu_busy_percent`
const globalModules = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
const { chromium } = createRequire(`${globalModules}/`)("playwright");

// A job that needs a fifth of one CPU, so that other work of the host is not
// slowed. It says nothing, and leaves a file when it ends.
const job = (out) => `
import time
end = time.time() + ${Number(minutes) * 60}
while time.time() < end:
    until = time.process_time() + 0.2
    while time.process_time() < until: pass
    time.sleep(0.8)
open(${JSON.stringify(out)}, "w").write("done")
`;

const jupyter = (sub) => new Product(sub, dir, [
  path.join(jupyterBin, "jupyter"), sub, "--no-browser", "--allow-root", "--ServerApp.sock={socket}", "--ServerApp.root_dir={dir}/work",
  "--IdentityProvider.token=", "--ServerApp.shutdown_no_activity_timeout=0", "--MappingKernelManager.cull_idle_timeout=0",
], { JUPYTER_RUNTIME_DIR: "{dir}/run/j", PYTHONDONTWRITEBYTECODE: "1", PATH: `${jupyterBin}:${process.env.PATH}` });

const products = {
  "code-server": new Product("code-server", dir, ["code-server", "--socket", "{socket}", "--auth", "none", "--config", "{dir}/run/c.yaml",
    "--disable-telemetry", "--disable-update-check", "--disable-proxy", "--user-data-dir", "{dir}/state", "--session-socket", "{dir}/run/s.sock",
    "--vscode-option", "agent-host-path=/dev/null/off", "{dir}/work"],
  { EXTENSIONS_GALLERY: '{"serviceUrl":"","itemUrl":""}', VSCODE_SKIP_BUILTIN_EXTENSIONS: "GitHub.copilot-chat" }),
  terminal: new Product("terminal", dir, ["ttyd", "-i", "{socket}", "-O", "-W", "-w", "{dir}/work", "tmux", "-u", "-S", "{dir}/run/tmux.sock",
    "-f", "/dev/null", "new-session", "-A", "-s", "studio", "/bin/bash", "-l"]),
  jupyterlab: jupyter("lab"),
  "jupyter-notebook": jupyter("notebook"),
};
const ready = { "code-server": "/healthz", terminal: "/", jupyterlab: "/api/status", "jupyter-notebook": "/api/status" };
fs.mkdirSync(path.join(products["code-server"].dir, "state/User"), { recursive: true });
fs.writeFileSync(path.join(products["code-server"].dir, "state/User/settings.json"), '{"security.workspace.trust.enabled":false,"telemetry.telemetryLevel":"off"}');

const json = async (product, url) => JSON.parse((await product.get(url)).body);
const signals = {
  "code-server": async (p) => ({ busy: null, own: (await json(p, "/healthz")).lastHeartbeat }),
  terminal: async () => ({ busy: null, own: null }),
};
signals.jupyterlab = signals["jupyter-notebook"] = async (p) => {
  const kernels = await json(p, "/api/kernels?no_track_activity=1");
  const status = await json(p, "/api/status?no_track_activity=1");
  return { busy: kernels.some((k) => k.execution_state === "busy"), own: Date.parse(status.last_activity) };
};

async function begin(browser, name, product) {
  const out = path.join(product.dir, "done");
  if (name.startsWith("jupyter")) {
    // The server compares this cookie with the header, against forged requests.
    const kernel = await new Promise((done, fail) => {
      const body = JSON.stringify({ name: "python3" });
      const request = http.request({ socketPath: product.socket, method: "POST", path: "/api/kernels",
        headers: { "content-type": "application/json", "content-length": body.length, cookie: "_xsrf=x", "x-xsrftoken": "x" } }, (answer) => {
        let text = "";
        answer.on("data", (d) => { text += d; });
        answer.on("end", () => (answer.statusCode === 201 ? done(JSON.parse(text)) : fail(new Error(`${answer.statusCode} ${text}`))));
      });
      request.on("error", fail).end(body);
    });
    const socket = new WebSocket(`${product.origin.replace("http", "ws")}/api/kernels/${kernel.id}/channels`);
    await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail; });
    await sleep(3000);
    socket.send(JSON.stringify({ channel: "shell", parent_header: {}, metadata: {}, buffers: [],
      header: { msg_id: "1", msg_type: "execute_request", username: "", session: "x", version: "5.3", date: new Date().toISOString() },
      content: { code: job(out), silent: false, store_history: true, user_expressions: {}, allow_stdin: false, stop_on_error: true } }));
    await sleep(3000);
    socket.close();
    return;
  }
  fs.writeFileSync(path.join(product.dir, "work/job.py"), job(out));
  const page = await (await browser.newContext()).newPage();
  await page.goto(product.origin, { waitUntil: "load" });
  if (name === "code-server") {
    await page.locator(".monaco-workbench").waitFor();
    await sleep(8000);
    await page.keyboard.press("Control+Backquote");
  }
  await page.locator(".xterm-helper-textarea").first().waitFor();
  await sleep(4000);
  await page.keyboard.type("python3 job.py", { delay: 30 });
  await page.keyboard.press("Enter");
  await sleep(2000);
  await page.close();
}

const samples = [];
const browser = await chromium.launch({ args: ["--no-sandbox"] });
try {
  for (const [name, product] of Object.entries(products)) {
    product.start();
    await product.ready(ready[name], 180);
    await product.relay();
    await begin(browser, name, product);
    product.begun = Date.now();
    console.error(new Date().toISOString(), name, "runs its job");
  }
  await browser.close();
  // Two minutes for what follows the end of a page, then until ten minutes
  // after the last job.
  await sleep(Math.min(120000, Number(minutes) * 6000));
  const last = Date.now() + Number(minutes) * 60000 + Math.min(600000, Number(minutes) * 60000);
  const before = Object.fromEntries(Object.entries(products).map(([n, p]) => [n, [Date.now(), p.cpu()]]));
  while (Date.now() < last) {
    await sleep(INTERVAL);
    for (const [name, product] of Object.entries(products)) {
      const now = Date.now();
      const cpu = product.cpu();
      const percent = ((cpu - before[name][1]) / (now - before[name][0])) * 1e5;
      before[name] = [now, cpu];
      const signal = await signals[name](product).catch((e) => ({ error: String(e) }));
      samples.push({ name, at: now, job: !fs.existsSync(path.join(product.dir, "done")) && now < product.begun + Number(minutes) * 60000 + 60000,
        cpu: Number(percent.toFixed(2)), ...signal, idle: !(percent > LIMIT || signal.busy === true) });
    }
  }
} finally {
  await browser.close();
  await Promise.all(Object.values(products).map((p) => p.child && p.stop().catch((e) => console.error(String(e)))));
}
const finished = Object.fromEntries(Object.entries(products).map(([n, p]) => {
  const file = path.join(p.dir, "done");
  return [n, fs.existsSync(file) ? (fs.statSync(file).mtimeMs - p.begun) / 60000 : null];
}));
console.log(JSON.stringify({ date: new Date().toISOString().slice(0, 10), minutes: Number(minutes), finishedAfterMinutes: finished, samples }));
