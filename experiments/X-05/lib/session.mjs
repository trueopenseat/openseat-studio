// Starts one session as the design describes it: a private runtime directory,
// the agent and the product as one ordinary account, the Studio's end of the
// channel as another, and the content proxy in front.
//
// Run as root on a host whose accounts PERSON and OTHER have no processes.

import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { ContentProxy } from "./proxy.mjs";

export { sleep };
export const PRODUCTS = process.env.PRODUCTS ?? "/products";
const CHANNEL = process.env.CHANNEL ?? "target/release";
export const PERSON = { uid: 1000, gid: 1000, name: "ubuntu" };
export const OTHER = { uid: 102, gid: 104, name: "postgres" };
const ROOT = "/dev/shm/openseat-x05";
export const HOME = `${ROOT}/home`;
export const WORKSPACE = `${HOME}/workspace`;

const JUPYTER = [
  "--no-browser", "--ServerApp.sock={socket}", "--ServerApp.sock_mode=0600",
  "--ServerApp.root_dir={workspace}", "--ServerApp.base_url={base_url}",
  "--ServerApp.default_url={entry_path}", "--ServerApp.allow_remote_access=False",
  "--ServerApp.local_hostnames=['{session_host}']", "--ServerApp.allow_origin=",
  "--ServerApp.allow_origin_pat=", "--ServerApp.shutdown_no_activity_timeout=0",
  "--MappingKernelManager.cull_idle_timeout=0",
];
const jupyter = (sub, entry) => ({
  command: ["jupyter", sub, ...JUPYTER], entry, ready: "/api/status", timeout: 120,
  env: { JUPYTER_TOKEN_FILE: "{runtime_dir}/bridge.secret" }, token: true,
});

// The command lines of the type definitions, one array element per argument.
export const TYPES = {
  "code-server": {
    command: ["code-server", "--socket", "{socket}", "--socket-mode", "0600", "--auth", "none",
      "--config", "{runtime_dir}/code-server.yaml", "--disable-telemetry", "--disable-update-check",
      "--disable-proxy", "--user-data-dir", "{local_state}/code-server",
      "--extensions-dir", "{local_state}/code-server/extensions", "{workspace}"],
    env: { EXTENSIONS_GALLERY: '{"serviceUrl":"","itemUrl":""}' },
    entry: "/", ready: "/healthz", timeout: 60,
  },
  jupyterlab: jupyter("lab", "/lab"),
  "jupyter-notebook": jupyter("notebook", "/tree"),
  terminal: {
    command: ["ttyd", "-i", "{socket}", "-O", "-W", "-w", "{workspace}",
      "env", "DBUS_SESSION_BUS_ADDRESS=none", "tmux", "-u", "-S", "{runtime_dir}/tmux.sock", "-f", "/dev/null",
      "start-server", ";", "set-option", "-g", "prefix", "None", ";", "set-option", "-g", "status", "off",
      ";", "set-option", "-g", "mouse", "on", ";", "set-option", "-s", "escape-time", "10",
      ";", "set-option", "-g", "history-limit", "50000",
      ";", "set-option", "-g", "default-terminal", "screen-256color",
      ";", "new-session", "-A", "-s", "studio", "env", "-u", "TMUX", "-u", "TMUX_PANE",
      "-u", "DBUS_SESSION_BUS_ADDRESS", "{shell}", "-l"],
    env: {}, entry: "/", ready: "/", timeout: 30,
  },
};

export const asPerson = (account) => ["setpriv", `--reuid=${account.uid}`, `--regid=${account.gid}`,
  "--clear-groups", "--"];

export function personEnvironment(handle) {
  return {
    [MARK]: `${RUN}:${handle}`,
    HOME, USER: PERSON.name, LOGNAME: PERSON.name, SHELL: "/bin/bash", LANG: "C.UTF-8",
    PATH: `${PRODUCTS}/bin:${PRODUCTS}/jupyter/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
    XDG_RUNTIME_DIR: `${ROOT}/user-${PERSON.uid}`,
  };
}

// A variable that every process of this run inherits. The machine may have other
// processes of the same account, and those are never counted or stopped.
const RUN = `${process.pid}-${Date.now()}`;
const MARK = "OPENSEAT_EXPERIMENT_RUN";

// The processes of this run, or of one of its sessions, with their arguments.
export function processes(handle = "", account = PERSON) {
  const found = [];
  for (const pid of fs.readdirSync("/proc").filter((n) => /^\d+$/.test(n))) {
    try {
      if (fs.statSync(`/proc/${pid}`).uid !== account.uid) continue;
      const marks = fs.readFileSync(`/proc/${pid}/environ`, "utf8").split("\0").filter((v) => v.startsWith(`${MARK}=`));
      if (!marks.some((v) => v.startsWith(`${MARK}=${RUN}:${handle}`))) continue;
      const args = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter(Boolean);
      if (args.length > 0) found.push({ pid: Number(pid), args });
    } catch { /* it ended while it was read */ }
  }
  return found;
}

// The listeners of the account in this network namespace.
export function listeners(account = PERSON) {
  const tcp = ["tcp", "tcp6"].filter((t) => fs.existsSync(`/proc/net/${t}`)).flatMap((table) => fs.readFileSync(`/proc/net/${table}`, "utf8")
    .split("\n").slice(1).map((l) => l.trim().split(/\s+/))
    .filter((f) => f[3] === "0A" && Number(f[7]) === account.uid).map((f) => f[1]));
  const inodes = new Set();
  for (const { pid } of processes("", account)) {
    try {
      for (const fd of fs.readdirSync(`/proc/${pid}/fd`)) {
        const match = /^socket:\[(\d+)\]$/.exec(fs.readlinkSync(`/proc/${pid}/fd/${fd}`));
        if (match) inodes.add(match[1]);
      }
    } catch { /* gone */ }
  }
  const unix = fs.readFileSync("/proc/net/unix", "utf8").split("\n").slice(1)
    .map((l) => l.trim().split(/\s+/))
    .filter((f) => f[3] === "00010000" && inodes.has(f[6])).map((f) => f[7] ?? "(unnamed)");
  return { tcp, unix };
}

export function probe(socketPath, requestPath, headers = {}, account = null) {
  if (account) {
    const code = `const s=require("net").connect(process.argv[1]);s.on("connect",()=>{console.log("connected");process.exit()});s.on("error",e=>{console.log(e.code);process.exit()})`;
    const [program, ...args] = [...asPerson(account), process.execPath, "-e", code, socketPath];
    return execFileSync(program, args, { cwd: "/", encoding: "utf8" }).trim();
  }
  return new Promise((done) => {
    const request = http.get({ socketPath, path: requestPath, headers, agent: false }, (response) => {
      let body = "";
      response.on("data", (d) => { body += d; }).on("end", () => done({ status: response.statusCode, body, headers: response.headers }));
    });
    request.on("error", (error) => done({ status: 0, error: error.code }));
  });
}

export class Session {
  constructor(type, options = {}) {
    this.type = type;
    this.definition = { ...TYPES[type], ...options.definition };
    this.options = options;
    this.handle = options.handle ?? "abcdefghijklmnop";
    this.host = `${this.handle}.content.test`;
    this.port = options.port ?? 8443;
    this.browserHost = this.port === 443 ? this.host : `${this.host}:${this.port}`;
    this.origin = `https://${this.browserHost}`;
    this.runtimeDir = `${ROOT}/s/${this.handle}-g1`;
    this.socket = `${this.runtimeDir}/product.sock`;
    this.agentSocket = `${ROOT}/agent/${this.handle}.sock`;
    this.front = `${ROOT}/agent/${this.handle}-front.sock`;
    this.secret = this.definition.token ? randomBytes(32).toString("hex") : null;
    this.children = {};
    this.output = "";
  }

  // Creates the directories; a session that starts again keeps the home.
  prepare() {
    fs.mkdirSync(`${ROOT}/s`, { recursive: true, mode: 0o711 });
    fs.mkdirSync(`${ROOT}/agent`, { recursive: true, mode: 0o711 });
    for (const [dir, mode] of [[ROOT, 0o711], [`${ROOT}/s`, 0o711], [`${ROOT}/agent`, 0o711]]) fs.chmodSync(dir, mode);
    for (const dir of [HOME, WORKSPACE, this.runtimeDir, `${ROOT}/user-${PERSON.uid}`]) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.chownSync(dir, PERSON.uid, PERSON.gid);
    }
    this.agentSecret = `${this.runtimeDir}/bootstrap`;
    fs.writeFileSync(this.agentSecret, "oss_agc_test\n", { mode: 0o600 });
    fs.chownSync(this.agentSecret, PERSON.uid, PERSON.gid);
    if (this.secret) {
      const file = `${this.runtimeDir}/bridge.secret`;
      fs.writeFileSync(file, this.secret, { mode: 0o600 });
      fs.chownSync(file, PERSON.uid, PERSON.gid);
    }
  }

  expand(text) {
    const values = { socket: this.socket, runtime_dir: this.runtimeDir, workspace: WORKSPACE, home: HOME,
      local_state: `${HOME}/.local/share`, session_host: this.host, shell: "/bin/bash",
      entry_path: this.definition.entry, base_url: this.options.baseUrl ?? "/" };
    return text.replace(/\{(\w+)\}/g, (token, name) => values[name] ?? token);
  }

  startStudio() {
    for (const file of [this.agentSocket, this.front]) fs.rmSync(file, { force: true });
    this.children.studio = spawn(`${CHANNEL}/studio`,
      [this.agentSocket, this.front, this.socket, this.agentSecret], { stdio: ["ignore", "ignore", "pipe"] });
    this.children.studio.stderr.on("data", (d) => { this.channelLog = (this.channelLog ?? "") + d; });
  }

  startAgent() {
    const [program, ...args] = [...asPerson(PERSON), `${CHANNEL}/agent`, `unix:${this.agentSocket}`,
      this.runtimeDir, this.agentSecret];
    this.children.agent = spawn(program, args, { cwd: "/", env: personEnvironment(this.handle), stdio: ["ignore", "ignore", "pipe"] });
    this.children.agent.stderr.on("data", (d) => { this.agentLog = (this.agentLog ?? "") + d; });
  }

  startProduct() {
    const command = this.definition.command.map((a) => this.expand(a));
    const env = { ...personEnvironment(this.handle), ...Object.fromEntries(
      Object.entries(this.definition.env).map(([n, v]) => [n, this.expand(v)])) };
    const [program, ...args] = [...asPerson(PERSON), ...command];
    this.command = command;
    const child = spawn(program, args, { cwd: WORKSPACE, env, stdio: ["ignore", "pipe", "pipe"] });
    child.exited = new Promise((done) => child.on("exit", (code, signal) => done({ code, signal })));
    child.stdout.on("data", (d) => { this.output += d; });
    child.stderr.on("data", (d) => { this.output += d; });
    this.children.product = child;
  }

  // The readiness of the agent: socket, owner, mode 0600, then the probe.
  async waitReady() {
    const started = Date.now();
    const deadline = started + this.definition.timeout * 1000;
    const headers = { host: this.browserHost, ...(this.secret ? { authorization: `token ${this.secret}` } : {}) };
    while (Date.now() < deadline) {
      try {
        const file = fs.lstatSync(this.socket);
        this.firstMode ??= (file.mode & 0o777).toString(8);
        if (file.isSocket() && file.uid === PERSON.uid) {
          fs.chmodSync(this.socket, 0o600);
          const base = (this.options.baseUrl ?? "/").replace(/\/$/, "");
          const answer = await probe(this.socket, base + this.definition.ready, headers);
          if (answer.status >= 200 && answer.status < 400) return (Date.now() - started) / 1000;
        }
      } catch { /* not there yet */ }
      if (this.children.product.exitCode !== null) break;
      await sleep(200);
    }
    throw new Error(`${this.type} did not become ready:\n${this.output}`);
  }

  // The content proxy, which a test may close and start again.
  async startProxy() {
    this.proxy = new ContentProxy({ origin: this.origin, host: this.browserHost, front: this.front,
      secret: this.secret, tls: this.tls, ...this.options.proxy });
    await this.proxy.listen(this.port);
  }

  async start(tls) {
    this.tls = tls;
    this.prepare();
    this.startStudio();
    await waitFor(() => fs.existsSync(this.front));
    fs.chmodSync(this.agentSocket, 0o666);
    fs.chmodSync(this.front, 0o600);
    this.startAgent();
    this.startProduct();
    this.readyAfter = await this.waitReady();
    await this.startProxy();
    return this;
  }

  async stop() {
    this.proxy?.close();
    const { product, agent, studio } = this.children;
    if (product && product.exitCode === null) {
      product.kill("SIGTERM");
      await Promise.race([product.exited, sleep(10000)]);
    }
    this.left = processes(this.handle).filter(({ pid }) => pid !== agent?.pid);
    // What the object of the backend does at a stop: nothing is left.
    for (const { pid } of processes(this.handle)) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } }
    studio?.kill();
    await sleep(300);
    fs.rmSync(this.runtimeDir, { recursive: true, force: true });
  }
}

export async function waitFor(condition, seconds = 10, what = "a condition") {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const value = await condition();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`waited ${seconds} s for ${what}`);
    await sleep(100);
  }
}

export function removeAll() {
  fs.rmSync(ROOT, { recursive: true, force: true });
}

export const at = (name) => path.join(ROOT, name);
