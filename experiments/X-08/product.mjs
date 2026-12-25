// One product on a Unix socket, in a CPU accounting group of its own, and a
// relay in front of it that notes the size of each message the browser sends.
// Of a message it notes no content: the size, the kind of socket, and the first
// byte, which names the kind of message in the protocol of the editor.
//
// Run as root: the group is made below the cgroup v1 controller `cpuacct`.

import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const GROUPS = "/sys/fs/cgroup/cpuacct";

export class Product {
  constructor(name, dir, command, env = {}) {
    this.name = name;
    this.dir = path.join(dir, name);
    this.socket = path.join(this.dir, "run", "p.sock");
    this.group = path.join(GROUPS, `x08-${process.pid}-${name}`);
    this.command = command;
    this.env = env;
    this.messages = [];
    for (const one of ["run", "home", "work", "state"]) fs.mkdirSync(path.join(this.dir, one), { recursive: true });
  }

  fill(text) {
    return text.replaceAll("{socket}", this.socket).replaceAll("{dir}", this.dir);
  }

  start() {
    fs.mkdirSync(this.group);
    const log = fs.openSync(path.join(this.dir, "log"), "a");
    const env = Object.fromEntries(Object.entries(this.env).map(([k, v]) => [k, this.fill(v)]));
    this.child = spawn("sh", ["-c", `echo $$ > "${this.group}/tasks"; exec "$@"`, "sh", ...this.command.map((a) => this.fill(a))], {
      cwd: path.join(this.dir, "work"),
      env: { PATH: process.env.PATH, HOME: path.join(this.dir, "home"), SHELL: "/bin/bash", LANG: "C.UTF-8", XDG_RUNTIME_DIR: path.join(this.dir, "run"), ...env },
      stdio: ["ignore", log, log],
    });
  }

  // CPU seconds of the whole group since it was made.
  cpu() {
    return Number(fs.readFileSync(path.join(this.group, "cpuacct.usage"), "utf8")) / 1e9;
  }

  get(url, headers = {}) {
    return new Promise((done, fail) => {
      const request = http.get({ socketPath: this.socket, path: url, headers }, (answer) => {
        let body = "";
        answer.on("data", (d) => { body += d; }).on("end", () => done({ status: answer.statusCode, body }));
      });
      request.on("error", fail);
    });
  }

  async ready(url, seconds = 90) {
    for (let i = 0; i < seconds * 2; i += 1) {
      const answer = await this.get(url).catch(() => null);
      if (answer?.status < 500) return;
      await sleep(500);
    }
    throw new Error(`${this.name} is not ready`);
  }

  // With a limit, a larger message ends both hops with 1009, as the Studio does.
  async relay(limit = Infinity) {
    this.server = http.createServer((request, response) => {
      const on = http.request({ socketPath: this.socket, method: request.method, path: request.url, headers: request.headers }, (answer) => {
        response.writeHead(answer.statusCode, answer.rawHeaders);
        answer.pipe(response);
      });
      on.on("error", () => response.destroy());
      request.pipe(on);
    });
    this.server.on("upgrade", (request, browser, head) => {
      const product = net.connect(this.socket);
      const lines = [`${request.method} ${request.url} HTTP/1.1`];
      // The Studio agrees no compression with the browser, so the sizes are
      // those that it would see.
      for (let i = 0; i < request.rawHeaders.length; i += 2) {
        if (request.rawHeaders[i].toLowerCase() !== "sec-websocket-extensions") lines.push(`${request.rawHeaders[i]}: ${request.rawHeaders[i + 1]}`);
      }
      product.write(`${lines.join("\r\n")}\r\n\r\n`);
      const socket = (this.sockets = (this.sockets ?? 0) + 1);
      const read = reader((opcode, size, first) => this.messages.push([Date.now(), socket, opcode, size, first]), limit, () => {
        this.refused = (this.refused ?? 0) + 1;
        browser.end(Buffer.from([0x88, 2, 0x03, 0xf1]));
        product.destroy();
      });
      browser.on("data", (data) => { read(data); if (!product.destroyed) product.write(data); });
      if (head.length) { read(head); product.write(head); }
      product.pipe(browser);
      for (const [one, other] of [[browser, product], [product, browser]]) {
        one.on("error", () => other.destroy());
        one.on("close", () => other.destroy());
      }
    });
    await new Promise((done) => this.server.listen(0, "127.0.0.1", done));
    this.origin = `http://localhost:${this.server.address().port}`;
  }

  async stop() {
    this.server?.close();
    this.server?.closeAllConnections();
    // Only what is in the group that this run made.
    for (const signal of ["SIGTERM", "SIGKILL", "SIGKILL"]) {
      for (const pid of fs.readFileSync(`${this.group}/cgroup.procs`, "utf8").split("\n").filter(Boolean)) {
        try { process.kill(Number(pid), signal); } catch { /* gone */ }
      }
      await sleep(2000);
    }
    fs.rmdirSync(this.group);
  }
}

// Reads the frames that a browser sends, and tells of each whole message.
function reader(tell, limit, refuse) {
  let over = false;
  let unread = Buffer.alloc(0);
  let size = 0;
  let opcode = 0;
  let first = null;
  return (data) => {
    if (over) return;
    unread = Buffer.concat([unread, data]);
    for (;;) {
      if (unread.length < 2) return;
      let length = unread[1] & 0x7f;
      let at = 2;
      if (length === 126) {
        if (unread.length < 4) return;
        length = unread.readUInt16BE(2);
        at = 4;
      } else if (length === 127) {
        if (unread.length < 10) return;
        length = Number(unread.readBigUInt64BE(2));
        at = 10;
      }
      if (size + length > limit) {
        over = true;
        refuse();
        return;
      }
      if (unread.length < at + 4 + length) return;
      const kind = unread[0] & 0x0f;
      if (kind < 8) {
        if (kind !== 0) { opcode = kind; size = 0; first = length ? unread[at + 4] ^ unread[at] : null; }
        size += length;
        if (unread[0] & 0x80) tell(opcode, size, first);
      }
      unread = unread.subarray(at + 4 + length);
    }
  };
}
