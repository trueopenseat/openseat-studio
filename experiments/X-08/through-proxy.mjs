// The case of flood.mjs behind the proxy of the Studio itself: a command in the
// terminal of the editor prints much, and then somebody goes on working.
//
//   STUDIO_COOKIE=... node through-proxy.mjs ADDRESS|SOCKET HOST WORK MEGABYTES CUT FILE
//
// With a CUT above 0, a number of seconds, the network ends once so long after the start
// of the output. The page connects again and sends what was not acknowledged. With a FILE above 0 the page opens a text file
// of so many MB, which it sends to the host of the extensions in one message.
//
// The test `an_editor_prints_much` of the proxy starts it. A browser keeps the
// cookies of the Studio only with TLS and its real host name. So a small front
// here gives each request the cookie, the host and the origin that they would
// have, and passes all bytes behind the handshake on as they are. On the way it
// counts the messages that the browser sends.
//
// The browser is driven by its own protocol and not by Playwright, which is told
// of the content of every frame: that slows the page down, and ends the run with
// ERR_STRING_TOO_LONG at a message of some 100 MB.

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const [address, host, work, megabytes, cut, file] = process.argv.slice(2);
const { chromium } = createRequire(`${execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim()}/`)("playwright");
const [ip, port] = address.split(":");
// The socket of the product itself, to compare.
const target = address.startsWith("/") ? { path: address } : { host: ip, port: Number(port) };
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const open = new Set();
const seen = { sockets: 0, messages: 0, largest: 0, closes: [] };

const changed = (request) => {
  const headers = [];
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    const name = request.rawHeaders[i].toLowerCase();
    if (name === "host") headers.push(["Host", host]);
    else if (name === "origin") headers.push(["Origin", `https://${host}`]);
    else if (name === "cookie") continue;
    else headers.push([request.rawHeaders[i], request.rawHeaders[i + 1]]);
  }
  const own = request.headers.cookie;
  headers.push(["Cookie", own ? `${process.env.STUDIO_COOKIE}; ${own}` : process.env.STUDIO_COOKIE]);
  return headers;
};

// Looks at the heads of the frames that pass, and keeps no payload.
const counter = (message, close) => {
  let head = Buffer.alloc(0);
  let left = 0;
  let size = 0;
  return (data) => {
    let at = 0;
    while (at < data.length) {
      if (left > 0) {
        const step = Math.min(left, data.length - at);
        left -= step;
        at += step;
        continue;
      }
      head = Buffer.concat([head, data.subarray(at, at + 1)]);
      at += 1;
      if (head.length < 2) continue;
      const short = head[1] & 0x7f;
      const more = short === 126 ? 2 : short === 127 ? 8 : 0;
      const whole = 2 + more + (head[1] & 0x80 ? 4 : 0);
      const isClose = (head[0] & 15) === 8;
      if (head.length < whole + (isClose ? Math.min(short, 2) : 0)) continue;
      left = more === 2 ? head.readUInt16BE(2) : more === 8 ? Number(head.readBigUInt64BE(2)) : short;
      if (isClose) {
        close(short >= 2 && !(head[1] & 0x80) ? head.readUInt16BE(whole) : null);
        left -= Math.min(short, 2);
      } else if ((head[0] & 15) < 8) {
        size += left;
        if (head[0] & 0x80) { message(size); size = 0; }
      }
      head = Buffer.alloc(0);
    }
  };
};

const front = http.createServer((request, response) => {
  const on = http.request({ ...(target.path ? { socketPath: target.path } : target), method: request.method, path: request.url, headers: changed(request).flat() }, (answer) => {
    response.writeHead(answer.statusCode, answer.rawHeaders);
    answer.pipe(response);
  });
  on.on("error", () => response.destroy());
  request.pipe(on);
});
front.on("upgrade", (request, browser, first) => {
  const proxy = net.connect(target);
  proxy.write(`${[`GET ${request.url} HTTP/1.1`, ...changed(request).map((h) => h.join(": "))].join("\r\n")}\r\n\r\n`);
  seen.sockets += 1;
  open.add(browser);
  browser.on("close", () => open.delete(browser));
  const up = counter((size) => { seen.messages += 1; seen.largest = Math.max(seen.largest, size); }, () => {});
  const down = counter(() => {}, (code) => seen.closes.push(code));
  browser.on("data", up);
  if (first.length) { up(first); proxy.write(first); }
  let head = Buffer.alloc(0);
  let isOpen = false;
  proxy.on("data", (data) => {
    if (isOpen) { down(data); return; }
    head = Buffer.concat([head, data]);
    const end = head.indexOf("\r\n\r\n");
    if (end >= 0) { isOpen = true; down(head.subarray(end + 4)); }
  });
  browser.pipe(proxy);
  proxy.pipe(browser);
  for (const [one, other] of [[browser, proxy], [proxy, browser]]) {
    one.on("error", () => other.destroy());
    one.on("close", () => other.destroy());
  }
});
await new Promise((done) => front.listen(0, "127.0.0.1", done));

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "x08-"));
const query = new URLSearchParams({ folder: work });
if (Number(file)) {
  fs.writeFileSync(path.join(work, "large.txt"), "A line of a file, as long as many lines of a program are.\n".repeat(Number(file) * 17544));
  query.set("payload", JSON.stringify([["openFile", `vscode-remote://localhost:${front.address().port}${work}/large.txt`]]));
}
const browser = spawn(chromium.executablePath(), ["--headless", "--no-sandbox", "--no-first-run", "--window-size=1280,800",
  "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: "ignore" });
const until = async (what, condition, seconds = 60) => {
  for (let i = 0; i < seconds * 5; i += 1) {
    const value = await condition();
    if (value) return value;
    await sleep(200);
  }
  throw new Error(`not in time: ${what}`);
};
let fine = false;
try {
  const portFile = path.join(profile, "DevToolsActivePort");
  const debug = await until("the browser", () => fs.existsSync(portFile) && fs.readFileSync(portFile, "utf8").split("\n")[0]);
  const tab = await until("a page", async () => {
    const targets = await (await fetch(`http://127.0.0.1:${debug}/json`)).json();
    return targets.find((t) => t.type === "page");
  });
  const control = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((done, fail) => { control.onopen = done; control.onerror = fail; });
  const waiting = new Map();
  let last = 0;
  control.onmessage = ({ data }) => {
    if (!data.startsWith('{"id"')) return;
    const { id, result, error } = JSON.parse(data);
    waiting.get(id)?.(error ? { error } : result);
    waiting.delete(id);
  };
  const ask = (method, params = {}) => new Promise((done) => {
    last += 1;
    waiting.set(last, done);
    control.send(JSON.stringify({ id: last, method, params }));
  });
  const element = (selector) => until(selector, async () =>
    (await ask("Runtime.evaluate", { expression: `!!document.querySelector(${JSON.stringify(selector)})` })).result?.value);
  await ask("Page.navigate", { url: `http://localhost:${front.address().port}/?${query}` });
  await element(".monaco-workbench");
  await sleep(8000);
  const key = (type, more) => ask("Input.dispatchKeyEvent", { type, ...more });
  const backquote = { key: "`", code: "Backquote", windowsVirtualKeyCode: 192, modifiers: 2 };
  await key("rawKeyDown", backquote);
  await key("keyUp", backquote);
  await element(".xterm-helper-textarea");
  await sleep(4000);
  const type = async (line) => {
    for (const text of line) { await key("char", { text }); await sleep(20); }
    const enter = { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 };
    await key("keyDown", { ...enter, text: "\r" });
    await key("keyUp", enter);
  };
  const there = async (name, seconds) => {
    const began = Date.now();
    while (Date.now() - began < seconds * 1000) {
      if (fs.existsSync(path.join(work, name))) return (Date.now() - began) / 1000;
      await sleep(200);
    }
    return null;
  };
  const socketsBefore = seen.sockets;
  // The tools of a developer that are open, as Playwright has them in X-08.
  await ask("Network.enable");
  await type(`yes | head -c ${megabytes}000000; touch printed`);
  if (Number(cut)) setTimeout(() => { for (const socket of open) socket.destroy(); }, Number(cut) * 1000);
  const printed = await there("printed", 400);
  await sleep(10000);
  await type("touch after");
  const usable = await there("after", 60);
  // What a socket that ends for its size would do again and again.
  await sleep(20000);
  console.log(JSON.stringify({ megabytes: Number(megabytes), cut: Number(cut), file: Number(file), printedAfterSeconds: printed, usableAfterSeconds: usable, socketsBefore, ...seen }));
  fine = printed !== null && usable !== null && seen.sockets === socketsBefore * (Number(cut) ? 2 : 1) && !seen.closes.includes(1009) &&
    (!Number(file) || seen.largest > Number(file) * 1e6);
} finally {
  browser.kill("SIGKILL");
  await sleep(1000);
  fs.rmSync(profile, { recursive: true, force: true });
  front.closeAllConnections();
  front.close();
}
process.exit(fine ? 0 : 1);
