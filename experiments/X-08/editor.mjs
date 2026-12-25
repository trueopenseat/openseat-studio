// X-08, code-server: what the browser sends while nobody touches the editor,
// and while somebody works.
//
//   node editor.mjs untouched|work DIR [SCALE]     > output/FILE.json
//
// SCALE shortens every phase, for a trial.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { Product, sleep } from "./product.mjs";

const [part, dir, scale = "1"] = process.argv.slice(2);
const minutes = (n) => n * 60000 * Number(scale);
const globalModules = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
const { chromium } = createRequire(`${globalModules}/`)("playwright");

const product = new Product(part, dir, [
  "code-server", "--socket", "{socket}", "--socket-mode", "0600", "--auth", "none",
  "--config", "{dir}/run/c.yaml", "--disable-telemetry", "--disable-update-check", "--disable-proxy",
  "--user-data-dir", "{dir}/state", "--extensions-dir", "{dir}/state/extensions",
  "--session-socket", "{dir}/run/s.sock", "--vscode-option", "agent-host-path=/dev/null/off", "{dir}/work",
], { EXTENSIONS_GALLERY: '{"serviceUrl":"","itemUrl":""}', VSCODE_SKIP_BUILTIN_EXTENSIONS: "GitHub.copilot-chat" });
const at = (name) => path.join(product.dir, name);
fs.mkdirSync(at("state/User"), { recursive: true });
fs.mkdirSync(at("state/Machine"), { recursive: true });
fs.writeFileSync(at("state/User/settings.json"), JSON.stringify({ "telemetry.telemetryLevel": "off", "security.workspace.trust.enabled": false }));
fs.writeFileSync(at("state/Machine/settings.json"), JSON.stringify({ "chat.disableAIFeatures": true, "workbench.secondarySideBar.defaultVisibility": "hidden", "chat.agentHost.codexAgent.codexHome": "\u0000" }));
fs.writeFileSync(at("work/main.js"), `let sum = 0;\nfor (let i = 0; i < 1e9; i += 1) {\n  sum += i;\n  sum %= 1000;\n}\nconsole.log(sum);\n`);
fs.writeFileSync(at("work/notes.txt"), "Notes\n");
fs.writeFileSync(at("work/long.txt"), Array.from({ length: 3000 }, (_, i) => `line ${i}`).join("\n"));
execFileSync("git", ["init", "-q", at("work")]);

const phases = [];
let page;
async function phase(name, ms, act) {
  const cpu = product.cpu();
  const from = Date.now();
  if (act) while (Date.now() - from < ms) await act();
  else await sleep(ms);
  const to = Date.now();
  phases.push({ name, from, to, cpuPercent: Number((((product.cpu() - cpu) / (to - from)) * 1e5).toFixed(2)) });
  await page?.screenshot({ path: at(`${name}.png`) }).catch(() => {});
  console.error(new Date().toISOString(), JSON.stringify(phases.at(-1)));
}

const open = async (name) => {
  await page.keyboard.press("Control+p");
  await sleep(700);
  await page.keyboard.type(name, { delay: 40 });
  await sleep(1200);
  await page.keyboard.press("Enter");
  await page.locator(`.tab.active[data-resource-name="${name}"]`).waitFor();
  await sleep(500);
};
const terminal = async () => {
  await page.keyboard.press("Control+Backquote");
  await page.locator(".terminal .xterm-helper-textarea").first().waitFor();
  await sleep(2500);
};
const words = "the quick brown fox jumps over a lazy dog while it rains outside".split(" ");
let word = 0;
// One word at the speed of a slow typist, about 25 words in a minute.
const typeWord = async (end = " ") => {
  await page.keyboard.type(words[word++ % words.length], { delay: 180 });
  await page.keyboard.type(end);
  await sleep(word % 10 === 0 ? 4000 : 900);
};

product.start();
let browser;
try {
  await product.ready("/healthz");
  await product.relay();
  browser = await chromium.launch({ args: ["--no-sandbox"] });
  page = await (await browser.newContext({ viewport: { width: 1280, height: 800 } })).newPage();
  await page.goto(product.origin, { waitUntil: "load" });
  await page.locator(".monaco-workbench").waitFor();
  await sleep(8000);
  await open("main.js");
  await terminal();
  await phase("settling", minutes(3));

  if (part === "untouched") {
    await phase("untouched", minutes(60));
    await page.close();
    page = undefined;
    await phase("page-closed", minutes(10));
  } else {
    // Nobody is there, and the session works on: output and changed files.
    await page.keyboard.type("for i in $(seq 100000); do echo line $i; echo $i > out-$((i % 5)).txt; sleep 1; done", { delay: 5 });
    await page.keyboard.press("Enter");
    await sleep(5000);
    await phase("untouched-with-output", minutes(20));
    await page.keyboard.press("Control+c");
    await page.keyboard.type("yes | head -c 200000000 | cat; sleep 100000", { delay: 5 });
    await page.keyboard.press("Enter");
    await sleep(1000);
    await phase("untouched-with-much-output", minutes(5));
    await page.keyboard.press("Control+c");

    await phase("terminal-typing", minutes(5), async () => {
      await page.keyboard.type("echo ");
      for (let i = 0; i < 4; i += 1) await typeWord();
      await page.keyboard.press("Enter");
    });
    await open("notes.txt");
    await phase("typing-text", minutes(10), () => typeWord(word % 8 === 0 ? "\n" : " "));
    await open("main.js");
    await page.keyboard.press("Control+End");
    await page.keyboard.type("// ");
    await phase("typing-code", minutes(10), () => typeWord());
    await page.keyboard.press("Control+s");
    await open("long.txt");
    await phase("reading", minutes(5), async () => {
      await page.mouse.move(600, 300);
      await page.mouse.wheel(0, 400);
      await sleep(3000);
    });
    await phase("mouse-only", minutes(3), async () => {
      await page.mouse.move(300 + Math.random() * 600, 200 + Math.random() * 200, { steps: 10 });
      await sleep(1000);
    });

    // The debugger: a breakpoint, then steps.
    await open("main.js");
    await page.keyboard.press("Control+Home");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("F9");
    await page.keyboard.press("F5");
    await sleep(3000);
    const pick = page.locator(".quick-input-widget:visible .monaco-list-row", { hasText: "Node.js" }).first();
    if (await pick.count()) await pick.click();
    await page.locator(".debug-toolbar .codicon-debug-step-over").waitFor({ timeout: 60000 });
    await sleep(3000);
    await phase("debugger-paused", minutes(5));
    await phase("debugger-steps", minutes(5), async () => {
      await page.keyboard.press("F10");
      await sleep(5000);
    });
    // Without the breakpoint the program runs for some minutes.
    await page.keyboard.press("Shift+F5");
    await page.locator(".debug-toolbar").waitFor({ state: "hidden" });
    fs.writeFileSync(at("work/main.js"), "const end = Date.now() + 1e6;\nlet n = 0;\nwhile (Date.now() < end) n += 1;\n");
    await sleep(3000);
    await page.keyboard.press("Control+Home");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("F9");
    await page.keyboard.press("F5");
    await page.locator(".debug-toolbar .codicon-debug-pause").waitFor({ timeout: 60000 });
    await sleep(3000);
    await phase("debugger-running", minutes(5));
    await page.close();
    page = undefined;
    await phase("page-closed", minutes(3));
  }
} catch (error) {
  console.error(String(error));
  await page?.screenshot({ path: at("failed.png") });
  process.exitCode = 1;
} finally {
  await browser?.close();
  await product.stop();
}
console.log(JSON.stringify({ part, version: "code-server 4.150.0", date: new Date().toISOString().slice(0, 10), phases, messages: product.messages }));
