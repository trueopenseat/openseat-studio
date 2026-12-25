// The editor behind the limit of 16 MiB for one message of the Studio: a
// command in its terminal prints much, and then somebody goes on working.
//
//   node flood.mjs DIR MEGABYTES [none]     (none: without the limit)

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { Product, sleep } from "./product.mjs";

const [dir, megabytes, none] = process.argv.slice(2);
const { chromium } = createRequire(`${execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim()}/`)("playwright");
const product = new Product("flood", dir, ["code-server", "--socket", "{socket}", "--auth", "none", "--config", "{dir}/run/c.yaml", "--disable-telemetry",
  "--disable-update-check", "--user-data-dir", "{dir}/state", "--session-socket", "{dir}/run/s.sock",
  "--vscode-option", "agent-host-path=/dev/null/off", "{dir}/work"],
{ EXTENSIONS_GALLERY: '{"serviceUrl":"","itemUrl":""}' });
fs.mkdirSync(path.join(product.dir, "state/User"), { recursive: true });
fs.writeFileSync(path.join(product.dir, "state/User/settings.json"), '{"security.workspace.trust.enabled":false}');
const LIMIT = 16 * 1024 * 1024;
product.start();
const browser = await chromium.launch({ args: ["--no-sandbox"] });
try {
  await product.ready("/healthz");
  await product.relay(none ? Infinity : LIMIT);
  const page = await browser.newPage();
  await page.goto(product.origin);
  await page.locator(".monaco-workbench").waitFor();
  await sleep(8000);
  await page.keyboard.press("Control+Backquote");
  await page.locator(".xterm-helper-textarea").first().waitFor();
  await sleep(4000);
  const type = async (line) => {
    await page.keyboard.type(line, { delay: 20 });
    await page.keyboard.press("Enter");
  };
  await type(`yes | head -c ${megabytes}000000; touch printed`);
  const there = (name) => fs.existsSync(path.join(product.dir, "work", name));
  for (let i = 0; i < 180 && !there("printed"); i += 1) await sleep(1000);
  await sleep(10000);
  // Is the terminal of the open page still of use?
  await type("touch after");
  await sleep(10000);
  await page.screenshot({ path: path.join(product.dir, "flood.png") });
  const usable = there("after");
  await page.reload();
  await sleep(15000);
  await page.screenshot({ path: path.join(product.dir, "reloaded.png") });
  console.log(JSON.stringify({ megabytes: Number(megabytes), limit: none ? null : LIMIT, printed: there("printed"), refusedMessages: product.refused ?? 0,
    sockets: product.sockets, largest: Math.max(...product.messages.map((m) => m[3])), usableWithoutReload: usable }));
} finally {
  await browser.close();
  await product.stop();
}
