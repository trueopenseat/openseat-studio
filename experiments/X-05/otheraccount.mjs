// X-05: what a second account of the host reaches: the loopback ports that the
// command lines as specified leave open, and the socket of the agents
// (`--agent-only` tries that socket alone and adds its lines to the output).

import fs from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { makeCertificates, openBrowser } from "./lib/browser.mjs";
import { ACTIONS, writeWorkspace } from "./lib/pages.mjs";
import { OTHER, PERSON, Session, asPerson, listeners, removeAll, sleep } from "./lib/session.mjs";

const CHANNEL = process.env.CHANNEL ?? "target/release";
const certificates = fs.mkdtempSync("/tmp/x05-");
const tls = makeCertificates(certificates);
const lines = [];
const note = (value) => { lines.push(JSON.stringify(value)); console.log(lines.at(-1)); };

// Connects as the other account and returns the first bytes, or the error.
const connect = (port, send) => {
  const code = `const s=require("net").connect(${port},"127.0.0.1");s.on("connect",()=>s.write(process.argv[1]));
    s.on("data",d=>{console.log("connected, answered",JSON.stringify(d.toString("latin1").slice(0,40)));process.exit()});
    s.on("error",e=>{console.log(e.code);process.exit()});setTimeout(()=>{console.log("connected, no answer");process.exit()},2000)`;
  const [program, ...args] = [...asPerson(OTHER), process.execPath, "-e", code, send];
  return spawnSync(program, args, { cwd: "/", encoding: "utf8" }).stdout.trim();
};

try {
  for (const type of process.argv.includes("--agent-only") ? [] : ["code-server", "jupyterlab"]) {
    removeAll();
    const session = new Session(type);
    session.prepare();
    writeWorkspace(PERSON.uid, PERSON.gid);
    let browser;
    try {
      await session.start(tls);
      const opened = await openBrowser(tls.home, session);
      browser = opened.browser;
      const page = await opened.context.newPage();
      await page.goto(session.origin + session.definition.entry, { waitUntil: "load" });
      await ACTIONS[type].open(page, session);
      await sleep(6000);
      for (const address of listeners().tcp) {
        const port = parseInt(address.split(":")[1], 16);
        note({ type, listener: address.startsWith("0100007F") ? "127.0.0.1" : address, otherAccount: connect(port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n") });
      }
    } finally {
      await browser?.close();
      await session.stop();
    }
  }
  // The prototype serves one agent at a time, so these come without a session.
  for (const [what, secret] of [["a wrong secret", "oss_agc_wrong\n"], ["the secret of the session", "oss_agc_test\n"]]) {
    const dir = fs.mkdtempSync("/dev/shm/x05-other-");
    fs.chmodSync(dir, 0o755);
    fs.writeFileSync(`${dir}/secret`, secret);
    fs.chownSync(`${dir}/secret`, OTHER.uid, OTHER.gid);
    fs.writeFileSync(`${dir}/expected`, "oss_agc_test\n");
    const studio = spawn(`${CHANNEL}/studio`, [`${dir}/agent.sock`, `${dir}/front.sock`, `${dir}/product.sock`, `${dir}/expected`]);
    let log = "";
    studio.stderr.on("data", (d) => { log += d; });
    await sleep(500);
    fs.chmodSync(`${dir}/agent.sock`, 0o666);
    const [program, ...args] = [...asPerson(OTHER), `${CHANNEL}/agent`, `unix:${dir}/agent.sock`, dir, `${dir}/secret`];
    spawnSync(program, args, { cwd: "/", timeout: 2000 });
    await sleep(300);
    note({ agentSocket: what, studio: log.trim().split("\n")[0] });
    studio.kill();
    fs.rmSync(dir, { recursive: true });
  }
  (process.argv.includes("--agent-only") ? fs.appendFileSync : fs.writeFileSync)(new URL("output/other-account.jsonl", import.meta.url), `${lines.join("\n")}\n`);
} finally {
  fs.rmSync(certificates, { recursive: true });
  if (!process.argv.includes("--agent-only")) removeAll();
}
