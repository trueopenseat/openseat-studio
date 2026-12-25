// Chromium with a certificate authority of the test in a store of its own, so
// that TLS is checked as usual and no store of the host changes.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { CONTENT_COOKIE, COOKIE_VALUE } from "./proxy.mjs";

const globalModules = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
const { chromium } = createRequire(`${globalModules}/`)("playwright");

// A key pair of an authority and one for the hosts, made for this run.
export function makeCertificates(dir) {
  fs.mkdirSync(`${dir}/home/.pki/nssdb`, { recursive: true });
  const at = (name) => path.join(dir, name);
  const openssl = (...args) => execFileSync("openssl", args, { stdio: "pipe" });
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Experiment CA",
    "-keyout", at("ca.key"), "-out", at("ca.pem"));
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=content.test", "-keyout", at("host.key"), "-out", at("host.csr"));
  fs.writeFileSync(at("names"), "subjectAltName=DNS:*.content.test,DNS:studio.test\n");
  openssl("x509", "-req", "-in", at("host.csr"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial",
    "-days", "2", "-extfile", at("names"), "-out", at("host.pem"));
  const store = `sql:${dir}/home/.pki/nssdb`;
  execFileSync("certutil", ["-N", "--empty-password", "-d", store]);
  execFileSync("certutil", ["-A", "-n", "experiment", "-t", "C,,", "-d", store, "-i", at("ca.pem")]);
  return { key: fs.readFileSync(at("host.key")), cert: fs.readFileSync(at("host.pem")), home: `${dir}/home` };
}

export async function openBrowser(home, session) {
  const browser = await chromium.launch({
    // The test names are on this host, so they do not go to an outbound proxy.
    env: { ...process.env, HOME: home, no_proxy: `${process.env.no_proxy ?? ""},.test`, NO_PROXY: `${process.env.NO_PROXY ?? ""},.test` },
    args: ["--no-sandbox",
      "--host-resolver-rules=MAP *.content.test 127.0.0.1, MAP studio.test 127.0.0.1"],
  });
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await addContentCookie(context, session);
  return { browser, context };
}

export async function addContentCookie(context, session) {
  const cookie = { domain: new URL(session.origin).hostname, path: "/", httpOnly: true, secure: true, sameSite: "Lax" };
  await context.addCookies([
    { ...cookie, name: CONTENT_COOKIE, value: COOKIE_VALUE },
    // Cookies that a product must never see, whoever planted them.
    { ...cookie, name: "__Host-openseat_studio_session", value: "test-sign-in-cookie" },
    { ...cookie, name: "__Host-openseat_studio_state", value: "test-state-cookie" },
  ]);
}

// What a page reports: failed requests, console errors, exceptions.
export function watchPage(page) {
  const seen = { failed: [], console: [], errors: [], external: [] };
  page.on("requestfailed", (r) => seen.failed.push(`${r.method()} ${r.url()} ${r.failure()?.errorText}`));
  page.on("request", (r) => { if (!/^(https:\/\/[^/]*\.test|data:|blob:|vscode)/.test(r.url())) seen.external.push(r.url()); });
  page.on("console", (m) => { if (m.type() === "error") seen.console.push(m.text()); });
  page.on("pageerror", (e) => seen.errors.push(String(e)));
  return seen;
}
