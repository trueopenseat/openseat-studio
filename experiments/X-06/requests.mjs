// X-06: what each product does with `Host`, `Origin` and the headers that the
// proxy removes. The first table asks the product itself, through the agent
// channel but without the rules of the proxy; the second asks the proxy.
//
//   node requests.mjs [TYPE...]

import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import { makeCertificates } from "../X-05/lib/browser.mjs";
import { CORRECTED } from "../X-05/lib/corrected.mjs";
import { CONTENT_COOKIE, COOKIE_VALUE } from "../X-05/lib/proxy.mjs";
import { Session, removeAll } from "../X-05/lib/session.mjs";
import { newKey } from "../X-05/lib/websocket.mjs";

const EVIL = "evil.example";
const SOCKETS = {
  terminal: { path: "/ws", protocol: "tty" },
  "code-server": { path: "/?reconnectionToken=0c0b2f4e-0000-4000-8000-000000000001&reconnection=false&skipWebSocketFrames=false" },
  jupyterlab: { path: "/api/events/subscribe" },
};

// Sends the exact header lines and returns the status and the headers.
function ask(connect, method, path, headers) {
  return new Promise((done) => {
    const socket = connect();
    let answer = "";
    const end = () => {
      socket.destroy();
      const [head] = answer.split("\r\n\r\n");
      done({ status: Number(head.split(" ")[1]) || "closed", head });
    };
    socket.on("data", (d) => { answer += d.toString("latin1"); if (answer.includes("\r\n\r\n")) end(); });
    socket.on("close", end).on("error", end).setTimeout(8000, end);
    socket.write(`${method} ${path} HTTP/1.1\r\n${headers.map(([n, v]) => `${n}: ${v}\r\n`).join("")}\r\n`);
  });
}

const upgrade = (protocol) => [["Connection", "Upgrade"], ["Upgrade", "websocket"], ["Sec-WebSocket-Version", "13"],
  ["Sec-WebSocket-Key", newKey()], ...(protocol ? [["Sec-WebSocket-Protocol", protocol]] : [])];

async function test(type, certificates) {
  const session = new Session(type, { definition: CORRECTED[type] });
  await session.start(certificates);
  const { origin, browserHost: host } = session;
  const sibling = origin.replace("abcdefghijklmnop", "bbbbbbbbbbbbbbbb");
  const token = session.secret ? [["Authorization", `token ${session.secret}`]] : [];
  const { path, protocol } = SOCKETS[type];
  const product = () => net.connect(session.front);
  const rows = [];
  const add = (where, what, answer) => rows.push([type, where, what, answer.status]);
  try {
    const socketCases = {
      "exact Host, exact Origin": [["Host", host], ["Origin", origin]],
      "exact Host, foreign Origin": [["Host", host], ["Origin", `https://${EVIL}`]],
      "exact Host, sibling Origin": [["Host", host], ["Origin", sibling]],
      "exact Host, Origin with http": [["Host", host], ["Origin", origin.replace("https", "http")]],
      "exact Host, Origin null": [["Host", host], ["Origin", "null"]],
      "exact Host, no Origin": [["Host", host]],
      "foreign Host, same foreign Origin": [["Host", EVIL], ["Origin", `https://${EVIL}`]],
      "foreign Host, exact Origin": [["Host", EVIL], ["Origin", origin]],
      "Host localhost, exact Origin": [["Host", "localhost"], ["Origin", origin]],
      "Host without its port, exact Origin": [["Host", session.host], ["Origin", origin]],
      "exact Host, foreign Origin, X-Forwarded-Host foreign": [["Host", host], ["Origin", `https://${EVIL}`], ["X-Forwarded-Host", EVIL]],
      "exact Host, foreign Origin, Forwarded foreign": [["Host", host], ["Origin", `https://${EVIL}`], ["Forwarded", `host=${EVIL}`]],
      "exact Host, foreign Origin, X_Forwarded_Host foreign": [["Host", host], ["Origin", `https://${EVIL}`], ["X_Forwarded_Host", EVIL]],
    };
    for (const [what, headers] of Object.entries(socketCases)) {
      add("product, upgrade", what, await ask(product, "GET", path, [...headers, ...token, ...upgrade(protocol)]));
    }
    for (const name of ["Sec-WebSocket-Extensions", "Sec_WebSocket_Extensions"]) {
      const answer = await ask(product, "GET", path, [["Host", host], ["Origin", origin], ...token, ...upgrade(protocol), [name, "permessage-deflate"]]);
      const chosen = /^sec-websocket-extensions: (.*)$/im.exec(answer.head)?.[1].trim();
      add("product, upgrade", `exact, with ${name}`, { status: `${answer.status}, chosen: ${chosen ?? "none"}` });
    }
    if (protocol) add("product, upgrade", "exact, without the subprotocol", await ask(product, "GET", path, [["Host", host], ["Origin", origin], ...upgrade()]));
    if (session.secret) {
      const exact = [["Host", host], ["Origin", origin]];
      add("product, upgrade", "exact Host and Origin, no token", await ask(product, "GET", path, [...exact, ...upgrade()]));
      add("product, POST", "token, no _xsrf, foreign Origin", await ask(product, "POST", "/api/terminals", [["Host", host], ["Origin", `https://${EVIL}`], ...token, ["Content-Length", "0"]]));
      add("product, POST", "no token", await ask(product, "POST", "/api/terminals", [...exact, ["Content-Length", "0"]]));
    }
    const page = session.definition.entry;
    add("product, GET", "exact Host", await ask(product, "GET", page, [["Host", host], ...token]));
    add("product, GET", "foreign Host", await ask(product, "GET", page, [["Host", EVIL], ...token]));

    const proxy = () => tls.connect({ port: session.port, host: "127.0.0.1", servername: session.host, ca: fs.readFileSync(`${certificates.dir}/ca.pem`) });
    const cookie = ["Cookie", `${CONTENT_COOKIE}=${COOKIE_VALUE}`];
    const exact = [["Host", host], cookie, ["Origin", origin]];
    const proxyCases = [
      ["upgrade", "exact Host, Origin and cookie", exact],
      ["upgrade", "foreign Origin", [["Host", host], cookie, ["Origin", `https://${EVIL}`]]],
      ["upgrade", "sibling Origin", [["Host", host], cookie, ["Origin", sibling]]],
      ["upgrade", "Origin with http", [["Host", host], cookie, ["Origin", origin.replace("https", "http")]]],
      ["upgrade", "two Origins", [...exact, ["Origin", `https://${EVIL}`]]],
      ["upgrade", "no Origin", [["Host", host], cookie]],
      ["upgrade", "foreign Host", [["Host", EVIL], cookie, ["Origin", `https://${EVIL}`]]],
      ["upgrade", "no cookie", [["Host", host], ["Origin", origin]]],
      ["upgrade", "exact, with X-Forwarded-Host foreign", [...exact, ["X-Forwarded-Host", EVIL]]],
      ["upgrade", "exact, with Sec-Fetch-Site same-site", [...exact, ["Sec-Fetch-Site", "same-site"]]],
      ["GET", "a link from another site", [["Host", host], cookie, ["Sec-Fetch-Site", "cross-site"], ["Sec-Fetch-Mode", "navigate"], ["Sec-Fetch-Dest", "document"]]],
      ["GET", "a frame of a sibling", [["Host", host], cookie, ["Sec-Fetch-Site", "same-site"], ["Sec-Fetch-Mode", "navigate"], ["Sec-Fetch-Dest", "iframe"]]],
    ];
    for (const [kind, what, headers] of proxyCases) {
      const upgrading = kind === "upgrade";
      add(`proxy, ${kind}`, what, await ask(proxy, "GET", upgrading ? path : page, [...headers, ...(upgrading ? upgrade(protocol) : [])]));
    }
  } finally {
    await session.stop();
  }
  return rows;
}

removeAll();
const dir = fs.mkdtempSync("/tmp/x06-");
const certificates = { ...makeCertificates(dir), dir };
const types = process.argv.length > 2 ? process.argv.slice(2) : Object.keys(SOCKETS);
const lines = ["| Type | Asked | Request | Status |", "| --- | --- | --- | --- |"];
for (const type of types) for (const row of await test(type, certificates)) lines.push(`| ${row.join(" | ")} |`);
console.log(lines.join("\n"));
fs.mkdirSync(new URL("output/", import.meta.url), { recursive: true });
fs.writeFileSync(new URL("output/requests.md", import.meta.url), `${lines.join("\n")}\n`);
fs.rmSync(dir, { recursive: true });
removeAll();
