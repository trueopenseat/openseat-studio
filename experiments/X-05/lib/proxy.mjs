// The content proxy of the experiments. It applies the admission and header
// rules of the browser side (`admit`, `toProduct`, `toBrowser`), then those of
// the bridge in the session (`bridge`), and gives each request a connection of
// its own to the front socket of the agent channel.

import http from "node:http";
import https from "node:https";
import net from "node:net";
import { randomUUID } from "node:crypto";
import { Hop, acceptFor, newKey } from "./websocket.mjs";

export const CONTENT_COOKIE = "__Host-openseat_studio_content";
export const COOKIE_VALUE = "test-content-cookie";
const STUDIO_COOKIE = /^__Host-openseat_studio_/;
const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-connection", "te", "trailer",
  "transfer-encoding", "upgrade", "proxy-authenticate", "proxy-authorization"]);
const CORS_SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

// Servers behind a proxy may read `X_Real_IP` and `X-Real-IP` as one name.
const reserved = (name) => name.toLowerCase().replaceAll("_", "-");
// These frame a message, or belong to the handshake of one hop.
const LOOKALIKES = new Set(["content-length", "transfer-encoding", "host", "origin", "sec-fetch-site",
  "sec-fetch-mode", "sec-fetch-dest", "authorization"]);

const pairs = (raw) => {
  const out = [];
  for (let i = 0; i < raw.length; i += 2) out.push([raw[i], raw[i + 1]]);
  return out;
};
const all = (headers, name) => headers.filter(([n]) => n.toLowerCase() === name).map(([, v]) => v);
const without = (headers, names) => headers.filter(([n]) => !names.has(n.toLowerCase()));

// `options`: origin (of the session host), host (as a browser sends it),
// prefix ("" or "/s/<handle>"), front (socket path), secret (for the token) or
// null, stripPrefix, tls, pingInterval, rules (overrides for an experiment).
export class ContentProxy {
  constructor(options) {
    this.options = { prefix: "", stripPrefix: true, pingInterval: 25000, ...options };
    this.log = [];
    this.sockets = new Set();
    const handler = (request, response) => this.#http(request, response);
    this.server = options.tls ? https.createServer(options.tls, handler) : http.createServer(handler);
    this.server.on("upgrade", (...args) => this.#upgrade(...args));
  }

  listen(port) {
    return new Promise((done) => this.server.listen(port, "127.0.0.1", done));
  }

  // Ends every open WebSocket, as a restart (1012) or as a lost network (null).
  drop(code) {
    for (const { near, far } of this.sockets) {
      if (code === null) {
        near.socket.destroy();
        far.socket.destroy();
      } else {
        near.close(code, "restart");
        far.close(code, "restart");
      }
    }
  }

  close() {
    this.drop(null);
    this.server.closeAllConnections();
    this.server.close();
  }

  // Null when the request is admitted, or the status and the code of the refusal.
  #admit(headers, method, path, upgrade) {
    const { origin, host, prefix } = this.options;
    const hosts = all(headers, "host");
    if (hosts.length !== 1 || hosts[0] !== host) return [400, "request.invalid"];
    if (prefix && !path.startsWith(`${prefix}/`)) return [400, "request.invalid"];
    if (method === "TRACE" || method === "CONNECT") return [400, "request.invalid"];
    const cookies = all(headers, "cookie").flatMap((v) => v.split(";")).map((c) => c.trim());
    const mine = cookies.filter((c) => c.startsWith(`${CONTENT_COOKIE}=`));
    if (mine.length > 1) return [400, "request.invalid"];
    if (mine[0] !== `${CONTENT_COOKIE}=${COOKIE_VALUE}`) return [403, "access.denied"];
    const origins = all(headers, "origin");
    const announced = method === "OPTIONS" ? all(headers, "access-control-request-method")[0] : undefined;
    if (upgrade || !CORS_SAFE.has(method) || (announced && !CORS_SAFE.has(announced))) {
      if (origins.length !== 1 || origins[0] !== origin) return [403, "proxy.origin_mismatch"];
    }
    const [site, ...more] = all(headers, "sec-fetch-site");
    if (more.length > 0) return [403, "proxy.origin_mismatch"];
    if (site === undefined || site === "same-origin" || site === "none") return null;
    const navigates = !upgrade && (method === "GET" || method === "HEAD")
      && all(headers, "sec-fetch-mode")[0] === "navigate"
      && all(headers, "sec-fetch-dest")[0] === "document";
    const known = site === "same-site" || site === "cross-site";
    return known && navigates ? null : [403, "proxy.origin_mismatch"];
  }

  // The request header policy of the browser side; the same for an upgrade.
  #toProduct(headers) {
    const named = new Set(all(headers, "connection").flatMap((v) => v.split(","))
      .map((n) => reserved(n.trim())));
    const kept = headers.filter(([name]) => {
      const n = reserved(name);
      if (name.includes("_") && LOOKALIKES.has(n)) return false;
      return n !== "sec-websocket-extensions" && !HOP_BY_HOP.has(n) && !named.has(n) && n !== "cookie" && n !== "forwarded"
        && n !== "x-real-ip" && !n.startsWith("x-forwarded-") && !n.startsWith("x-openseat-studio-");
    });
    const cookies = all(headers, "cookie").flatMap((v) => v.split(";")).map((c) => c.trim())
      .filter((c) => c && !STUDIO_COOKIE.test(c));
    if (cookies.length > 0) kept.push(["Cookie", cookies.join("; ")]);
    kept.push(["X-OpenSeat-Studio-Request-Id", randomUUID()]);
    return kept;
  }

  // The rewrites of the bridge: the prefix and the token, and nothing else.
  #bridge(headers, path) {
    const { prefix, stripPrefix, secret } = this.options;
    const target = prefix && stripPrefix ? path.slice(prefix.length) : path;
    if (!secret) return [headers, target];
    return [[...without(headers, new Set(["authorization"])), ["Authorization", `token ${secret}`]], target];
  }

  #toBrowser(headers) {
    const { secret, prefix } = this.options;
    const out = [];
    let cache = null;
    for (const [name, value] of headers) {
      const n = name.toLowerCase();
      if (HOP_BY_HOP.has(n) || n === "surrogate-control" || n.endsWith("cdn-cache-control")) continue;
      if (n === "cache-control") {
        cache = value.split(",").map((d) => d.trim())
          .filter((d) => d && !/^(public|s-maxage(=.*)?|proxy-revalidate)$/i.test(d));
      } else if (n === "set-cookie") {
        if (STUDIO_COOKIE.test(value) || (secret && value.includes(secret))) continue;
        const [pair, ...attributes] = value.split(";").map((a) => a.trim());
        const kept = attributes.filter((a) => !/^(domain=|secure$)/i.test(a));
        const held = prefix
          ? [...kept.filter((a) => !/^path=/i.test(a)), `Path=${prefix}/`] : kept;
        out.push([name, [pair, ...held, "Secure"].join("; ")]);
      } else out.push([name, value]);
    }
    cache ??= [];
    if (!cache.some((d) => /^(private|no-store)$/i.test(d))) cache.push("private");
    out.push(["Cache-Control", cache.join(", ")]);
    out.push(["Content-Security-Policy", "frame-ancestors 'self'"]);
    return out;
  }

  #request(request, upgrade) {
    const headers = pairs(request.rawHeaders);
    const entry = { method: request.method, path: request.url, upgrade,
      site: all(headers, "sec-fetch-site")[0], dest: all(headers, "sec-fetch-dest")[0],
      origin: all(headers, "origin")[0], studioCookies: 0 };
    this.log.push(entry);
    const refusal = this.#admit(headers, request.method, request.url, upgrade);
    if (refusal) Object.assign(entry, { status: refusal[0], refused: refusal[1] });
    const [sent, path] = this.#bridge(this.#toProduct(headers), request.url);
    entry.sentNames = sent.map(([n]) => n.toLowerCase());
    entry.offered = all(headers, "sec-websocket-extensions")[0];
    entry.studioCookies = all(sent, "cookie").join(";").includes("__Host-openseat") ? 1 : 0;
    return { entry, refusal, sent, path };
  }

  #http(request, response) {
    const { entry, refusal, sent, path } = this.#request(request, false);
    if (refusal) {
      response.writeHead(refusal[0], { "content-type": "application/json", "cache-control": "no-store", connection: "close" });
      response.end(JSON.stringify({ code: refusal[1] }));
      return;
    }
    if (request.headers["transfer-encoding"]) sent.push(["Transfer-Encoding", "chunked"]);
    const upstream = http.request({ socketPath: this.options.front, method: request.method, path,
      headers: [...sent, ["Connection", "close"]].flat(), agent: false, setHost: false });
    upstream.on("response", (answer) => {
      const raw = pairs(answer.rawHeaders);
      const headers = this.#toBrowser(raw);
      Object.assign(entry, { status: answer.statusCode, productHeaders: raw });
      response.writeHead(answer.statusCode, headers.flat());
      answer.pipe(response);
      answer.on("error", () => response.destroy());
    });
    upstream.on("error", (error) => {
      // The browser that goes away is no failure of the channel.
      if (response.destroyed) { entry.aborted = true; return; }
      Object.assign(entry, { status: 503, error: error.code, at: Date.now() });
      if (response.headersSent) response.destroy();
      else response.writeHead(503, { "cache-control": "no-store" }).end("agent.not_connected");
    });
    response.on("close", () => upstream.destroy());
    request.pipe(upstream);
  }

  #upgrade(request, socket, head) {
    socket.on("error", () => {});
    const { entry, refusal, sent, path } = this.#request(request, true);
    const refuse = (status, code) => {
      if (entry.status) return; // An error of a socket that was already open.
      Object.assign(entry, { status, refused: code });
      socket.end(`HTTP/1.1 ${status} Refused\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    };
    if (refusal) {
      entry.status = undefined;
      return refuse(...refusal);
    }
    // Two handshakes: the product gets a key of the proxy, no extension, and
    // the subprotocols that the browser offered.
    const key = newKey();
    const own = new Set(["sec-websocket-key", "sec-websocket-version"]);
    const lines = [...without(sent, own), ["Connection", "Upgrade"], ["Upgrade", "websocket"],
      ["Sec-WebSocket-Version", "13"], ["Sec-WebSocket-Key", key]].map(([n, v]) => `${n}: ${v}\r\n`);
    const upstream = net.connect(this.options.front);
    upstream.on("error", () => refuse(503, "agent.not_connected"));
    upstream.write(`GET ${path} HTTP/1.1\r\n${lines.join("")}\r\n`);
    let answer = Buffer.alloc(0);
    const read = (data) => {
      answer = Buffer.concat([answer, data]);
      const end = answer.indexOf("\r\n\r\n");
      if (end < 0) return;
      upstream.off("data", read);
      const [status, ...fields] = answer.subarray(0, end).toString("latin1").split("\r\n");
      const headers = fields.map((f) => [f.slice(0, f.indexOf(":")), f.slice(f.indexOf(":") + 1).trim()]);
      entry.productHeaders = headers;
      const code = Number(status.split(" ")[1]);
      // A product that selects an extension that nobody offered fails the handshake.
      if (code !== 101 || all(headers, "sec-websocket-accept")[0] !== acceptFor(key)
        || all(headers, "sec-websocket-extensions").length > 0) {
        upstream.destroy();
        return refuse(code === 101 ? 502 : code, "product");
      }
      entry.status = 101;
      const [chosen] = all(headers, "sec-websocket-protocol");
      socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        + `Sec-WebSocket-Accept: ${acceptFor(request.headers["sec-websocket-key"])}\r\n`
        + (chosen ? `Sec-WebSocket-Protocol: ${chosen}\r\n` : "") + "\r\n");
      this.#relay(entry, [socket, head], [upstream, answer.subarray(end + 4)]);
    };
    upstream.on("data", read);
    upstream.on("close", () => refuse(502, "product"));
  }

  #relay(entry, [socket, head], [upstream, first]) {
    const pair = { opened: Date.now(), path: entry.path };
    entry.socket = { fromBrowser: 0, fromProduct: 0 };
    let far = null;
    const early = [];
    const near = new Hop(socket, head, false, {
      message: (opcode, payload) => {
        entry.socket.fromBrowser += 1;
        if (far) far.send(opcode, payload);
        else early.push([opcode, payload]);
      },
      close: (code) => finish("browser", code),
    });
    pair.near = near;
    let finished = false;
    const pings = setInterval(() => { near.ping(); far?.ping(); }, this.options.pingInterval);
    const finish = (side, code) => {
      if (finished) return;
      finished = true;
      clearInterval(pings);
      this.sockets.delete(pair);
      Object.assign(entry.socket, { closedBy: side, code, seconds: (Date.now() - pair.opened) / 1000,
        pongsBrowser: near.pongs, pongsProduct: far?.pongs, pingsProduct: far?.pings,
        largest: Math.max(near.largest, far?.largest ?? 0) });
      const relayed = code === 1005 ? 1000 : code === 1006 ? (side === "browser" ? 1001 : 1011) : code;
      if (side === "browser") far?.close(relayed);
      else near.close(relayed);
    };
    far = new Hop(upstream, first, true, {
      message: (opcode, payload) => {
        entry.socket.fromProduct += 1;
        // Back-pressure: a slow browser stops the reading of the product.
        if (!near.send(opcode, payload)) {
          upstream.pause();
          socket.once("drain", () => upstream.resume());
        }
      },
      close: (code) => finish("product", code),
    });
    pair.far = far;
    this.sockets.add(pair);
    for (const message of early) far.send(...message);
  }
}
