// One hop of a WebSocket that the proxy ends itself: it reads whole messages,
// answers pings, sends its own, and never forwards a control frame.

import { createHash, randomBytes } from "node:crypto";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_MESSAGE = 16 * 1024 * 1024;
const TEXT = 1;
const BINARY = 2;
const CLOSE = 8;
const PING = 9;
const PONG = 10;

export const newKey = () => randomBytes(16).toString("base64");
export const acceptFor = (key) => createHash("sha1").update(key + GUID).digest("base64");

export class Hop {
  // `masks` is true where this end is the client. `on` has message(opcode,
  // payload), close(code, reason) and may have pong().
  constructor(socket, head, masks, on) {
    this.socket = socket;
    this.masks = masks;
    this.on = on;
    this.unread = head;
    this.parts = [];
    this.opcode = 0;
    this.ended = false;
    this.pongs = 0;
    this.pings = 0;
    this.largest = 0;
    socket.on("data", (data) => {
      this.unread = Buffer.concat([this.unread, data]);
      this.#read();
    });
    socket.on("close", () => this.#end(1006, ""));
    socket.on("error", () => this.#end(1006, ""));
    this.#read();
  }

  send(opcode, payload) {
    if (this.socket.destroyed) return true;
    const length = payload.length;
    const extended = length < 126 ? 0 : length < 65536 ? 2 : 8;
    const header = Buffer.alloc(2 + extended);
    header[0] = 0x80 | opcode;
    header[1] = (this.masks ? 0x80 : 0) | (extended === 0 ? length : extended === 2 ? 126 : 127);
    if (extended === 2) header.writeUInt16BE(length, 2);
    if (extended === 8) header.writeBigUInt64BE(BigInt(length), 2);
    if (!this.masks) return this.socket.write(Buffer.concat([header, payload]));
    const mask = randomBytes(4);
    return this.socket.write(Buffer.concat([header, mask, xor(payload, mask)]));
  }

  ping() {
    this.send(PING, Buffer.from("studio"));
  }

  close(code, reason = "") {
    if (!this.socket.destroyed) {
      const body = Buffer.alloc(2 + Buffer.byteLength(reason));
      body.writeUInt16BE(code);
      body.write(reason, 2);
      this.send(CLOSE, code === 1005 ? Buffer.alloc(0) : body);
      this.socket.end();
    }
  }

  #end(code, reason) {
    if (this.ended) return;
    this.ended = true;
    this.on.close(code, reason);
  }

  #read() {
    for (;;) {
      const frame = this.#frame();
      if (!frame) return;
      const { final, opcode, payload } = frame;
      if (opcode === PING) {
        this.pings += 1;
        this.send(PONG, payload);
      }
      else if (opcode === PONG) this.pongs += 1;
      else if (opcode === CLOSE) {
        const code = payload.length >= 2 ? payload.readUInt16BE() : 1005;
        this.#end(code, payload.subarray(2).toString());
        this.socket.end();
      } else {
        if (opcode === TEXT || opcode === BINARY) this.opcode = opcode;
        this.parts.push(payload);
        if (final) {
          const message = Buffer.concat(this.parts);
          this.largest = Math.max(this.largest, message.length);
          this.on.message(this.opcode, message);
          this.parts = [];
        }
      }
    }
  }

  #frame() {
    const data = this.unread;
    if (data.length < 2) return null;
    if (data[0] & 0x70) { // Compressed, or otherwise under an extension that nobody agreed.
      this.close(1002);
      this.#end(1002, "");
      return null;
    }
    let length = data[1] & 0x7f;
    let at = 2;
    if (length === 126) {
      if (data.length < 4) return null;
      length = data.readUInt16BE(2);
      at = 4;
    } else if (length === 127) {
      if (data.length < 10) return null;
      length = Number(data.readBigUInt64BE(2));
      at = 10;
    }
    if (length > MAX_MESSAGE) {
      this.close(1009);
      this.#end(1009, "");
      return null;
    }
    const masked = (data[1] & 0x80) !== 0;
    const start = at + (masked ? 4 : 0);
    if (data.length < start + length) return null;
    const body = data.subarray(start, start + length);
    const payload = masked ? xor(body, data.subarray(at, at + 4)) : Buffer.from(body);
    this.unread = data.subarray(start + length);
    return { final: (data[0] & 0x80) !== 0, opcode: data[0] & 0x0f, payload };
  }
}

function xor(payload, mask) {
  const out = Buffer.allocUnsafe(payload.length);
  for (let i = 0; i < payload.length; i += 1) out[i] = payload[i] ^ mask[i & 3];
  return out;
}
