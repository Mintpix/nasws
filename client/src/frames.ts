/**
 * nasws 线协议 v1 帧编解码（TypeScript 实现）。
 * 规范：protocol/README.md；与 Go 实现共同的一致性向量：protocol/vectors.json。
 * 禁止与 Go 实现共享代码；本文件是 TS 侧唯一权威实现。
 */

export const MessageType = {
  AUTH: 0x01,
  AUTH_OK: 0x02,
  AUTH_FAIL: 0x03,
  REQUEST: 0x10,
  RESPONSE_HEAD: 0x11,
  BODY_CHUNK: 0x12,
  RESPONSE_END: 0x13,
  REQUEST_REJECTED: 0x20,
  REQUEST_FAILED: 0x21,
  PROTOCOL_ERROR: 0x30,
} as const;

export const RejectReason = { UNKNOWN_RESOURCE: 1, OVER_IN_FLIGHT_LIMIT: 2 } as const;
export const FailReason = { UPSTREAM_ERROR: 1, REQUEST_TIMEOUT: 2 } as const;
export const ProtocolErrorReason = {
  BAD_FRAME: 1,
  UNEXPECTED_TYPE: 2,
  NOT_AUTHENTICATED: 3,
  DUPLICATE_REQUEST_ID: 4,
} as const;

export const CloseCode = {
  SERVER_SHUTDOWN: 4000,
  AUTH_FAILED: 4001,
  PROTOCOL_ERROR: 4002,
  IDLE_TIMEOUT: 4003,
  SLOW_CLIENT: 4004,
} as const;

/** v1 固定升级路径。 */
export const WS_PATH = "/ws";

/** 固定线协议上限：任何符合规范的编解码都必须执行；运行时配置只能收紧。 */
export const Limits = {
  CONTROL_PAYLOAD: 512,
  CREDENTIAL: 128,
  BODY_CHUNK: 256 * 1024,
  RESPONSE_TOTAL: 1024 * 1024,
  HEADERS: 64,
  HEADER_FIELD: 1024,
  IN_FLIGHT: 64,
} as const;

export type Frame =
  | { type: typeof MessageType.AUTH; requestId: 0; password: Uint8Array }
  | { type: typeof MessageType.AUTH_OK; requestId: 0 }
  | { type: typeof MessageType.AUTH_FAIL; requestId: 0 }
  | { type: typeof MessageType.REQUEST; requestId: number; resourceId: string }
  | {
      type: typeof MessageType.RESPONSE_HEAD;
      requestId: number;
      status: number;
      headers: Array<{ name: string; value: string }>;
    }
  | { type: typeof MessageType.BODY_CHUNK; requestId: number; body: Uint8Array }
  | { type: typeof MessageType.RESPONSE_END; requestId: number }
  | { type: typeof MessageType.REQUEST_REJECTED; requestId: number; reason: number }
  | { type: typeof MessageType.REQUEST_FAILED; requestId: number; reason: number }
  | { type: typeof MessageType.PROTOCOL_ERROR; requestId: 0; reason: number };

/** 帧格式非法或违反规范时抛出。 */
export class FrameError extends Error {}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function u16(view: DataView, offset: number): number {
  if (offset + 2 > view.byteLength) throw new FrameError("truncated u16");
  return view.getUint16(offset);
}

function utf8(bytes: Uint8Array, label: string): string {
  try {
    return textDecoder.decode(bytes);
  } catch {
    throw new FrameError(`invalid utf-8 in ${label}`);
  }
}

/** 解码一条二进制 WebSocket 消息（一条消息 = 一条协议记录）。 */
export function decodeFrame(data: Uint8Array): Frame {
  if (data.length < 5) throw new FrameError("frame shorter than 5-byte header");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const type = view.getUint8(0);
  const requestId = view.getUint32(1);
  const payload = data.subarray(5);

  switch (type) {
    case MessageType.AUTH: {
      if (requestId !== 0) throw new FrameError("AUTH requires request id 0");
      if (payload.length < 1) throw new FrameError("AUTH missing length byte");
      const n = payload[0] ?? 0;
      if (n === 0) throw new FrameError("AUTH password must not be empty");
      if (n > Limits.CREDENTIAL) throw new FrameError("AUTH password longer than limit");
      if (payload.length < 1 + n) throw new FrameError("AUTH truncated password");
      const pw = payload.slice(1, 1 + n);
      utf8(pw, "password"); // validation only
      if (payload.length !== 1 + n) throw new FrameError("AUTH has trailing bytes");
      return { type, requestId: 0, password: pw };
    }
    case MessageType.AUTH_OK:
    case MessageType.AUTH_FAIL: {
      if (requestId !== 0) throw new FrameError("auth result requires request id 0");
      if (payload.length !== 0) throw new FrameError("auth result must carry no payload");
      return { type, requestId: 0 } as Frame;
    }
    case MessageType.REQUEST: {
      if (requestId === 0) throw new FrameError("REQUEST requires a non-zero request id");
      if (payload.length < 2) throw new FrameError("REQUEST missing length");
      const n = u16(view, 5);
      if (n === 0) throw new FrameError("REQUEST resource id must not be empty");
      if (n > Limits.CREDENTIAL) throw new FrameError("REQUEST resource id longer than limit");
      if (payload.length < 2 + n) throw new FrameError("REQUEST truncated resource id");
      const raw = payload.subarray(2, 2 + n);
      utf8(raw, "resource id");
      if (payload.length !== 2 + n) throw new FrameError("REQUEST has trailing bytes");
      return { type, requestId, resourceId: utf8(raw, "resource id") };
    }
    case MessageType.RESPONSE_HEAD: {
      if (requestId === 0) throw new FrameError("RESPONSE_HEAD requires a non-zero request id");
      if (payload.length < 4) throw new FrameError("RESPONSE_HEAD missing status/count");
      const status = view.getUint16(5);
      if (status < 200 || status > 599) throw new FrameError("status out of range");
      const count = view.getUint16(7);
      if (count > Limits.HEADERS) throw new FrameError("too many headers");
      let offset = 4;
      const headers: Array<{ name: string; value: string }> = [];
      for (let i = 0; i < count; i++) {
        const nameLen = u16(view, 5 + offset);
        offset += 2;
        if (nameLen > Limits.HEADER_FIELD) throw new FrameError("header name too long");
        if (offset + nameLen > payload.length) throw new FrameError("truncated header name");
        const name = utf8(payload.subarray(offset, offset + nameLen), "header name");
        offset += nameLen;
        const valueLen = u16(view, 5 + offset);
        offset += 2;
        if (valueLen > Limits.HEADER_FIELD) throw new FrameError("header value too long");
        if (offset + valueLen > payload.length) throw new FrameError("truncated header value");
        const value = utf8(payload.subarray(offset, offset + valueLen), "header value");
        offset += valueLen;
        headers.push({ name, value });
      }
      if (offset !== payload.length) throw new FrameError("trailing bytes after headers");
      return { type, requestId, status, headers };
    }
    case MessageType.BODY_CHUNK: {
      if (requestId === 0) throw new FrameError("BODY_CHUNK requires a non-zero request id");
      if (payload.length > Limits.BODY_CHUNK) throw new FrameError("BODY_CHUNK larger than limit");
      return { type, requestId, body: payload.slice(0) };
    }
    case MessageType.RESPONSE_END: {
      if (requestId === 0) throw new FrameError("RESPONSE_END requires a non-zero request id");
      if (payload.length !== 0) throw new FrameError("RESPONSE_END must carry no payload");
      return { type, requestId };
    }
    case MessageType.REQUEST_REJECTED:
    case MessageType.REQUEST_FAILED: {
      if (requestId === 0) throw new FrameError("result frame requires a non-zero request id");
      if (payload.length !== 1) throw new FrameError("result frame must carry exactly one reason byte");
      const reason = payload[0];
      if (reason === undefined) throw new FrameError("result frame missing reason");
      return { type, requestId, reason } as Frame;
    }
    case MessageType.PROTOCOL_ERROR: {
      if (requestId !== 0) throw new FrameError("PROTOCOL_ERROR requires request id 0");
      if (payload.length !== 1) throw new FrameError("PROTOCOL_ERROR must carry exactly one reason byte");
      const reason = payload[0];
      if (reason === undefined) throw new FrameError("PROTOCOL_ERROR missing reason");
      return { type, requestId: 0, reason };
    }
    default:
      throw new FrameError(`unknown frame type 0x${type.toString(16)}`);
  }
}

function header(type: number, requestId: number, payloadLength: number): { buf: Uint8Array<ArrayBuffer>; view: DataView } {
  const buf = new Uint8Array(5 + payloadLength);
  const view = new DataView(buf.buffer);
  view.setUint8(0, type);
  view.setUint32(1, requestId);
  return { buf, view };
}

function fieldBytes(view: DataView, buf: Uint8Array, offset: number, value: string): number {
  const bytes = textEncoder.encode(value);
  if (bytes.length > 0xffff) throw new FrameError("field too long to encode");
  view.setUint16(offset, bytes.length);
  buf.set(bytes, offset + 2);
  return offset + 2 + bytes.length;
}

export function encodeFrame(frame: Frame): Uint8Array<ArrayBuffer> {
  switch (frame.type) {
    case MessageType.AUTH: {
      if (frame.requestId !== 0) throw new FrameError("AUTH requires request id 0");
      const n = frame.password.length;
      if (n === 0) throw new FrameError("AUTH password must not be empty");
      if (n > Limits.CREDENTIAL) throw new FrameError("AUTH password longer than limit");
      const { buf, view } = header(frame.type, 0, 1 + n);
      view.setUint8(5, n);
      buf.set(frame.password, 6);
      return buf;
    }
    case MessageType.AUTH_OK:
    case MessageType.AUTH_FAIL: {
      if (frame.requestId !== 0) throw new FrameError("auth result requires request id 0");
      return header(frame.type, 0, 0).buf;
    }
    case MessageType.REQUEST: {
      if (frame.requestId === 0) throw new FrameError("REQUEST requires a non-zero request id");
      if (frame.resourceId.length === 0) throw new FrameError("REQUEST resource id must not be empty");
      const bytes = textEncoder.encode(frame.resourceId);
      if (bytes.length > Limits.CREDENTIAL) throw new FrameError("REQUEST resource id longer than limit");
      const { buf, view } = header(frame.type, frame.requestId, 2 + bytes.length);
      view.setUint16(5, bytes.length);
      buf.set(bytes, 7);
      return buf;
    }
    case MessageType.RESPONSE_HEAD: {
      if (frame.requestId === 0) throw new FrameError("RESPONSE_HEAD requires a non-zero request id");
      if (frame.status < 200 || frame.status > 599) throw new FrameError("status out of range");
      if (frame.headers.length > Limits.HEADERS) throw new FrameError("too many headers");
      let size = 4;
      for (const h of frame.headers) {
        if (textEncoder.encode(h.name).length > Limits.HEADER_FIELD || textEncoder.encode(h.value).length > Limits.HEADER_FIELD) {
          throw new FrameError("header field longer than limit");
        }
        size += 4 + textEncoder.encode(h.name).length + textEncoder.encode(h.value).length;
      }
      const { buf, view } = header(frame.type, frame.requestId, size);
      view.setUint16(5, frame.status);
      view.setUint16(7, frame.headers.length);
      let offset = 9;
      for (const h of frame.headers) {
        offset = fieldBytes(view, buf, offset, h.name);
        offset = fieldBytes(view, buf, offset, h.value);
      }
      return buf;
    }
    case MessageType.BODY_CHUNK: {
      if (frame.requestId === 0) throw new FrameError("BODY_CHUNK requires a non-zero request id");
      if (frame.body.length > Limits.BODY_CHUNK) throw new FrameError("BODY_CHUNK larger than limit");
      const { buf } = header(frame.type, frame.requestId, frame.body.length);
      buf.set(frame.body, 5);
      return buf;
    }
    case MessageType.RESPONSE_END: {
      if (frame.requestId === 0) throw new FrameError("RESPONSE_END requires a non-zero request id");
      return header(frame.type, frame.requestId, 0).buf;
    }
    case MessageType.REQUEST_REJECTED:
    case MessageType.REQUEST_FAILED: {
      if (frame.requestId === 0) throw new FrameError("result frame requires a non-zero request id");
      const { buf, view } = header(frame.type, frame.requestId, 1);
      view.setUint8(5, frame.reason);
      return buf;
    }
    case MessageType.PROTOCOL_ERROR: {
      if (frame.requestId !== 0) throw new FrameError("PROTOCOL_ERROR requires request id 0");
      const { buf, view } = header(frame.type, 0, 1);
      view.setUint8(5, frame.reason);
      return buf;
    }
  }
}
