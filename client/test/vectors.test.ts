import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  FrameError,
  MessageType,
  decodeFrame,
  encodeFrame,
  type Frame,
} from "../src/frames.ts";
import { decodeIp4p } from "../src/ip4p.ts";

// 与 Go 实现共用的一致性向量（protocol/vectors.json）。
type VectorHeader = { name: string; value: string };
type VectorExpect = {
  type: string;
  requestId: number;
  password?: string;
  resourceId?: string;
  status?: number;
  headers?: VectorHeader[];
  bodyHex?: string;
  reason?: number;
};
type VectorCase = {
  kind: "decode-ok" | "decode-error" | "encode" | "encode-error";
  name: string;
  hex: string;
  expect?: VectorExpect;
  frame?: VectorExpect;
};
type Vectors = {
  version: number;
  ip4p: Array<{ name: string; aaaa: string; expect: { port: number; address: string } | null }>;
  frames: VectorCase[];
};

const vectors: Vectors = JSON.parse(readFileSync(new URL("../../protocol/vectors.json", import.meta.url), "utf-8"));

const typeByName: Record<string, number> = {
  AUTH: MessageType.AUTH,
  AUTH_OK: MessageType.AUTH_OK,
  AUTH_FAIL: MessageType.AUTH_FAIL,
  REQUEST: MessageType.REQUEST,
  RESPONSE_HEAD: MessageType.RESPONSE_HEAD,
  BODY_CHUNK: MessageType.BODY_CHUNK,
  RESPONSE_END: MessageType.RESPONSE_END,
  REQUEST_REJECTED: MessageType.REQUEST_REJECTED,
  REQUEST_FAILED: MessageType.REQUEST_FAILED,
  PROTOCOL_ERROR: MessageType.PROTOCOL_ERROR,
};
const nameByType: Record<number, string> = Object.fromEntries(Object.entries(typeByName).map(([k, v]) => [v, k]));

function frameFrom(v: VectorExpect): Frame {
  const type = typeByName[v.type];
  if (type === undefined) throw new Error(`unknown type name ${v.type}`);
  const base = { type, requestId: v.requestId } as Frame;
  switch (type) {
    case MessageType.AUTH:
      return { type, requestId: v.requestId as 0, password: new TextEncoder().encode(v.password ?? "") };
    case MessageType.REQUEST:
      return { type, requestId: v.requestId, resourceId: v.resourceId ?? "" };
    case MessageType.RESPONSE_HEAD:
      return { type, requestId: v.requestId, status: v.status ?? 0, headers: v.headers ?? [] };
    case MessageType.BODY_CHUNK:
      return { type, requestId: v.requestId, body: hexBytes(v.bodyHex ?? "") };
    case MessageType.REQUEST_REJECTED:
    case MessageType.REQUEST_FAILED:
    case MessageType.PROTOCOL_ERROR:
      return { type, requestId: v.requestId, reason: v.reason ?? 0 } as Frame;
    default:
      return base;
  }
}

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function assertMatches(v: VectorExpect, got: Frame): void {
  expect(nameByType[got.type]).toBe(v.type);
  expect(got.requestId).toBe(v.requestId);
  if (v.password !== undefined) expect(new TextDecoder().decode((got as any).password)).toBe(v.password);
  if (v.resourceId !== undefined) expect((got as any).resourceId).toBe(v.resourceId);
  if (v.status !== undefined) expect((got as any).status).toBe(v.status);
  if (v.headers !== undefined) expect((got as any).headers).toEqual(v.headers);
  if (v.bodyHex !== undefined) expect(bytesHex((got as any).body)).toBe(v.bodyHex);
  if (v.reason !== undefined) expect((got as any).reason).toBe(v.reason);
}

describe("ip4p conformance vectors", () => {
  test("covers every case", () => {
    expect(vectors.ip4p.length).toBeGreaterThan(0);
  });
  for (const c of vectors.ip4p) {
    test(c.name, () => {
      const got = decodeIp4p(c.aaaa);
      if (c.expect === null) {
        expect(got).toBeNull();
      } else {
        expect(got).toEqual({ port: c.expect.port, address: c.expect.address });
      }
    });
  }
});

describe("frame decode conformance vectors", () => {
  for (const c of vectors.frames.filter((f) => f.kind === "decode-ok" || f.kind === "decode-error")) {
    test(c.name, () => {
      const raw = hexBytes(c.hex);
      if (c.kind === "decode-error") {
        expect(() => decodeFrame(raw)).toThrow(FrameError);
        return;
      }
      const got = decodeFrame(raw);
      assertMatches(c.expect!, got);
      // 规范编码：解码后重编码必须逐字节还原。
      expect(bytesHex(encodeFrame(got))).toBe(c.hex);
    });
  }
});

describe("frame encode conformance vectors", () => {
  for (const c of vectors.frames.filter((f) => f.kind === "encode" || f.kind === "encode-error")) {
    test(c.name, () => {
      const frame = frameFrom(c.frame!);
      if (c.kind === "encode-error") {
        expect(() => encodeFrame(frame)).toThrow(FrameError);
        return;
      }
      const got = encodeFrame(frame);
      expect(bytesHex(got)).toBe(c.hex);
      const back = decodeFrame(got);
      assertMatches(c.frame!, back);
    });
  }
});
