import { describe, expect, test } from "bun:test";
import { MessageType, decodeFrame, encodeFrame } from "../src/frames.ts";
import { NasTunnel, TunnelError } from "../src/tunnel.ts";
import type { Frame } from "../src/frames.ts";

// 用 Bun.serve 的 WebSocket 实现充当"假网关"，走 ws://（经注入的工厂）。
// TLS 行为由 Go 网关的集成测试与真实浏览器验收覆盖；这里验证客户端语义。
type FakeGatewayOptions = {
  password: string;
  authMode?: "ok" | "fail";
  resources?: Record<string, { status: number; headers?: Array<{ name: string; value: string }>; body: string }>;
};

function startFakeGateway(opts: FakeGatewayOptions): { port: number; close: () => void } {
  const wsHandler: Bun.WebSocketHandler<{ authed: boolean }> = {
    open(ws) {
      ws.data.authed = false;
    },
    message(ws, message) {
      if (typeof message === "string") throw new Error("test gateway received text frame");
      const frame = decodeFrame(message);
      switch (frame.type) {
        case MessageType.AUTH: {
          const ok = opts.authMode !== "fail" && new TextDecoder().decode(frame.password) === opts.password;
          if (ok) {
            ws.data.authed = true;
            ws.send(encodeFrame({ type: MessageType.AUTH_OK, requestId: 0 }));
          } else {
            ws.send(encodeFrame({ type: MessageType.AUTH_FAIL, requestId: 0 }));
            ws.close(4001, "auth failed");
          }
          return;
        }
        case MessageType.REQUEST: {
          if (!ws.data.authed) {
            ws.send(encodeFrame({ type: MessageType.PROTOCOL_ERROR, requestId: 0, reason: 3 }));
            ws.close(4002, "protocol error");
            return;
          }
          const resource = opts.resources?.[frame.resourceId];
          if (!resource) {
            ws.send(encodeFrame({ type: MessageType.REQUEST_REJECTED, requestId: frame.requestId, reason: 1 }));
            return;
          }
          ws.send(
            encodeFrame({
              type: MessageType.RESPONSE_HEAD,
              requestId: frame.requestId,
              status: resource.status,
              headers: resource.headers ?? [],
            }),
          );
          ws.send(
            encodeFrame({
              type: MessageType.BODY_CHUNK,
              requestId: frame.requestId,
              body: new TextEncoder().encode(resource.body),
            }),
          );
          ws.send(encodeFrame({ type: MessageType.RESPONSE_END, requestId: frame.requestId }));
          return;
        }
        default:
          return;
      }
    },
  };
  const server = Bun.serve({
    port: 0,
    fetch(req, server) {
      if (server.upgrade(req, { data: { authed: false } })) return undefined as unknown as Response;
      return new Response("upgrade failed", { status: 400 });
    },
    websocket: wsHandler,
  });
  if (server.port === undefined) throw new Error("fake gateway has no port");
  const port: number = server.port;
  return { port, close: () => server.stop(true) };
}

const wsOverTcp = (url: string) => new WebSocket(url.replace("wss://", "ws://"));

describe("NasTunnel against a fake gateway", () => {
  test("connect, authenticate, request and aggregate response", async () => {
    const gw = startFakeGateway({
      password: "pw",
      resources: {
        welcome: { status: 200, headers: [{ name: "content-type", value: "text/plain" }], body: "hello from internal" },
      },
    });
    deferClose(gw.close);

    const tunnel = await NasTunnel.connect({
      host: "127.0.0.1",
      port: gw.port,
      password: "pw",
      makeWebSocket: wsOverTcp,
    });
    expect(tunnel.state).toBe("ready");

    const res = await tunnel.request("welcome");
    expect(res.status).toBe(200);
    expect(res.headers).toEqual([{ name: "content-type", value: "text/plain" }]);
    expect(new TextDecoder().decode(res.body)).toBe("hello from internal");

    tunnel.close();
  });

  test("wrong password rejects with kind=auth", async () => {
    const gw = startFakeGateway({ password: "pw", authMode: "fail" });
    deferClose(gw.close);
    await expect(
      NasTunnel.connect({ host: "127.0.0.1", port: gw.port, password: "nope", makeWebSocket: wsOverTcp }),
    ).rejects.toMatchObject({ name: "TunnelError", kind: "auth" });
  });

  test("unknown resource rejects with kind=rejected", async () => {
    const gw = startFakeGateway({
      password: "pw",
      resources: { welcome: { status: 200, body: "x" } },
    });
    deferClose(gw.close);
    const tunnel = await NasTunnel.connect({ host: "127.0.0.1", port: gw.port, password: "pw", makeWebSocket: wsOverTcp });
    await expect(tunnel.request("nope")).rejects.toMatchObject({ kind: "rejected", detail: { reason: 1 } });
    tunnel.close();
  });

  test("disconnect fails all in-flight requests (CON-13 client side)", async () => {
    const gw = startFakeGateway({ password: "pw" });
    deferClose(gw.close);
    const tunnel = await NasTunnel.connect({ host: "127.0.0.1", port: gw.port, password: "pw", makeWebSocket: wsOverTcp });
    const pending = tunnel.request("anything");
    tunnel.close();
    await expect(pending).rejects.toMatchObject({ kind: "closed" });
    expect(tunnel.state).toBe("closed");
  });

  test("request before ready rejects", async () => {
    const gw = startFakeGateway({ password: "pw" });
    deferClose(gw.close);
    // 未认证的隧道无法直接构造——通过 closed 状态断言语义。
    const tunnel = await NasTunnel.connect({ host: "127.0.0.1", port: gw.port, password: "pw", makeWebSocket: wsOverTcp });
    tunnel.close();
    await expect(tunnel.request("welcome")).rejects.toMatchObject({ kind: "closed" });
  });
});

const closers: Array<() => void> = [];
import { afterAll } from "bun:test";
function deferClose(close: () => void): void {
  closers.push(close);
}
afterAll(() => {
  for (const c of closers) c();
});
