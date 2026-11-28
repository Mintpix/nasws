import { describe, expect, test, afterAll } from "bun:test";
import { MessageType, decodeFrame, encodeFrame } from "../src/frames.ts";
import { NasTunnel, TunnelError, ValidationError } from "../src/tunnel.ts";
import type { Frame } from "../src/frames.ts";
import { ControlledSocket } from "./controlled-socket.ts";

// 用 Bun.serve 的 WebSocket 实现充当"假网关"，走 ws://（经注入的工厂）。
// TLS 行为由 Go 网关的集成测试与真实浏览器验收覆盖；这里验证客户端语义。
type FakeGatewayOptions = {
  password: string;
  authMode?: "ok" | "fail" | "ok-twice";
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
            if (opts.authMode === "ok-twice") {
              ws.send(encodeFrame({ type: MessageType.AUTH_OK, requestId: 0 }));
            }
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

// 作用域化 socket 注入：仅在 connect() 的同步构造调用期间替换
// globalThis.WebSocket，无论成败都在 finally 恢复；记录构造时收到的 URL。
function withWebSocketOverride(
  impl: (url: string, real: typeof WebSocket) => WebSocket,
  invoke: () => Promise<NasTunnel>,
): { promise: Promise<NasTunnel>; urls: string[] } {
  const original = globalThis.WebSocket;
  const urls: string[] = [];
  const Fake = function (url: string) {
    urls.push(url);
    return impl(url, original);
  } as unknown as typeof WebSocket;
  globalThis.WebSocket = Fake;
  try {
    return { promise: invoke(), urls };
  } finally {
    globalThis.WebSocket = original;
  }
}

// 集成测试经作用域注入把 wss:// 重写为 ws://（TLS 行为由 Go 集成测试与真实
// 浏览器验收覆盖）；这里走完整 connect() 路径并断言构造收到 wss:// URL。
function connectVia(port: number, password: string, timeoutMs?: number): {
  promise: Promise<NasTunnel>;
  urls: string[];
} {
  return withWebSocketOverride(
    (url, real) => new real(url.replace("wss://", "ws://")),
    () =>
      NasTunnel.connect({
        host: "127.0.0.1",
        port,
        password,
        ...(timeoutMs !== undefined ? { handshakeTimeoutMs: timeoutMs } : {}),
      }),
  );
}

const c: Array<[number, string]> = [];

describe("NasTunnel against a fake gateway", () => {
  test("connect, authenticate, request and aggregate response", async () => {
    const gw = startFakeGateway({
      password: "pw",
      resources: {
        welcome: { status: 200, headers: [{ name: "content-type", value: "text/plain" }], body: "hello from internal" },
      },
    });
    deferClose(gw.close);

    const { promise, urls } = connectVia(gw.port, "pw");
    expect(urls[0]?.startsWith("wss://")).toBe(true); // 构造收到 wss:// URL
    const tunnel = await promise;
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
    const { promise } = connectVia(gw.port, "nope");
    await expect(promise).rejects.toMatchObject({ name: "TunnelError", kind: "auth" });
  });

  test("unknown resource rejects with kind=rejected", async () => {
    const gw = startFakeGateway({
      password: "pw",
      resources: { welcome: { status: 200, body: "x" } },
    });
    deferClose(gw.close);
        const { promise, urls } = connectVia(gw.port, "pw");
    expect(urls[0]?.startsWith("wss://")).toBe(true);
    const tunnel = await promise;
    await expect(tunnel.request("nope")).rejects.toMatchObject({ kind: "rejected", detail: { reason: 1 } });
    tunnel.close();
  });

  test("disconnect fails all in-flight requests (CON-13 client side)", async () => {
    const gw = startFakeGateway({ password: "pw" });
    deferClose(gw.close);
        const { promise, urls } = connectVia(gw.port, "pw");
    expect(urls[0]?.startsWith("wss://")).toBe(true);
    const tunnel = await promise;
    const pending = tunnel.request("anything");
    tunnel.close();
    await expect(pending).rejects.toMatchObject({ kind: "closed" });
    expect(tunnel.state).toBe("closed");
  });

  test("request before ready rejects", async () => {
    const gw = startFakeGateway({ password: "pw" });
    deferClose(gw.close);
    // 未认证的隧道无法直接构造——通过 closed 状态断言语义。
        const { promise, urls } = connectVia(gw.port, "pw");
    expect(urls[0]?.startsWith("wss://")).toBe(true);
    const tunnel = await promise;
    tunnel.close();
    await expect(tunnel.request("welcome")).rejects.toMatchObject({ kind: "closed" });
  });

  test("second AUTH_OK after ready is a protocol violation", async () => {
    const gw = startFakeGateway({ password: "pw", authMode: "ok-twice" });
    deferClose(gw.close);
        const { promise, urls } = connectVia(gw.port, "pw");
    expect(urls[0]?.startsWith("wss://")).toBe(true);
    const tunnel = await promise;
    expect(tunnel.state).toBe("ready");

    const closeEvents: Array<{ state: string; error?: TunnelError }> = [];
    let notifyClose!: () => void;
    const closedEvent = new Promise<void>((r) => (notifyClose = r));
    tunnel.onClose((state, error) => {
      closeEvents.push({ state, error });
      notifyClose();
    });

    // 假网关在同一连接上再发一次 AUTH_OK：客户端必须按协议违反关闭（4002）。
    const pending = tunnel.request("welcome").catch((e: TunnelError) => e);
    const err = (await pending) as TunnelError;
    expect(err.kind).toBe("protocol");
    expect(tunnel.state).toBe("closed");
    await closedEvent;
    expect(closeEvents[0]?.error?.kind).toBe("protocol");
  });
});

describe("NasTunnel lifecycle with a controlled socket", () => {
  function readyTunnel(): { sock: ControlledSocket; tunnel: Promise<NasTunnel> } {
    const sock = new ControlledSocket();
    const { promise: tunnel, urls } = withWebSocketOverride(
      () => sock as unknown as WebSocket,
      () => NasTunnel.connect({ host: "127.0.0.1", port: 1, password: "pw" }),
    );
    expect(urls[0]?.startsWith("wss://")).toBe(true);
    sock.open();
    const auth = sock.sent[0];
    if (!auth) throw new Error("AUTH frame was not sent");
    expect(decodeFrame(auth).type).toBe(MessageType.AUTH);
    sock.deliver(encodeFrame({ type: MessageType.AUTH_OK, requestId: 0 }).buffer as ArrayBuffer);
    return { sock, tunnel };
  }

  test("terminal state applies without any close event; late frames are ignored", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;

    const closeEvents: Array<{ state: string; error?: TunnelError }> = [];
    let notifyClose!: () => void;
    const closedEvent = new Promise<void>((r) => (notifyClose = r));
    tunnel.onClose((state, error) => {
      closeEvents.push({ state, error });
      notifyClose();
    });

    const inflight = tunnel.request("welcome").catch((e: TunnelError) => e);
    // 服务端违反：认证完成后再次 AUTH_OK；close 事件永不到达。
    sock.deliver(encodeFrame({ type: MessageType.AUTH_OK, requestId: 0 }).buffer as ArrayBuffer);
    const err = (await inflight) as TunnelError;
    expect(err.kind).toBe("protocol");
    expect(tunnel.state).toBe("closed"); // 无 close 事件也立即终态
    expect(sock.closeCalls[0]?.code).toBe(4002);
    await closedEvent;
    expect(closeEvents[0]?.error?.kind).toBe("protocol");

    // 迟到的业务帧：不抛异常、不再改变状态、不再通知。
    sock.deliver(
      encodeFrame({
        type: MessageType.RESPONSE_HEAD,
        requestId: 99,
        status: 200,
        headers: [],
      }).buffer as ArrayBuffer,
    );
    expect(tunnel.state).toBe("closed");
    expect(closeEvents).toHaveLength(1);
    await expect(tunnel.request("welcome")).rejects.toMatchObject({ kind: "closed" });
  });

  test("AUTH_FAIL clears auth callbacks; late AUTH_OK cannot revive the tunnel", async () => {
    const sock = new ControlledSocket();
    const { promise: pending } = withWebSocketOverride(
      () => sock as unknown as WebSocket,
      () => NasTunnel.connect({ host: "127.0.0.1", port: 1, password: "pw" }),
    );
    sock.open();
    sock.deliver(encodeFrame({ type: MessageType.AUTH_FAIL, requestId: 0 }).buffer as ArrayBuffer);
    await expect(pending).rejects.toMatchObject({ name: "TunnelError", kind: "auth" });
    expect(sock.closeCalls[0]?.code).toBe(4001);

    // 认证失败后迟到的 AUTH_OK：不得复活隧道，也不得二次关闭。
    sock.deliver(encodeFrame({ type: MessageType.AUTH_OK, requestId: 0 }).buffer as ArrayBuffer);
    expect(sock.closeCalls).toHaveLength(1);
  });

  test("handshake timeout terminates even if the socket never opens", async () => {
    const sock = new ControlledSocket();
    const { promise: pending } = withWebSocketOverride(
      () => sock as unknown as WebSocket,
      () => NasTunnel.connect({ host: "127.0.0.1", port: 1, password: "pw", handshakeTimeoutMs: 50 }),
    );
    await expect(pending).rejects.toMatchObject({
      name: "TunnelError",
      kind: "closed",
      message: expect.stringContaining("timed out"),
    });
    expect(sock.closeCalls).toHaveLength(1);

    // 超时后 socket 才打开：不得发送 AUTH，不得复活。
    sock.open();
    expect(sock.sent).toHaveLength(0);
  });

  test("duplicate RESPONSE_HEAD is a protocol violation", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;
    const inflight = tunnel.request("welcome").catch((e: TunnelError) => e);
    const head = encodeFrame({
      type: MessageType.RESPONSE_HEAD,
      requestId: 1,
      status: 200,
      headers: [],
    });
    sock.deliver(head.buffer as ArrayBuffer);
    sock.deliver(head.buffer as ArrayBuffer); // 重复 HEAD
    const err = (await inflight) as TunnelError;
    expect(err.kind).toBe("protocol");
    expect(tunnel.state).toBe("closed");
  });

  test("REQUEST_REJECTED after RESPONSE_HEAD is a protocol violation", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;
    const inflight = tunnel.request("welcome").catch((e: TunnelError) => e);
    sock.deliver(
      encodeFrame({ type: MessageType.RESPONSE_HEAD, requestId: 1, status: 200, headers: [] }).buffer as ArrayBuffer,
    );
    sock.deliver(encodeFrame({ type: MessageType.REQUEST_REJECTED, requestId: 1, reason: 1 }).buffer as ArrayBuffer);
    const err = (await inflight) as TunnelError;
    expect(err.kind).toBe("protocol");
    expect(tunnel.state).toBe("closed");
  });

  test("send failure terminates without any close event; late events ignored", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;

    const closeEvents: Array<{ state: string; error?: TunnelError }> = [];
    let notifyClose!: () => void;
    const closedEvent = new Promise<void>((r) => (notifyClose = r));
    tunnel.onClose((state, error) => {
      closeEvents.push({ state, error });
      notifyClose();
    });

    sock.failSends = true;
    const inflight = tunnel.request("welcome").catch((e: TunnelError) => e);
    const err = (await inflight) as TunnelError;
    expect(err.kind).toBe("closed");
    expect(err.message).toContain("send failed");
    expect(tunnel.state).toBe("closed"); // 无 close 事件也立即终态
    expect(sock.closeCalls.length).toBeGreaterThan(0);
    await closedEvent;
    expect(closeEvents).toHaveLength(1);

    // 迟到事件：不抛异常、不改变状态、不再通知。
    sock.deliver(
      encodeFrame({ type: MessageType.RESPONSE_HEAD, requestId: 1, status: 200, headers: [] }).buffer as ArrayBuffer,
    );
    sock.closeFromPeer(1000);
    expect(tunnel.state).toBe("closed");
    expect(closeEvents).toHaveLength(1);
  });

  test("local close terminates immediately; late close event does not double-notify", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;

    const closeEvents: Array<{ state: string; error?: TunnelError }> = [];
    let notifyClose!: () => void;
    const closedEvent = new Promise<void>((r) => (notifyClose = r));
    tunnel.onClose((state, error) => {
      closeEvents.push({ state, error });
      notifyClose();
    });

    const inflight = tunnel.request("welcome").catch((e: TunnelError) => e);
    tunnel.close();
    const err = (await inflight) as TunnelError;
    expect(err.kind).toBe("closed");
    expect(tunnel.state).toBe("closed"); // close() 立即终态，不等 close 事件
    expect(sock.closeCalls[0]?.code).toBe(4000);
    await closedEvent;
    expect(closeEvents).toHaveLength(1);

    // 迟到的对端 close 事件：幂等，不重复通知。
    sock.closeFromPeer(1000);
    expect(tunnel.state).toBe("closed");
    expect(closeEvents).toHaveLength(1);
  });

  test("a throwing close listener cannot prevent socket closure or other listeners", async () => {
    const { sock, tunnel: pending } = readyTunnel();
    const tunnel = await pending;

    const seen: Array<string> = [];
    let notifyClose!: () => void;
    const closedEvent = new Promise<void>((r) => (notifyClose = r));
    tunnel.onClose(() => {
      throw new Error("listener bug");
    });
    tunnel.onClose((state) => {
      seen.push(state);
      notifyClose();
    });

    tunnel.close();
    expect(tunnel.state).toBe("closed");
    expect(sock.closeCalls.length).toBeGreaterThan(0); // 抛异常的监听器不阻止关闭
    await closedEvent; // 第二个监听器仍被通知
    expect(seen).toEqual(["closed"]);
  });
});

const closers: Array<() => void> = [];
function deferClose(close: () => void): void {
  closers.push(close);
}
afterAll(() => {
  for (const c of closers) c();
});
