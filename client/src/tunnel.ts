/**
 * nasws 隧道客户端：WSS 连接 + 首条消息认证 + 有界多路复用的请求/响应语义。
 * 安全要求（spec ③）：始终 wss://，证书校验由浏览器执行，客户端不提供关闭校验的选项；
 * 认证成功前不发业务请求；连接断开时所有在途请求以失败结束（CON-13 客户端侧）。
 */
import {
  CloseCode,
  FrameError,
  Frame,
  Limits,
  MessageType,
  RejectReason,
  FailReason,
  decodeFrame,
  encodeFrame,
} from "./frames.ts";
import { createWebSocket } from "./socket.ts";

export type TunnelState = "connecting" | "authenticating" | "ready" | "closed";

export type TunnelResponse = {
  status: number;
  headers: Array<{ name: string; value: string }>;
  body: Uint8Array;
};

export type TunnelErrorKind = "closed" | "auth" | "rejected" | "failed" | "protocol";

export class TunnelError extends Error {
  constructor(
    public readonly kind: TunnelErrorKind,
    message: string,
    public readonly detail?: { closeCode?: number; reason?: number },
  ) {
    super(message);
    this.name = "TunnelError";
  }
}

export type ConnectOptions = {
  /** 固定连接主机名（如 nas.example.com）；证书按它校验。 */
  host: string;
  /** 服务发现得到的公网端口。 */
  port: number;
  /** 共享密码；作为 TLS 后首条应用消息发送（SEC-02：不持久化）。 */
  password: string;
  /** 建连与认证的总时限（毫秒）；超时后放弃并关闭。默认 15000。 */
  handshakeTimeoutMs?: number;
};

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

function assertValidHost(host: string): void {
  if (!/^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(host) || host.includes("..")) {
    throw new ValidationError(`invalid connection hostname: ${JSON.stringify(host)}`);
  }
}

function assertValidPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ValidationError(`invalid port: ${port}`);
  }
}

function assertValidPassword(password: string): void {
  const bytes = new TextEncoder().encode(password);
  if (bytes.length === 0) throw new ValidationError("password must not be empty");
  if (bytes.length > Limits.CREDENTIAL) throw new ValidationError("password longer than wire limit");
}

function assertValidResourceId(resourceId: string): void {
  const bytes = new TextEncoder().encode(resourceId);
  if (bytes.length === 0) throw new ValidationError("resource id must not be empty");
  if (bytes.length > Limits.CREDENTIAL) throw new ValidationError("resource id longer than wire limit");
}

type inflight = {
  head?: { status: number; headers: Array<{ name: string; value: string }> };
  body: Uint8Array[];
  total: number;
  resolve: (r: TunnelResponse) => void;
  reject: (e: TunnelError) => void;
};

export class NasTunnel {
  #state: TunnelState = "connecting";
  #ws: WebSocket;
  #nextRequestId = 1;
  #inflight = new Map<number, inflight>();
  /** 认证消息发出后立即清空；凭证不驻留内存。 */
  #password: string | null;
  #authResolve?: () => void;
  #authReject?: (e: TunnelError) => void;
  #closeListeners = new Set<(state: TunnelState, error?: TunnelError) => void>();

  private constructor(ws: WebSocket, password: string) {
    this.#ws = ws;
    this.#password = password;
    ws.binaryType = "arraybuffer";
    ws.onopen = () => {
      this.#state = "authenticating";
      // 凭证作为 TLS 后首条应用消息（CON-03）；发出后立即丢弃（SEC-02）。
      const encoder = new TextEncoder();
      const password = this.#password;
      this.#password = null;
      if (password === null) return this.#protocolViolation();
      this.#send({
        type: MessageType.AUTH,
        requestId: 0,
        password: encoder.encode(password),
      });
    };
    ws.onmessage = (event) => this.#onMessage(event);
    ws.onclose = (event) => this.#onClose(event.code);
    ws.onerror = () => {
      /* onclose 跟随到达，由它统一处理 */
    };
  }

  /** 建连并完成认证；失败抛 TunnelError / ValidationError。 */
  static connect(options: ConnectOptions): Promise<NasTunnel> {
    try {
      assertValidHost(options.host);
      assertValidPort(options.port);
      assertValidPassword(options.password);
    } catch (e) {
      return Promise.reject(e);
    }
    const url = `wss://${options.host}:${options.port}${"/ws"}`;
    const ws = createWebSocket(url);
    return new Promise<NasTunnel>((resolve, reject) => {
      const tunnel = new NasTunnel(ws, options.password);
      const timeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
      const timer = setTimeout(() => {
        try {
          ws.close();
        } catch {
          /* already closed */
        }
        reject(new TunnelError("closed", "handshake or authentication timed out"));
      }, timeoutMs);
      tunnel.#authResolve = () => {
        clearTimeout(timer);
        tunnel.#state = "ready";
        resolve(tunnel);
      };
      tunnel.#authReject = (e) => {
        clearTimeout(timer);
        reject(e);
      };
    });
  }

  get state(): TunnelState {
    return this.#state;
  }

  /** 连接关闭通知（含失败语义），注册多个监听器。 */
  onClose(listener: (state: TunnelState, error?: TunnelError) => void): () => void {
    this.#closeListeners.add(listener);
    return () => this.#closeListeners.delete(listener);
  }

  /**
   * 请求一个白名单资源；返回聚合后的响应（v1 缓冲整个响应体）。
   * 资源被拒 / 上游失败 / 连接中断分别以不同 kind 的 TunnelError 报告。
   */
  request(resourceId: string): Promise<TunnelResponse> {
    if (this.#state !== "ready") {
      return Promise.reject(new TunnelError("closed", `tunnel not ready (state=${this.#state})`));
    }
    try {
      assertValidResourceId(resourceId);
    } catch (e) {
      return Promise.reject(e);
    }
    const requestId = this.#nextRequestId++;
    return new Promise<TunnelResponse>((resolve, reject) => {
      this.#inflight.set(requestId, { body: [], total: 0, resolve, reject });
      this.#send({ type: MessageType.REQUEST, requestId, resourceId });
    });
  }

  /** 主动关闭；所有在途请求以失败结束。 */
  close(): void {
    this.#ws.close(CloseCode.SERVER_SHUTDOWN, "client closing");
  }

  #send(frame: Frame): void {
    try {
      this.#ws.send(encodeFrame(frame));
    } catch (e) {
      const err = new TunnelError("closed", `send failed: ${String(e)}`);
      // 认证阶段的发送失败必须立即让 connect() 的 Promise 失败。
      this.#authReject?.(err);
      this.#authReject = undefined;
      this.#failAll(err);
    }
  }

  #onMessage(event: MessageEvent): void {
    if (typeof event.data === "string") {
      // 文本帧是协议错误。
      this.#protocolViolation();
      return;
    }
    let frame: Frame;
    try {
      frame = decodeFrame(new Uint8Array(event.data));
    } catch (e) {
      this.#protocolViolation();
      return;
    }
    switch (frame.type) {
      case MessageType.AUTH_OK: {
        this.#authResolve?.();
        this.#authResolve = undefined;
        this.#authReject = undefined;
        return;
      }
      case MessageType.AUTH_FAIL: {
        const e = new TunnelError("auth", "authentication failed", { closeCode: CloseCode.AUTH_FAILED });
        this.#authReject?.(e);
        this.#authReject = undefined;
        this.#failAll(e);
        return;
      }
      case MessageType.RESPONSE_HEAD: {
        const entry = this.#inflight.get(frame.requestId);
        if (!entry) return this.#protocolViolation();
        entry.head = { status: frame.status, headers: frame.headers };
        return;
      }
      case MessageType.BODY_CHUNK: {
        const entry = this.#inflight.get(frame.requestId);
        if (!entry || !entry.head) return this.#protocolViolation();
        entry.total += frame.body.length;
        if (entry.total > Limits.RESPONSE_TOTAL) {
          this.#inflight.delete(frame.requestId);
          entry.reject(new TunnelError("failed", "response body over limit", { reason: FailReason.UPSTREAM_ERROR }));
          this.#protocolViolation();
          return;
        }
        entry.body.push(frame.body);
        return;
      }
      case MessageType.RESPONSE_END: {
        const entry = this.#inflight.get(frame.requestId);
        if (!entry || !entry.head) return this.#protocolViolation();
        this.#inflight.delete(frame.requestId);
        entry.resolve({ status: entry.head.status, headers: entry.head.headers, body: concat(entry.body) });
        return;
      }
      case MessageType.REQUEST_REJECTED: {
        const entry = this.#inflight.get(frame.requestId);
        if (!entry) return this.#protocolViolation();
        this.#inflight.delete(frame.requestId);
        const what =
          frame.reason === RejectReason.OVER_IN_FLIGHT_LIMIT ? "over in-flight limit" : "unknown resource";
        entry.reject(new TunnelError("rejected", `request rejected: ${what}`, { reason: frame.reason }));
        return;
      }
      case MessageType.REQUEST_FAILED: {
        const entry = this.#inflight.get(frame.requestId);
        if (!entry) return this.#protocolViolation();
        this.#inflight.delete(frame.requestId);
        const what = frame.reason === FailReason.REQUEST_TIMEOUT ? "timed out" : "upstream error";
        entry.reject(new TunnelError("failed", `request failed: ${what}`, { reason: frame.reason }));
        return;
      }
      case MessageType.PROTOCOL_ERROR: {
        this.#protocolViolation(frame.reason);
        return;
      }
      default:
        this.#protocolViolation();
    }
  }

  #onClose(code: number): void {
    const wasReady = this.#state;
    this.#state = "closed";
    let error: TunnelError | undefined;
    if (code === CloseCode.AUTH_FAILED) {
      error = new TunnelError("auth", "connection closed: auth failure", { closeCode: code });
    } else if (code === CloseCode.PROTOCOL_ERROR) {
      error = new TunnelError("protocol", "connection closed: protocol error", { closeCode: code });
    } else if (code === CloseCode.IDLE_TIMEOUT) {
      error = new TunnelError("closed", "connection closed: idle timeout", { closeCode: code });
    } else if (code === CloseCode.SLOW_CLIENT) {
      error = new TunnelError("closed", "connection closed: slow client", { closeCode: code });
    } else if (wasReady !== "closed") {
      error = new TunnelError("closed", `connection closed (code=${code})`, { closeCode: code });
    }
    this.#authReject?.(error ?? new TunnelError("closed", "connection closed before auth completed"));
    this.#authReject = undefined;
    this.#failAll(error ?? new TunnelError("closed", "connection closed"));
    for (const listener of this.#closeListeners) {
      listener(this.#state, error);
    }
  }

  #protocolViolation(reason?: number): void {
    const e = new TunnelError("protocol", "protocol violation", { reason });
    this.#failAll(e);
    try {
      this.#ws.close(CloseCode.PROTOCOL_ERROR, "client protocol violation");
    } catch {
      /* already closing */
    }
  }

  #failAll(error: TunnelError): void {
    for (const [rid, entry] of this.#inflight) {
      this.#inflight.delete(rid);
      entry.reject(error);
    }
  }
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export { FrameError };
