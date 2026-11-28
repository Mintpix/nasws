/**
 * 受控测试 socket：实现 NasTunnel 依赖的最小 WebSocket 表面，由测试手动驱动
 * open/message/close，用于验证「close 事件永不到达」与「失败后的迟到事件」
 * 等生命周期语义（不依赖真实网络时序）。
 */
type FrameSink = (data: ArrayBuffer) => void;

export class ControlledSocket {
  binaryType = "arraybuffer";
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: ArrayBuffer }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;

  sent: Array<Uint8Array> = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];
  /** 置位后 send() 抛错：驱动发送失败路径的终态转换测试。 */
  failSends = false;

  #closed = false;

  get closed(): boolean {
    return this.#closed;
  }

  send(data: ArrayBuffer | Uint8Array): void {
    if (this.failSends) throw new Error("send failed (test)");
    if (this.#closed) throw new Error("socket closed");
    this.sent.push(new Uint8Array(data instanceof ArrayBuffer ? data.slice(0) : data));
  }

  close(code?: number, reason?: string): void {
    this.closeCalls.push({ code, reason });
    this.#closed = true;
  }

  // ---- 测试驱动 ----

  open(): void {
    this.onopen?.();
  }

  deliver(frame: ArrayBuffer): void {
    this.onmessage?.({ data: frame });
  }

  closeFromPeer(code: number): void {
    this.#closed = true;
    this.onclose?.({ code });
  }
}

export type { FrameSink };
