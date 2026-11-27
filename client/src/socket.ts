/**
 * WebSocket 构造的内部接缝：仅供本仓库测试注入（例如用 ws:// 连接本地假网关）。
 * 生产代码必须保持默认实现——固定 wss:// 并由浏览器执行证书校验（SEC-01）。
 */
type WebSocketFactory = (url: string) => WebSocket;

let factory: WebSocketFactory | null = null;

/** 仅供测试；传 null 恢复默认实现。 */
export function setWebSocketFactoryForTests(f: WebSocketFactory | null): void {
  factory = f;
}

export function createWebSocket(url: string): WebSocket {
  if (factory) return factory(url);
  return new WebSocket(url);
}
