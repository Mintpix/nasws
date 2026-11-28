/**
 * WebSocket 构造：生产实现固定为浏览器原生 WebSocket（SEC-01：始终 wss://，
 * 证书校验由浏览器执行，本层不提供任何关闭校验的选项）。
 * 测试在同步构造调用期间作用域化地替换 globalThis.WebSocket 并在 finally
 * 恢复，不引入任何生产侧接缝。
 */
export function createWebSocket(url: string): WebSocket {
  return new WebSocket(url);
}
