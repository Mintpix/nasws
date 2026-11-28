/**
 * 本地受控验收的环回 HTTP fixture：只监听 127.0.0.1，提供固定文本资源。
 * 用法：bun run tooling/fixture-internal.ts [port]
 *
 * /trickle-hang 供 S9 使用：先发出部分响应体并刷新，然后挂起等待取消；
 * 通过 stdout 行（PARTIAL / CANCELED）向验收脚本提供确定性证据。
 */
const port = Number(process.argv[2] ?? 8080);

Bun.serve({
  port,
  hostname: "127.0.0.1",
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/welcome") {
      return new Response("hello from internal", {
        headers: { "content-type": "text/plain" },
      });
    }
    if (url.pathname === "/trickle-hang") {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("partial-"));
          console.log("PARTIAL /trickle-hang");
        },
        async cancel() {
          console.log("CANCELED /trickle-hang");
        },
      });
      return new Response(stream, {
        headers: { "content-type": "application/octet-stream" },
      });
    }
    return new Response("not found", { status: 404 });
  },
});
console.log(`internal fixture: http://127.0.0.1:${port}/welcome`);

export {};
