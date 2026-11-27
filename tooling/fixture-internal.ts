/**
 * 本地受控验收的环回 HTTP fixture：只监听 127.0.0.1，提供固定文本资源。
 * 用法：bun run tooling/fixture-internal.ts [port]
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
    return new Response("not found", { status: 404 });
  },
});
console.log(`internal fixture: http://127.0.0.1:${port}/welcome`);
