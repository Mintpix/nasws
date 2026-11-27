/**
 * 本地验收页静态服务器（仅限本地受控环境使用）。
 * 用法：bun run testpage/serve.ts [port]
 */
const port = Number(process.argv[2] ?? 8080);
const root = new URL(".", import.meta.url).pathname;

const mime: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

Bun.serve({
  port,
  async fetch(req) {
    const url = new URL(req.url);
    const rel = url.pathname === "/" ? "/index.html" : url.pathname;
    // 简单穿越防护：拒绝 .. 段。
    if (rel.includes("..")) return new Response("forbidden", { status: 403 });
    const file = Bun.file(root + rel);
    if (!(await file.exists())) return new Response("not found", { status: 404 });
    const ext = rel.slice(rel.lastIndexOf("."));
    return new Response(file, { headers: { "content-type": mime[ext] ?? "application/octet-stream" } });
  },
});
console.log(`test page: http://localhost:${port}/`);
