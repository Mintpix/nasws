/**
 * 本地验收页静态服务器：仅绑定环回，仅提供构建产物（index.html + dist/bundle.js）。
 * 用法：bun run testpage/serve.ts [port] [--cert <pem>] [--key <pem>]
 * 传入 --cert/--key 时以 HTTPS 提供服务（配合 tooling/gen-cert.sh 生成的本地受信 CA，
 * 证书 SAN 已覆盖 localhost）。
 */
const args = process.argv.slice(2);
const portArg = args.find((a) => !a.startsWith("--"));
const port = Number(portArg ?? 8080);
const certIdx = args.indexOf("--cert");
const keyIdx = args.indexOf("--key");
const certFile = certIdx >= 0 ? args[certIdx + 1] : undefined;
const keyFile = keyIdx >= 0 ? args[keyIdx + 1] : undefined;
if ((certIdx >= 0) !== (keyIdx >= 0)) {
  console.error("--cert 与 --key 必须成对提供");
  process.exit(2);
}

const root = new URL(".", import.meta.url).pathname;
const mime: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
};
const routes: Record<string, string> = {
  "/": "index.html",
  "/index.html": "index.html",
  "/bundle.js": "dist/bundle.js",
};

Bun.serve({
  port,
  hostname: "127.0.0.1", // 永远只绑环回
  ...(certFile && keyFile
    ? {
        tls: {
          cert: await Bun.file(certFile).text(),
          key: await Bun.file(keyFile).text(),
        },
      }
    : {}),
  async fetch(req) {
    const rel = routes[new URL(req.url).pathname];
    if (!rel) return new Response("not found", { status: 404 });
    const file = Bun.file(root + rel);
    if (!(await file.exists())) {
      return new Response("not found (did you run `bun run build:testpage`?)", { status: 404 });
    }
    return new Response(file, {
      headers: { "content-type": mime[rel.slice(rel.lastIndexOf("."))] ?? "application/octet-stream" },
    });
  },
});
console.log(`test page: http${certFile ? "s" : ""}://localhost:${port}/`);
