/**
 * nasws 本地验收页逻辑。独立 HTTPS/HTTP 来源托管；不是网关的公开路由。
 * 凭证只保存在内存中，不写入任何持久化存储（SEC-02）。
 */
import { NasTunnel, TunnelError, discoverPort, cloudflareDoH, type TunnelResponse } from "../client/src/index.ts";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
};

const logEl = $("log");
function log(message: string, cls?: "ok" | "err"): void {
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
  logEl.prepend(line);
}

function describeError(e: unknown): string {
  if (e instanceof TunnelError) {
    const detail = e.detail ? JSON.stringify(e.detail) : "";
    return `${e.kind}: ${e.message} ${detail}`;
  }
  return String(e);
}

// 从查询参数预填（?host=…&port=…），凭证不进参数、不进存储。
const params = new URLSearchParams(location.search);
($("host") as HTMLInputElement).value = params.get("host") ?? "";
($("port") as HTMLInputElement).value = params.get("port") ?? "";

let tunnel: NasTunnel | null = null;
function setState(state: string): void {
  $("state").textContent = state;
}

$("discover").addEventListener("click", async () => {
  const host = ($("metadataHost") as HTMLInputElement).value.trim();
  if (!host) return log("发现失败：未填写元数据主机名", "err");
  try {
    const port = await discoverPort(host, cloudflareDoH());
    ($("port") as HTMLInputElement).value = String(port);
    $("discoverResult").textContent = `端口 ${port}`;
    log(`发现成功：${host} → 端口 ${port}`, "ok");
  } catch (e) {
    $("discoverResult").textContent = "失败";
    log(`发现失败：${describeError(e)}`, "err");
  }
});

$("connect").addEventListener("click", async () => {
  const host = ($("host") as HTMLInputElement).value.trim();
  const port = Number(($("port") as HTMLInputElement).value);
  const password = ($("password") as HTMLInputElement).value;
  if (!host || !port || !password) return log("连接失败：主机名、端口与密码均必填", "err");
  try {
    setState("连接中…");
    tunnel = await NasTunnel.connect({ host, port, password });
    setState("已认证");
    log(`认证成功：wss://${host}:${port}/ws`, "ok");
    tunnel.onClose((state, error) => {
      setState("已断开");
      if (error) log(`连接关闭：${error.kind} ${error.message}`, "err");
      else log("连接关闭");
      tunnel = null;
    });
  } catch (e) {
    setState("未连接");
    log(`连接失败：${describeError(e)}`, "err");
  }
});

$("disconnect").addEventListener("click", () => {
  tunnel?.close();
});

$("request").addEventListener("click", async () => {
  const resourceId = ($("resource") as HTMLInputElement).value.trim();
  if (!tunnel) return log("请求失败：尚未认证", "err");
  if (!resourceId) return log("请求失败：未填写资源 ID", "err");
  try {
    const res: TunnelResponse = await tunnel.request(resourceId);
    log(
      `响应 ${res.status}\n${res.headers.map((h) => `${h.name}: ${h.value}`).join("\n")}\n\n${new TextDecoder().decode(res.body)}`,
      "ok",
    );
  } catch (e) {
    log(`请求失败：${describeError(e)}`, "err");
  }
});
