/**
 * 真实 Chromium 验收（S1–S9、S11–S13 的本地受控部分）。
 *
 * 环境要求：
 *   CHROMIUM_BIN   Chromium 可执行文件路径
 *   NSS_CERTUTIL   certutil 路径（可选；缺省尝试 PATH）
 *
 * 安全：临时 HOME + NSS 信任库注入测试 CA；全程真实证书链与主机名校验，
 * 不提供任何关闭校验的选项（SEC-01）。凭证只经页面输入，不落盘。
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import puppeteer from "puppeteer-core";

const repo = path.resolve(import.meta.dir, "..");
const work = mkdtempSync(path.join(tmpdir(), "nasws-e2e-"));
const home = mkdtempSync(path.join(tmpdir(), "nasws-home-"));
const results: string[] = [];
const cleanupHooks: Array<() => void> = [];

function fail(message: string): never {
  console.error(`E2E FAIL: ${message}`);
  for (const hook of cleanupHooks.reverse()) hook();
  process.exit(1);
}

function run(cmd: string, args: string[], opts: { cwd?: string } = {}): string {
  return execFileSync(cmd, args, { cwd: opts.cwd ?? repo, stdio: ["ignore", "pipe", "pipe"] }).toString();
}

function startProc(name: string, cmd: string, args: string[], env: Record<string, string> = {}): void {
  const child = spawn(cmd, args, {
    cwd: repo,
    env: { ...process.env, ...env },
    stdio: ["ignore", "ignore", "inherit"],
  });
  cleanupHooks.push(() => child.kill("SIGTERM"));
  child.on("exit", (code) => {
    if (code !== 0 && code !== null && !child.killed) {
      console.error(`[${name}] exited unexpectedly: ${code}`);
    }
  });
}

function pass(scenario: string): void {
  results.push(scenario);
  console.log(`PASS ${scenario}`);
}

// 外部信号也要清理子进程与浏览器。
for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    for (const hook of cleanupHooks.reverse()) hook();
    process.exit(130);
  });
}

// ---------- 准备 ----------

const host = "nas.example.com";
const badHost = "untrusted.example.com";
// 随机高端口：并发或残留进程都不会冲突。
const pick = () => 20000 + Math.floor(Math.random() * 20000);
const gwPort = pick();
const pagePort = pick();
const fixturePort = pick();

// 1) 测试 CA 与证书（SAN 覆盖 nas.example.com 与 localhost）
run("bash", [path.join(repo, "tooling", "gen-cert.sh"), host, path.join(work, "certs")], { cwd: work });
const caPem = path.join(work, "certs", "ca.pem");

// 2) 临时信任库：HOME/.pki/nssdb（Chromium 在 Linux 读取用户 NSS 库）
const nssdb = path.join(home, ".pki", "nssdb");
mkdirSync(nssdb, { recursive: true });
const certutil = process.env.NSS_CERTUTIL ?? "certutil";
const nssPasswordFile = path.join(nssdb, "pw");
writeFileSync(nssPasswordFile, "\n");
run(certutil, ["-N", "-d", `sql:${nssdb}`, "-f", nssPasswordFile]);
run(certutil, ["-A", "-d", `sql:${nssdb}`, "-f", nssPasswordFile, "-t", "CT,c,", "-n", "nasws-test-ca", "-i", caPem]);
console.log("trust store ready (temp HOME NSS db)");

// 3) 环回 fixture、网关、验收页（HTTPS）
writeFileSync(path.join(work, "password"), "e2e-password");
writeFileSync(
  path.join(work, "config.json"),
  JSON.stringify({
    listen: `127.0.0.1:${gwPort}`,
    tls: {
      certFile: path.join(work, "certs", "server.pem"),
      keyFile: path.join(work, "certs", "server.key"),
    },
    passwordFile: path.join(work, "password"),
    allowedOrigins: [`https://localhost:${pagePort}`],
    resources: { welcome: `http://127.0.0.1:${fixturePort}/welcome` },
  }),
);

run("bun", ["run", "build:testpage"]);
console.log("stage: fixture/gateway/testpage starting");
startProc("fixture", "bun", ["run", "tooling/fixture-internal.ts", String(fixturePort)]);
startProc("gateway", "go", ["run", "./gateway/cmd/nasws-gateway", "--config", path.join(work, "config.json")]);
startProc("testpage", "bun", [
  "run",
  "testpage/serve.ts",
  String(pagePort),
  "--cert",
  path.join(work, "certs", "server.pem"),
  "--key",
  path.join(work, "certs", "server.key"),
]);
console.log("stage: processes started");

// ---------- 浏览器 ----------

const chromiumBin = process.env.CHROMIUM_BIN;
if (!chromiumBin || !existsSync(chromiumBin)) fail("CHROMIUM_BIN not set or missing");
console.log("stage: launching chromium");
const browser = await puppeteer.launch({
  executablePath: chromiumBin,
  headless: true,
  env: { ...process.env, HOME: home },
  args: [
    "--no-sandbox",
    "--headless=new",
    "--disable-gpu",
    `--host-resolver-rules=MAP ${host} 127.0.0.1, MAP ${badHost} 127.0.0.1`,
    "--disable-dev-shm-usage",
  ],
});
console.log("stage: chromium launched");
cleanupHooks.push(() => browser.close());

const page = await browser.newPage();
const url = (h: string) => `https://localhost:${pagePort}/?host=${h}&port=${gwPort}`;

async function waitForLog(needle: string, timeoutMs = 10_000): Promise<string> {
  await page.waitForFunction(
    (n) => (document.getElementById("log")?.textContent ?? "").includes(n),
    { timeout: timeoutMs },
    needle,
  );
  return (await page.$eval("#log", (el) => el.textContent)) ?? "";
}

async function connectWith(password: string): Promise<void> {
  await page.evaluate(() => {
    (document.getElementById("password") as HTMLInputElement).value = "";
    (document.getElementById("log") as HTMLElement).textContent = "";
  });
  await page.type("#password", password);
  await page.click("#connect");
}

// S3 + S7：正确密码 → 认证成功 → 白名单资源返回完整 HTTP 语义
await page.goto(url(host), { waitUntil: "networkidle2" });
await connectWith("e2e-password");
await page.waitForFunction(() => document.getElementById("state")?.textContent === "已认证", { timeout: 10_000 });
pass("S3 password auth over real TLS");

await page.type("#resource", "welcome");
await page.click("#request");
const s7log = await waitForLog("hello from internal");
if (!s7log.includes("响应 200")) fail(`S7 expected status 200 in log: ${s7log}`);
if (!/content-type: text\/plain/i.test(s7log)) fail(`S7 expected allowlisted header: ${s7log}`);
pass("S7 tunnelled HTTP response (status + allowlisted header + body)");

// S8：白名单外资源被拒，且可与认证失败区分
await page.evaluate(() => {
  (document.getElementById("resource") as HTMLInputElement).value = "nope";
});
await page.click("#request");
const s8log = await waitForLog("unknown resource");
if (!s8log.includes("rejected")) fail(`S8 expected unknown-resource rejection: ${s8log}`);
pass("S8 out-of-whitelist request rejected (distinguishable)");

// S9：请求进行中断开 → 失败而非成功
await page.evaluate(() => {
  (document.getElementById("resource") as HTMLInputElement).value = "welcome";
});
await page.click("#request");
await page.click("#disconnect");
await waitForLog("请求失败");
pass("S9 interrupted request ends in failure");

// S12：浏览器持久存储无凭证
const stored = await page.evaluate(() => localStorage.length);
if (stored !== 0) fail(`S12 expected empty localStorage, got ${stored}`);
pass("S12 no credentials persisted in browser storage");

// S5：错误密码 → 认证失败，可与断线区分
await page.reload({ waitUntil: "networkidle2" });
await connectWith("wrong-password");
await waitForLog("authentication failed");
pass("S5 auth failure distinguishable from disconnect");

// S11：证书主机名不匹配 → TLS 失败，无降级
await page.goto(url(badHost), { waitUntil: "networkidle2" });
await connectWith("e2e-password");
await waitForLog("连接失败");
pass("S11 hostname-mismatch certificate rejected by browser");

// ---------- 汇总 ----------
console.log(`\nE2E PASSED: ${results.length} scenarios`);
for (const r of results) console.log(`  - ${r}`);
for (const hook of cleanupHooks.reverse()) hook();
rmSync(work, { recursive: true, force: true });
rmSync(home, { recursive: true, force: true });
