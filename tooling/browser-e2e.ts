/**
 * 真实 Chromium 验收（S3/S5/S7/S8/S9/S11 + S12(localStorage) + DoH 受控验证）。
 *
 * 环境要求：
 *   CHROMIUM_BIN        Chromium 可执行文件路径
 *   NSS_CERTUTIL        certutil 路径（可选；缺省尝试 PATH）
 *   GATEWAY_BIN         预构建网关二进制（可选；缺省 go build 当前源码）
 *   NASWS_E2E_SELFTEST=1 自检模式：故意失败一次并验证清理，退出码 1
 *
 * 安全：临时 HOME + NSS 信任库注入测试 CA；全程真实证书链与主机名校验，
 * 不提供任何关闭校验的选项（SEC-01）。凭证只经页面输入，不落盘。
 * DoH 验证经 Chromium 请求拦截供给确定性应答，不依赖真实 DNS、不改产品代码。
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import puppeteer from "puppeteer-core";
import type { Browser, CDPSession, HTTPRequest } from "puppeteer-core";
import { MessageType, decodeFrame } from "../client/src/frames.ts";

const repo = path.resolve(import.meta.dir, "..");
const work = mkdtempSync(path.join(tmpdir(), "nasws-e2e-"));
const home = mkdtempSync(path.join(tmpdir(), "nasws-home-"));
const results: string[] = [];
const cleanupHooks: Array<() => Promise<void> | void> = [];
const cleanupErrors: string[] = [];
let cleanupPromise: Promise<CleanupReport> | null = null;
let browserRef: Browser | null = null;
let browserProcRef: ReturnType<Browser["process"]> | null = null;
let browserExit: ExitInfo | null = null;
let browserExitResolver: ((v: ExitInfo) => void) | null = null;
let browserExitPromise: Promise<ExitInfo> = new Promise((resolve) => {
  // 未捕获句柄时保持 pending；捕获后由 exit 事件驱动。
  browserExitResolver = resolve;
});
let selftestFailureMarker = false;

type ExitInfo = { code: number | null; signal: NodeJS.Signals | null };
type ChildRecord = {
  name: string;
  started: boolean;
  spawnFailed: boolean;
  exit?: ExitInfo;
  exited?: Promise<ExitInfo>;
  lines: string[];
  notify?: () => void;
  child?: ReturnType<typeof spawn>;
};
const children: ChildRecord[] = [];

function recordExit(name: string, code: number | null, signal: NodeJS.Signals | null): void {
  const c = children.find((x) => x.name === name);
  if (c && c.exit === undefined) c.exit = { code, signal };
}

function withTimeout<T>(p: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([p, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

type CleanupReport = {
  errors: string[];
  started: string[];
  exited: Array<string>;
  dirsRemoved: boolean;
};

/** 幂等清理：关浏览器（有界）→ 逐子进程 TERM/KILL（有界）→ 全部确认退出后才删目录。 */
function scheduleCleanup(): Promise<CleanupReport> {
  cleanupPromise ??= (async (): Promise<CleanupReport> => {
    for (const hook of cleanupHooks.reverse()) {
      try {
        await hook();
      } catch (e) {
        cleanupErrors.push(String(e));
      }
    }
    const report: CleanupReport = {
      errors: [...cleanupErrors],
      started: [
        ...children.filter((c) => c.started).map((c) => c.name),
        ...(browserProcRef ? ["chromium"] : []),
      ],
      exited: [],
      dirsRemoved: false,
    };
    // 浏览器进程：以 spawn 与 exit 双事件确证（exitCode 为 0 是正常退出，
    // 必须用 === null 判定“仍在运行”）。
    if (browserRef && browserRef.connected) report.errors.push("chromium still connected after cleanup");
    if (browserProcRef) {
      const bExit = await Promise.race([
        browserExitPromise,
        new Promise<"missing">((r) => setTimeout(() => r("missing"), 1000)),
      ]);
      if (bExit === "missing") {
        report.errors.push("chromium process did not exit after cleanup");
      } else {
        browserExit = bExit;
        report.exited.push(`chromium=code:${bExit.code ?? "null"}/signal:${bExit.signal ?? "null"}`);
      }
    }
    for (const c of children) {
      if (!c.started) {
        report.errors.push(`child ${c.name} never started`);
        continue;
      }
      if (c.spawnFailed) {
        report.errors.push(`child ${c.name} failed to spawn`);
        continue;
      }
      const exit = await Promise.race([
        c.exited,
        new Promise<"missing">((r) => setTimeout(() => r("missing"), 1000)),
      ]);
      if (exit === "missing") report.errors.push(`child ${c.name} did not exit`);
      else if (exit) {
        c.exit = exit;
        report.exited.push(`${c.name}=code:${exit.code ?? "null"}/signal:${exit.signal ?? "null"}`);
      }
    }
    // 只有每个已启动进程都有记录在案的退出（含浏览器）才删除临时目录；
    // 判定依据是退出记录本身，不是错误消息子串。
    const allStartedExited =
      report.exited.length === report.started.length &&
      children.every((c) => !c.started || c.exit !== undefined) &&
      (browserProcRef === null || browserExit !== null);
    if (allStartedExited) {
      rmSync(work, { recursive: true, force: true });
      rmSync(home, { recursive: true, force: true });
      report.dirsRemoved = !existsSync(work) && !existsSync(home);
      if (!report.dirsRemoved) report.errors.push("temp directories still present after removal");
    }
    return report;
  })();
  return cleanupPromise;
}

function fail(message: string): never {
  throw new Error(`E2E FAIL: ${message}`);
}

function run(cmd: string, args: string[], opts: { cwd?: string } = {}): string {
  return execFileSync(cmd, args, { cwd: opts.cwd ?? repo, stdio: ["ignore", "pipe", "pipe"] }).toString();
}

function startProc(name: string, cmd: string, args: string[], env: Record<string, string> = {}): void {
  const record: ChildRecord = { name, started: false, spawnFailed: false, lines: [] };
  const child = spawn(cmd, args, {
    cwd: repo,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "inherit"],
  });
  record.child = child;
  child.on("spawn", () => {
    record.started = true;
  });
  record.exited = new Promise<ExitInfo>((resolve) => {
    child.on("exit", (code, signal) => resolve({ code, signal }));
  });
  child.on("error", (e) => {
    record.spawnFailed = true;
    cleanupErrors.push(`child ${name} spawn error: ${String(e)}`);
  });
  let buffer = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    buffer += chunk.toString();
    let idx: number;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line) {
        record.lines.push(line);
        record.notify?.();
      }
    }
  });
  children.push(record);
  cleanupHooks.push(async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    child.kill("SIGTERM");
    const term = await Promise.race([
      record.exited,
      new Promise<"term-timeout">((r) => setTimeout(() => r("term-timeout"), 3000)),
    ]);
    if (term === "term-timeout") {
      child.kill("SIGKILL");
      const kill = await Promise.race([
        record.exited,
        new Promise<"kill-timeout">((r) => setTimeout(() => r("kill-timeout"), 3000)),
      ]);
      if (kill === "kill-timeout") cleanupErrors.push(`child ${name} survived SIGKILL`);
    }
  });
  child.on("exit", (code) => {
    if (code !== 0 && code !== null && !child.killed) {
      console.error(`[${name}] exited unexpectedly: ${code}`);
    }
  });
}

/** 等待子进程 stdout 从 offset 之后出现包含 needle 的新行（确定性证据）。 */
async function waitForNewProcLine(
  name: string,
  needle: string,
  offset: number,
  timeoutMs = 10_000,
): Promise<string> {
  const entry = children.find((c) => c.name === name);
  if (!entry) fail(`no tracked process named ${name}`);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    checkInterrupt(`waiting for [${name}] ${needle}`);
    const hit = entry.lines.slice(offset).find((l) => l.includes(needle));
    if (hit) return hit;
    if (Date.now() > deadline) fail(`timeout waiting for [${name}] new line containing ${needle}`);
    await new Promise<void>((resolve) => {
      entry.notify = resolve;
      setTimeout(resolve, 100);
    });
    entry.notify = undefined;
  }
}

function pass(scenario: string): void {
  results.push(scenario);
  console.log(`PASS ${scenario}`);
}

/** 信号只请求取消：唤醒有界等待，由 main 的 finally 走共享清理并自然退出。 */
let interrupted = false;
const interruptWaiters = new Set<() => void>();
function notifyInterruptWaiters(): void {
  for (const w of interruptWaiters) w();
  interruptWaiters.clear();
}
function checkInterrupt(what: string): void {
  if (interrupted) fail(`${what} aborted: interrupted by signal`);
}
for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    if (!interrupted) {
      interrupted = true;
      console.log(`[e2e] ${sig} received: aborting`);
    }
    notifyInterruptWaiters();
  });
}

function browserStillConnected(): boolean {
  return browserRef !== null && browserRef.connected;
}

/**
 * S9 断言判定（纯函数，便于合成自检）：返回失败原因或 null。
 * 成功日志按任意状态码拒绝（页面日志前缀「响应 <digits>」）。
 */
function s9Verdict(log: string, terminalSeen: boolean): string | null {
  if (terminalSeen) return "matching terminal frame arrived during the interruption window";
  const m = log.match(/响应 \d/);
  if (m) return `success logged (${m[0]})`;
  if (!log.includes("请求失败：closed")) return "expected a closed-kind failure";
  return null;
}

function decodePayload(payload: string): ReturnType<typeof decodeFrame> | null {
  try {
    return decodeFrame(new Uint8Array(Buffer.from(payload, "base64")));
  } catch {
    return null;
  }
}

async function main(): Promise<void> {
  // ---------- 准备 ----------

  const host = "nas.example.com";
  const badHost = "untrusted.example.com";
  const pick = () => 20000 + Math.floor(Math.random() * 20000);
  const gwPort = pick();
  const pagePort = pick();
  const fixturePort = pick();

  // 1) 测试 CA 与证书（SAN 覆盖 nas.example.com、localhost、127.0.0.1）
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

  // 3) 环回 fixture、网关（预构建二进制或现构建）、验收页（HTTPS）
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
      resources: {
        welcome: `http://127.0.0.1:${fixturePort}/welcome`,
        hang: `http://127.0.0.1:${fixturePort}/trickle-hang`,
      },
    }),
  );

  run("bun", ["run", "build:testpage"]);
  let gatewayBin = process.env.GATEWAY_BIN ?? "";
  if (!gatewayBin) {
    gatewayBin = path.join(work, "nasws-gateway");
    run("go", ["build", "-o", gatewayBin, "./gateway/cmd/nasws-gateway"]);
  } else if (!existsSync(gatewayBin)) {
    fail(`GATEWAY_BIN set but missing: ${gatewayBin}`);
  }
  console.log("stage: fixture/gateway/testpage starting");
  startProc("fixture", "bun", ["run", "tooling/fixture-internal.ts", String(fixturePort)]);
  startProc("gateway", gatewayBin, ["--config", path.join(work, "config.json")]);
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

  if (process.env.NASWS_E2E_SELFTEST === "early") {
    // 早期失败变体：子进程已启动、浏览器未启动——清理仍须删除目录。
    selftestFailureMarker = true;
    fail("intentional early self-test failure");
  }

  // ---------- 浏览器 ----------

  const chromiumBin = process.env.CHROMIUM_BIN;
  if (!chromiumBin || !existsSync(chromiumBin)) fail("CHROMIUM_BIN not set or missing");
  // 合成自检：在启动浏览器前验证 S9 判定逻辑（BODY 之后的匹配终态、
  // 非 200 成功日志、缺失失败日志都必须判失败；正确的 closed 失败日志通过）。
  {
    const ok = s9Verdict("请求失败：closed: client closed the tunnel", false) === null;
    const term = s9Verdict("请求失败：closed: client closed the tunnel", true) !== null;
    const success = s9Verdict("响应 404\nfixture body", false) !== null;
    const missing = s9Verdict("", false) !== null;
    if (!(ok && term && success && missing)) {
      fail(`S9 verdict self-check failed (ok=${ok} term=${term} success=${success} missing=${missing})`);
    }
    console.log("S9 verdict self-check passed (synthetic terminal after BODY and non-200 success log rejected)");
  }

  console.log("stage: launching chromium");
  const browser = await puppeteer.launch({
    executablePath: chromiumBin,
    headless: true,
    env: { ...process.env, HOME: home },
    handleSIGINT: false, // 信号由本 harness 统一管理（共享 finally 清理）
    handleSIGTERM: false,
    handleSIGHUP: false,
    args: [
      "--no-sandbox",
      "--headless=new",
      "--disable-gpu",
      `--host-resolver-rules=MAP ${host} 127.0.0.1, MAP ${badHost} 127.0.0.1`,
      "--disable-dev-shm-usage",
    ],
  });
  console.log("stage: chromium launched");
  browserRef = browser;
  browserProcRef = browser.process() ?? null;
  if (!browserProcRef) fail("no browser process handle (puppeteer browser.connect?)");
  browserProcRef.on("exit", (code, signal) => {
    browserExit = { code, signal };
    browserExitResolver?.({ code, signal });
  });
  // 已退出（含 code 0）也应立即满足观察者。
  if (browserProcRef.exitCode !== null || browserProcRef.signalCode !== null) {
    const info = { code: browserProcRef.exitCode, signal: browserProcRef.signalCode };
    browserExit = info;
    browserExitResolver?.(info);
  }
  cleanupHooks.push(async () => {
    try {
      await withTimeout(browser.close(), 10_000, "browser.close timed out");
    } catch (e) {
      cleanupErrors.push(String(e));
    }
    // 有界等待浏览器进程实际退出；未退出则 TERM → KILL 逐级升级。
    const proc = browserProcRef;
    if (!proc) {
      cleanupErrors.push("no browser process handle to verify exit");
      return;
    }
    const waitExit = (ms: number) =>
      Promise.race([
        browserExitPromise,
        new Promise<"timeout">((r) => setTimeout(() => r("timeout"), ms)),
      ]);
    if ((await waitExit(3000)) !== "timeout") return;
    proc.kill("SIGTERM");
    if ((await waitExit(3000)) !== "timeout") return;
    proc.kill("SIGKILL");
    if ((await waitExit(3000)) === "timeout") {
      cleanupErrors.push("chromium process survived SIGKILL");
    }
  });

  const page = await browser.newPage();
  const url = (h: string, withPort = true) =>
    `https://localhost:${pagePort}/?host=${h}${withPort ? `&port=${gwPort}` : ""}`;

  // 浏览器控制台消息：S11 需要证书特定的失败证据。
  const consoleMessages: string[] = [];
  page.on("console", (msg) => {
    consoleMessages.push(msg.text());
  });

  // S9 观察器：作用域化——每次进入 S9 前 freshS9Observer()，离开时停用。
  type S9Observer = {
    active: boolean;
    socketId: string | null;
    protocolRid: number | null;
    bodySeen: boolean;
    terminalSeen: boolean;
    notifyRequest?: () => void;
    notifyBody?: () => void;
  };
  function freshS9Observer(): S9Observer {
    return {
      active: true,
      socketId: null,
      protocolRid: null,
      bodySeen: false,
      terminalSeen: false,
    };
  }
  function deactivateS9(): void {
    if (s9) s9.active = false;
  }

  let s9: S9Observer = freshS9Observer();
  const cdp: CDPSession = await page.createCDPSession();
  await cdp.send("Network.enable");
  let wsCreatedCount = 0;
  cdp.on("Network.webSocketCreated", () => {
    wsCreatedCount += 1;
  });

  // DoH 请求拦截：对生产 Cloudflare 端点按 qname 供给确定性应答。
  const dohAnswerFor = (qname: string): { Status: number; Answer?: Array<{ type: number; data: string }> } => {
    const ip4p = (tcpPort: number) => `2001::${tcpPort.toString(16).padStart(4, "0")}:0102:0304`;
    if (qname === "nas6.example.com") return { Status: 0, Answer: [{ type: 28, data: ip4p(gwPort) }] };
    if (qname === "nas6-nxdomain.example.com") return { Status: 3 };
    if (qname === "nas6-nonip4p.example.com") return { Status: 0, Answer: [{ type: 28, data: "2001:db8::1" }] };
    if (qname === "nas6-ambiguous.example.com") {
      return {
        Status: 0,
        Answer: [
          { type: 28, data: ip4p(gwPort) },
          { type: 28, data: ip4p(gwPort + 1) },
        ],
      };
    }
    return { Status: 0 };
  };
  await page.setRequestInterception(true);
  page.on("request", (req: HTTPRequest) => {
    if (req.url().includes("cloudflare-dns.com/dns-query")) {
      const qname = new URL(req.url()).searchParams.get("name") ?? "";
      req.respond({
        status: 200,
        contentType: "application/dns-json",
        headers: { "access-control-allow-origin": "*" },
        body: JSON.stringify(dohAnswerFor(qname)),
      });
      return;
    }
    req.continue();
  });

  async function waitForLog(needle: string, timeoutMs = 10_000): Promise<string> {
    checkInterrupt(`waiting for log ${needle}`);
    await page.waitForFunction(
      (n) => (document.getElementById("log")?.textContent ?? "").includes(n),
      { timeout: timeoutMs },
      needle,
    );
    return (await page.$eval("#log", (el) => el.textContent)) ?? "";
  }

  async function readPortField(): Promise<string> {
    return page.$eval("#port", (el) => (el as HTMLInputElement).value);
  }

  async function connectWith(password: string): Promise<void> {
    await page.evaluate(() => {
      (document.getElementById("password") as HTMLInputElement).value = "";
      (document.getElementById("log") as HTMLElement).textContent = "";
    });
    await page.type("#password", password);
    await page.click("#connect");
  }

  async function authenticate(): Promise<void> {
    await connectWith("e2e-password");
    await page.waitForFunction(() => document.getElementById("state")?.textContent === "已认证", { timeout: 10_000 });
  }

  if (process.env.NASWS_E2E_SELFTEST === "1") {
    // 升级演练：自有子进程安装 TERM 处理器（忽略）并在就绪后保持存活，
    // 清理必须经 TERM 超时升级到 KILL 并记录 SIGKILL 退出。
    startProc(
      "escalation-test",
      "bun",
      ["-e", "process.on('SIGTERM', () => {}); console.log('READY'); setInterval(() => {}, 1000);"],
    );
    await withTimeout(waitForNewProcLine("escalation-test", "READY", 0, 5_000), 6_000, "escalation child not ready");
    selftestFailureMarker = true;
    fail("intentional self-test failure");
  }

  // S3 + S7：正确密码 → 认证成功 → 白名单资源返回完整 HTTP 语义
  await page.goto(url(host), { waitUntil: "networkidle2" });
  await authenticate();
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

  // S9（隔离运行）：观察器在点击 Request 前武装 → 出站 hang 帧关联 CDP
  // socket ID 与协议请求 ID → 一个有界期限内浏览器在该 socket 上收到该请求
  // 的非空 BODY_CHUNK → 断开 → 观察窗口贯穿「UI 失败 + fixture 新取消」全程：
  // 期间任何匹配终态或任何成功日志都判失败。
  await page.reload({ waitUntil: "networkidle2" });
    await authenticate();
    s9 = freshS9Observer();
    const s9RequestPromise = new Promise<void>((resolve) => (s9.notifyRequest = resolve));
    const s9BodyPromise = new Promise<void>((resolve) => (s9.notifyBody = resolve));
    // 命名处理器：点击 Request 前安装，finally 移除。
    const onSent = (ev: { requestId: string; response: { opcode: number; payloadData: string } }) => {
      if (ev.response.opcode !== 2) return;
      const frame = decodePayload(ev.response.payloadData);
      if (frame && frame.type === MessageType.REQUEST && frame.resourceId === "hang" && s9.socketId === null) {
        s9.socketId = ev.requestId;
        s9.protocolRid = frame.requestId;
        s9.notifyRequest?.();
      }
    };
    const onRecv = (ev: { requestId: string; response: { opcode: number; payloadData: string } }) => {
      if (ev.response.opcode !== 2) return;
      const frame = decodePayload(ev.response.payloadData);
      if (!frame) return;
      if (s9.socketId === null || ev.requestId !== s9.socketId || frame.requestId !== s9.protocolRid) return;
      // 终态不得满足 BODY 等待：只记录，不 resolve body promise。
      if (
        frame.type === MessageType.RESPONSE_END ||
        frame.type === MessageType.REQUEST_FAILED ||
        frame.type === MessageType.REQUEST_REJECTED
      ) {
        s9.terminalSeen = true;
        return;
      }
      if (frame.type === MessageType.BODY_CHUNK && frame.body.length > 0 && !s9.bodySeen) {
        s9.bodySeen = true;
        s9.notifyBody?.();
      }
    };
    cdp.on("Network.webSocketFrameSent", onSent);
    cdp.on("Network.webSocketFrameReceived", onRecv);
    try {
      const fixtureRecord = children.find((c) => c.name === "fixture");
      if (!fixtureRecord) fail("fixture not tracked");
      const fixtureOffset = fixtureRecord?.lines.length ?? 0;
      await page.type("#resource", "hang");
      // 单一有界期限覆盖：点击 → 出站 hang → 浏览器收到匹配的非空 BODY。
      await withTimeout(
        (async () => {
          await page.click("#request");
          await s9RequestPromise;
          if (s9.socketId === null || s9.protocolRid === null) {
            fail("S9 outgoing hang REQUEST was not observed");
          }
          await s9BodyPromise;
        })(),
        15_000,
        "S9 outgoing request or partial body not observed in time",
      );
      // BODY 到手后立即检查终态锁存（中间无 await）。
      if (s9.terminalSeen) fail("S9: matching terminal frame arrived before the disconnect");

      // 断开后：等待 UI 的 closed 类失败与 fixture 新取消，窗口内持续检查
      // 终态锁存与成功日志；完整判定（含“失败日志必须出现”）留到最终读。
      await page.click("#disconnect");
      const deadline = Date.now() + 10_000;
      for (;;) {
        checkInterrupt("S9 failure wait");
        if (s9.terminalSeen) fail("S9: matching terminal frame arrived during the interruption window");
        const text = (await page.$eval("#log", (el) => el.textContent)) ?? "";
        if (/响应 \d/.test(text)) fail(`S9 success logged during interruption window: ${text}`);
        if (text.includes("请求失败：closed")) break;
        if (Date.now() > deadline) fail(`S9 timed out waiting for the closed-kind failure, log: ${text}`);
        await new Promise((r) => setTimeout(r, 100));
      }
      await (async () => {
        const cancelDeadline = Date.now() + 10_000;
        for (;;) {
          checkInterrupt("S9 cancellation wait");
          if (s9.terminalSeen) fail("S9: matching terminal frame arrived during the interruption window");
          const hit = (fixtureRecord?.lines ?? [])
            .slice(fixtureOffset)
            .find((l) => l.includes("CANCELED /trickle-hang"));
          if (hit) return;
          if (Date.now() > cancelDeadline) fail("S9: fixture did not observe a fresh cancellation in time");
          await new Promise((r) => setTimeout(r, 100));
        }
      })();
      const finalLog = (await page.$eval("#log", (el) => el.textContent)) ?? "";
      const finalVerdict = s9Verdict(finalLog, s9.terminalSeen);
      if (finalVerdict) fail(`S9: ${finalVerdict}`);
      pass("S9 partial body received by browser, then interrupted: request failed and upstream canceled");
    } finally {
      cdp.off("Network.webSocketFrameSent", onSent);
      cdp.off("Network.webSocketFrameReceived", onRecv);
      deactivateS9();
    }

  // S12：浏览器 localStorage 无凭证（本场景只覆盖 localStorage）。
  const stored = await page.evaluate(() => localStorage.length);
  if (stored !== 0) fail(`S12 expected empty localStorage, got ${stored}`);
  pass("S12 no credentials persisted in localStorage");

  // S5：错误密码 → 认证失败，可与断线区分
  await page.reload({ waitUntil: "networkidle2" });
  await connectWith("wrong-password");
  await waitForLog("authentication failed");
  pass("S5 auth failure distinguishable from disconnect");

  // S11：证书主机名不匹配 → TLS 失败；浏览器控制台必须给出证书特定错误。
  const consoleBeforeS11 = consoleMessages.length;
  await page.goto(url(badHost), { waitUntil: "networkidle2" });
  await connectWith("e2e-password");
  await waitForLog("连接失败");
  const certEvidenceDeadline = Date.now() + 10_000;
  for (;;) {
    checkInterrupt("S11 certificate-evidence wait");
    const hit = consoleMessages
      .slice(consoleBeforeS11)
      .find((m) => m.includes(badHost) && m.includes("ERR_CERT_COMMON_NAME_INVALID"));
    if (hit) break;
    if (Date.now() > certEvidenceDeadline) {
      fail(
        `S11 expected certificate-specific browser error for ${badHost}; console: ${JSON.stringify(consoleMessages.slice(consoleBeforeS11))}`,
      );
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  pass("S11 hostname-mismatch certificate rejected with cert-specific browser error");

  // DoH 成功（拦截生产端点请求）：初始端口字段为空 → 发现必须填充它，
  // 并用发现的端口完成真实认证与请求（证明发现值被使用，而非预填值）。
  await page.goto(url(host, false), { waitUntil: "networkidle2" });
  if ((await readPortField()) !== "") fail("DoH success scenario requires an initially empty port field");
  await page.evaluate(() => {
    (document.getElementById("metadataHost") as HTMLInputElement).value = "nas6.example.com";
  });
  await page.click("#discover");
  const dohOk = await waitForLog("发现成功");
  if (!dohOk.includes(`端口 ${gwPort}`)) fail(`DoH success expected port ${gwPort}: ${dohOk}`);
  if ((await readPortField()) !== String(gwPort)) {
    fail(`DoH did not fill the port field with ${gwPort}`);
  }
  await authenticate();
  await page.type("#resource", "welcome");
  await page.click("#request");
  const dohReqLog = await waitForLog("hello from internal");
  if (!dohReqLog.includes("响应 200")) fail(`DoH-discovered connection must serve requests: ${dohReqLog}`);
  pass("DoH success: discovered IP4P port filled an empty field and served a real authenticated request");

  // DoH 失败路径（不依赖真实 DNS）：发现前取 webSocketCreated 基线；发现失败
  // 不得猜端口（字段保持为空）；随后点连接只触发本地参数校验——零个新 WebSocket。
  for (const [qname, expectedNeedle, label] of [
    ["nas6-nxdomain.example.com", "status 3", "NXDOMAIN"],
    ["nas6-nonip4p.example.com", "non-IP4P", "plain AAAA"],
    ["nas6-ambiguous.example.com", "ambiguous", "conflicting ports"],
  ] as const) {
    await page.goto(url(host, false), { waitUntil: "networkidle2" });
    const createdBaseline = wsCreatedCount;
    await page.evaluate((name) => {
      (document.getElementById("metadataHost") as HTMLInputElement).value = name;
    }, qname);
    await page.click("#discover");
    const failLog = await waitForLog("发现失败");
    if (!failLog.includes(expectedNeedle)) fail(`DoH ${label} expected ${expectedNeedle}: ${failLog}`);
    if ((await readPortField()) !== "") fail(`DoH ${label} must not guess a port`);
    await connectWith("e2e-password");
    const guard = await waitForLog("连接失败");
    if (!guard.includes("均必填")) fail(`DoH ${label} must not open a WebSocket without a port: ${guard}`);
    if (wsCreatedCount !== createdBaseline) {
      fail(`DoH ${label} created ${wsCreatedCount - createdBaseline} WebSocket(s) despite the missing port`);
    }
    pass(`DoH rejection (${label}): no port guessed, zero WebSockets created`);
  }

  // ---------- 汇总 ----------
  console.log(`\nE2E PASSED: ${results.length} scenarios`);
  for (const r of results) console.log(`  - ${r}`);
}

try {
  await main();
} catch (e) {
  console.error(String(e));
  process.exitCode = 1;
} finally {
  const report = await scheduleCleanup();
  if (report.errors.length) {
    console.error(`CLEANUP FAILED (${report.errors.length} errors):`, report.errors);
    process.exitCode = 2; // 清理失败与预期失败（退出码 1）使用不同状态
  } else {
    console.log(`CLEANUP OK: started=[${report.started.join(", ")}] exited=[${report.exited.join(", ")}] dirsRemoved=${report.dirsRemoved}`);
  }
  // 自检模式：正证据要求——启动的进程全部有退出记录、目录已删除、零清理错误；
  // 晚期变体额外要求升级演练子进程以 SIGKILL 退出。
  const selftestMode = process.env.NASWS_E2E_SELFTEST;
  if (selftestMode === "1" || selftestMode === "early") {
    const removed = !existsSync(work) && !existsSync(home);
    const expectedStarted = selftestMode === "1" ? 5 : 3;
    const startedAll = report.started.length === expectedStarted;
    const exitedAll = report.exited.length === expectedStarted;
    const escalationOk =
      selftestMode !== "1" ||
      children.find((c) => c.name === "escalation-test")?.exit?.signal === "SIGKILL";
    if (selftestFailureMarker && startedAll && exitedAll && removed && escalationOk && report.errors.length === 0) {
      console.log(`SELFTEST OK (${selftestMode}): deliberate failure observed (exit 1); all started processes exited; both directories removed`);
    } else {
      console.error(`SELFTEST CLEANUP FAILED: marker=${selftestFailureMarker} started=${report.started.length}/${expectedStarted} exited=${report.exited.length}/${expectedStarted} escalationOk=${escalationOk} dirsRemoved=${removed} errors=${report.errors.length}`);
      process.exitCode = 2;
    }
  }
}
