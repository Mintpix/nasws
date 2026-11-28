# 本地受控验收（S3/S5/S7/S8/S9/S11 + S12 localStorage + DoH 四用例）

> 目标：在 Chromium 中走完「WSS 建连 → 密码认证 → 读取白名单环回文本资源」，
> 证书链与主机名**真实校验**（本地受信 CA，不关闭校验、不降级）。
> 公网验收（S10）另见部署侧文档，不在本文件范围。

> 自动化状态：`tooling/browser-e2e.ts` 自动化本清单中的 **S3/S5/S7/S8/S9/S11**
> 与 **S12（仅 localStorage）**，并经 Chromium 请求拦截验证 DoH（一个成功用例：
> 空端口字段被发现的端口填充并完成真实认证请求；三个失败用例：NXDOMAIN /
> 非 IP4P / 端口歧义——不猜端口、零个新 WebSocket；不依赖真实 DNS、不改产品代码）。
> S9 以 CDP 双 ID 关联确证浏览器已收到该请求的部分 BODY_CHUNK、断开前后无匹配
> 终态帧，并要求 closed 类失败与 fixture 侧新取消；S11 断言浏览器控制台的证书
> 特定错误（`ERR_CERT_COMMON_NAME_INVALID`）。**S6 未自动化**；其余场景（S1/S2/S4/S13 等）不在自动化范围内；
> **S10 公网验收由用户执行**。`GATEWAY_BIN` 环境变量可让
> 同一走查指向预构建的交付产物。

## 前置

- Bun、Go、openssl、Chromium。

## 步骤

1. **生成测试证书**（以 `nas.example.com` 为例，占位主机名按本地实际替换）：

   ```sh
   ./tooling/gen-cert.sh nas.example.com
   ```

   按脚本输出把 `certs/ca.pem` 导入 Chromium 信任库，并在 `/etc/hosts` 加一行：
   `127.0.0.1 nas.example.com`。证书 SAN 同时覆盖 `localhost`，验收页的
   HTTPS 来源可直接复用同一 CA。

2. **启动环回 HTTP fixture**（只监听 127.0.0.1）：

   ```sh
   bun run tooling/fixture-internal.ts 8080
   ```

3. **写本地网关配置** `config.json`（不入库）：

   ```json
   {
     "listen": "127.0.0.1:8443",
     "tls": { "certFile": "certs/server.pem", "keyFile": "certs/server.key" },
     "passwordFile": "./password",
     "allowedOrigins": ["https://localhost:8081"],
     "resources": { "welcome": "http://127.0.0.1:8080/welcome" }
   }
   ```

   `password` 文件内容即密码（一行）。`allowedOrigins` 填验收页来源。

4. **构建并以 HTTPS 启动验收页**（同样使用本地 CA 签发的证书）：

   ```sh
   bun install
   bun run build:testpage
   bun run testpage/serve.ts 8081 --cert certs/server.pem --key certs/server.key
   ```

5. **启动网关**：

   ```sh
   go run ./gateway/cmd/nasws-gateway --config config.json
   ```

6. **Chromium 打开** `https://localhost:8081/?host=nas.example.com&port=8443`：
   填密码 → 连接并认证 → 请求 `welcome` → 观察状态码、响应头与响应体。

   自动化等价：`CHROMIUM_BIN=<chromium> NSS_CERTUTIL=<certutil> \
   bun run tooling/browser-e2e.ts`（环境变量见脚本头注释）。

## 期望结果（对应连接规格场景）

| 操作 | 期望 |
| --- | --- |
| 正确密码 | 状态「已认证」（S3） |
| 错误密码 | 显示 auth 失败，可与断线区分（S5） |
| 请求白名单资源 | 返回约定的状态码、响应头与响应体（S7） |
| 请求白名单外资源 | 显示被拒，内部服务无越界请求（S8） |
| 认证前发请求 | 连接被协议错误关闭（S6，人工走查） |
| 请求中断开连接 | 请求以失败结束，不显示成功（S9） |
| 使用不受信证书 | TLS 失败，无降级（S11） |
| 构建产物与浏览器存储 | 无凭证残留（S12，检查 localStorage） |

记录结果时注明代码版本（`git rev-parse HEAD`）。
