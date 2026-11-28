# nasws

 nasws 是一个 TLS + WebSocket 网关：让浏览器客户端通过认证后，访问私有主机上一份**固定、受限的白名单环回 HTTP 资源**。Go 网关 + TypeScript 浏览器客户端 + Nix flake。

> **状态：部分验证，尚未交付。** Go/TS、flake/NixOS module、CI 与验收页已有实现。本地受控验证：frozen-lockfile TS 103 测试与类型检查（TypeScript 由 bun.lock 固定）、Go race 全套与 vet、`nix flake check`（含 NixOS VM 测试对候选源码重跑）均通过。浏览器走查（`tooling/browser-e2e.ts`）覆盖 S3/S5/S7/S8/S9/S11 与 S12（仅 localStorage），以及经 Chromium 请求拦截验证的 DoH 一个成功与三个失败用例（不依赖真实 DNS）：S9 以 CDP 双 ID 关联确证浏览器收到该请求的部分帧且断开前无终态，S11 断言证书特定浏览器错误；清理经共享幂等路径确证全部进程退出。`GATEWAY_BIN` 可指向预构建交付二进制复跑同一走查。已发布 feb1480（main），CI 对该 SHA 全绿（go/ts/nix 三任务，headSha 已核验）。**S10 公网验收由用户执行，仍未通过**——这是当前唯一的交付门槛。

## 安全模型（摘要）

- TLS 在网关终止；生产配置**只支持 TLS**，无明文模式。
- 密码作为 TLS 上的**首条应用消息**发送；服务端凭证校验完成前不向内部服务转发任何请求。
- WebSocket 升级前按**精确 Origin 白名单**校验，缺失或不匹配一律拒绝。
- 客户端只能请求**固定资源 ID**；服务端把 ID 映射到配置中的字面量环回 `GET`，不接受任意 URL、不跟随重定向。
- 单连接在途请求有界（默认 8）；认证失败 / 资源被拒 / 连接中断三类结果可区分。

## 服务发现（部署侧约定）

客户端经 DNS-over-HTTPS 查询部署方配置的**元数据主机名**，按 [heiher/natmap](https://github.com/heiher/natmap) 的 IP4P AAAA 约定解析出公网端口；随后连接部署方配置的**固定连接主机名**，证书由浏览器正常校验。缺记录、畸形或歧义一律失败，不猜端口、不降级。

## 使用（Nix flake）

```sh
nix run github:Mintpix/nasws -- --config /path/to/config.json
```

配置样例见 [`config.example.json`](config.example.json)。所有秘密（密码文件、证书私钥）**部署时注入**，不进仓库、不进 Nix store。NixOS 用户可直接启用 `services.nasws`（module 随 flake 提供，secrets 走 systemd `LoadCredential`）：

```nix
services.nasws = {
  enable = true;
  package = nasws.packages.${pkgs.system}.default;
  listen = "192.168.1.10:8443";
  certFile = "/var/lib/nasws/fullchain.pem";
  keyFile = "/var/lib/nasws/key.pem";
  passwordFile = "/var/lib/nasws/password";
  allowedOrigins = [ "https://example.com" ];
  resources = { welcome = "http://127.0.0.1:8080/welcome"; };
};
```

## 本地验收

受控闭环（Chromium + 本地受信 CA）的操作清单见 [`testpage/README.md`](testpage/README.md)；
`tooling/browser-e2e.ts` 自动执行它（含 S9 隔离、S11 证书特定证据、DoH 成功/失败路径；
`GATEWAY_BIN` 可指向任一预构建网关二进制，用于对交付产物做同一套走查）。

## 开发

```sh
go test ./...      # 网关
bun test           # TS 客户端与协议一致性
nix flake check    # 交付面
```

协议一致性：Go 与 TS 各自独立验证 [`protocol/vectors.json`](protocol/vectors.json) 中的黄金向量。

## 许可

[MIT](LICENSE)
