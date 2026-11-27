#!/usr/bin/env bash
# 生成仅用于本地受控验收的测试 CA 与服务器证书（SEC-01：始终真实校验证书）。
# 用法：./tooling/gen-cert.sh <hostname> [输出目录，默认 ./certs]
# 产物不提交（.gitignore 已排除 certs/）；CA 私钥仅存在于本目录。
set -euo pipefail

host="${1:?usage: gen-cert.sh <hostname> [output-dir]}"
dir="${2:-certs}"
mkdir -p "$dir"

# 本地测试 CA（P-256）
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$dir/ca.key" -out "$dir/ca.pem" -days 30 \
  -subj "/CN=nasws local test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign" >/dev/null 2>&1

# 叶子证书：SAN 覆盖目标主机名 + localhost + 127.0.0.1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$dir/server.key" -out "$dir/server.csr" \
  -subj "/CN=$host" >/dev/null 2>&1

printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$host" > "$dir/ext.cnf"

openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
  -CAcreateserial -out "$dir/server.pem" -days 30 -extfile "$dir/ext.cnf" >/dev/null 2>&1

rm -f "$dir/server.csr" "$dir/ext.cnf"

cat <<'NOTE'
已生成：
  certs/ca.pem      测试 CA（导入浏览器/系统信任库）
  certs/server.pem  叶子证书链
  certs/server.key  私钥（网关配置 tls.keyFile）

信任 CA（任选其一）：
  - Chromium: 设置 → 隐私与安全 → 安全 → 管理证书 → 导入 ca.pem（证书颁发机构）
  - Linux 系统级: sudo cp certs/ca.pem /usr/local/share/ca-certificates/nasws-test.crt && sudo update-ca-certificates
  - macOS: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain certs/ca.pem

并把 <hostname> 指向 127.0.0.1（/etc/hosts）后运行网关与验收页。
NOTE
