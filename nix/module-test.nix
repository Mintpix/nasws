# NixOS module 启动测试：验证 LoadCredential 注入、TLS 监听、停机清理。
# 证书与密码在 VM 内生成/写入，不进 Nix store。
{ self }:
{
  name = "nasws-nixos-module";

  nodes.server =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      services.nasws = {
        enable = true;
        package = self.packages.${pkgs.system}.default;
        listen = "127.0.0.1:8443";
        certFile = "/var/lib/nasws/server.pem";
        keyFile = "/var/lib/nasws/server.key";
        passwordFile = "/var/lib/nasws/password";
        allowedOrigins = [ "https://example.test" ];
        resources = {
          welcome = "http://127.0.0.1:8080/welcome";
        };
      };
      environment.systemPackages = [ pkgs.openssl ];

      systemd.services.nasws-fixture = {
        description = "loopback http fixture for nasws tests";
        wantedBy = [ "multi-user.target" ];
        before = [ "nasws.service" ];
        serviceConfig = {
          ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8080 --directory /var/lib/fixture --bind 127.0.0.1";
        };
      };
    };

  testScript = ''
    server.start()
    server.wait_for_unit("nasws-fixture.service")
    server.succeed("mkdir -p /var/lib/fixture && echo 'hello from internal' > /var/lib/fixture/welcome")
    server.succeed("mkdir -p /var/lib/nasws")
    server.succeed(
      "openssl req -x509 -newkey rsa:2048 -nodes -keyout /var/lib/nasws/server.key"
      " -out /var/lib/nasws/server.pem -days 3 -subj '/CN=nas.example.test'"
    )
    server.succeed("echo s3cret > /var/lib/nasws/password")
    server.succeed("chmod 600 /var/lib/nasws/server.key /var/lib/nasws/password")

    # 服务必须成功启动：LoadCredential 三件套 + 配置校验全部通过
    server.wait_for_unit("nasws.service")
    server.succeed("ss -tln | grep '127.0.0.1:8443'")
    print("PASS: gateway started via NixOS module and listens on specified port")

    # TLS 终止与凭证加载：真实 TLS 栈握手拿到证书
    server.succeed(
      "printf ''' | openssl s_client -connect 127.0.0.1:8443 -servername nas.example.test"
      " 2>/dev/null | openssl x509 -noout -subject | grep nas.example.test"
    )
    print("PASS: TLS termination with LoadCredential-provided certificate")

    # 停机：服务停止后端口释放，进程干净退出
    server.succeed("systemctl stop nasws.service")
    server.fail("ss -tln | grep '127.0.0.1:8443'")
    print("PASS: clean shutdown releases the port")

    # 记录必须含凭证路径而非明文密码
    server.fail("grep -r s3cret /etc/systemd/system/ /nix/store/*/nasws-config.json 2>/dev/null")
    print("PASS: no secret in unit files or store")
  '';
}
