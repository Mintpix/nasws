{
  description = "nasws — TLS + WebSocket gateway bridging authenticated browser clients to allowlisted loopback HTTP resources";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          gateway = pkgs.buildGoModule {
            pname = "nasws-gateway";
            version = "0.1.0";
            src = self;
            # Go vendor/ 目录随仓库提交，vendorHash 置空。
            vendorHash = null;
            subPackages = [ "gateway/cmd/nasws-gateway" ];
            meta = with pkgs.lib; {
              description = "nasws gateway: TLS + WSS ingress bridging to allowlisted loopback HTTP resources";
              license = licenses.mit;
              mainProgram = "nasws-gateway";
              platforms = platforms.unix;
            };
          };
          testpage = pkgs.stdenv.mkDerivation {
            pname = "nasws-testpage";
            version = "0.1.0";
            src = self;
            nativeBuildInputs = [ pkgs.bun ];
            buildPhase = ''
              export HOME=$TMPDIR
              bun build ./testpage/main.ts --outfile ./dist/bundle.js
            '';
            installPhase = ''
              mkdir -p $out
              cp testpage/index.html $out/
              cp dist/bundle.js $out/
            '';
            meta = with pkgs.lib; {
              description = "nasws local acceptance page (Chromium closed-loop walkthrough)";
              license = licenses.mit;
            };
          };
        in
        {
          inherit gateway testpage;
          default = gateway;
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}/bin/nasws-gateway";
        };
      });

      overlays.default =
        final: _prev:
        (self.packages.${final.system} or {
          nasws-gateway = throw "nasws: unsupported system ${final.system}";
        });

      nixosModules.default = import ./nix/module.nix;

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go
            gopls
            bun
            openssl
          ];
        };
      });

      checks = forAllSystems (
        pkgs:
        let
          # buildGoModule 的默认 checkPhase 只测 subPackages（CLI 包，无测试）；
          # 这里显式跑全仓 go test ./...，并断网保证 vendor 完备。
          gatewayTests = self.packages.${pkgs.system}.gateway.overrideAttrs (_: {
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              export GOCACHE=$TMPDIR/go-cache
              export GOPROXY=off
              go test ./...
              runHook postCheck
            '';
          });
          base = {
            gateway-tests = gatewayTests;
            client-tests = pkgs.runCommand "nasws-client-tests"
              {
                nativeBuildInputs = [ pkgs.bun ];
              }
              ''
                export HOME=$TMPDIR
                cd ${self}
                bun test
                touch $out
              '';
          };
          # NixOS module 的真实启动测试（含 VM）仅在 linux 上提供。
          withVm =
            if pkgs.system == "x86_64-linux" || pkgs.system == "aarch64-linux" then
              base
              // {
                nixos-module = pkgs.testers.nixosTest (
                  import ./nix/module-test.nix { inherit self; }
                );
              }
            else
              base;
        in
        withVm
      );
    };
}
