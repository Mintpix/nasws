# NixOS module for the nasws gateway.
#
# Secrets (certificate key, password) are injected via systemd LoadCredential
# at service start; none of them ever enter the Nix store — the rendered
# config.json contains only file paths.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nasws;
  credentialDir = "/run/credentials/nasws.service";
  configFile = pkgs.writeText "nasws-config.json" (
    builtins.toJSON {
      listen = cfg.listen;
      tls = {
        certFile = "${credentialDir}/cert.pem";
        keyFile = "${credentialDir}/key.pem";
      };
      passwordFile = "${credentialDir}/password";
      allowedOrigins = cfg.allowedOrigins;
      resources = cfg.resources;
      limits = {
        inherit (cfg) inFlight;
      };
      timeouts = {
        authSeconds = cfg.authSeconds;
        idleSeconds = cfg.idleSeconds;
        requestSeconds = cfg.requestSeconds;
      };
    }
  );
in
{
  options.services.nasws = {
    enable = lib.mkEnableOption "nasws gateway (TLS + WSS ingress to allowlisted loopback HTTP resources)";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The nasws gateway package, e.g. from this flake's packages output.";
      example = lib.literalExpression "nasws.packages.\${pkgs.system}.default";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      example = "192.168.1.10:8443";
      description = "Explicit IPv4 address and port to listen on (the public dynamic port mapping is deployment-side).";
    };

    certFile = lib.mkOption {
      type = lib.types.path;
      description = "PEM certificate chain on the host; exposed to the service via LoadCredential.";
    };

    keyFile = lib.mkOption {
      type = lib.types.path;
      description = "PEM private key on the host; exposed via LoadCredential.";
    };

    passwordFile = lib.mkOption {
      type = lib.types.path;
      description = "Host file containing the shared password (single line); exposed via LoadCredential.";
    };

    allowedOrigins = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "https://example.com" ];
      description = "Exact browser origins allowed to upgrade; empty means deny all.";
    };

    resources = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        welcome = "http://127.0.0.1:8080/welcome";
      };
      description = "Fixed resource-id to loopback http URL mapping (targets must be loopback).";
    };

    inFlight = lib.mkOption {
      type = lib.types.ints.positive;
      default = 8;
      description = "Maximum in-flight requests per connection.";
    };

    authSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 10;
    };
    idleSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 60;
    };
    requestSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 30;
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.nasws = {
      description = "nasws gateway";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/nasws-gateway --config ${configFile}";
        LoadCredential = [
          "cert.pem:${cfg.certFile}"
          "key.pem:${cfg.keyFile}"
          "password:${cfg.passwordFile}"
        ];
        DynamicUser = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
        ];
        CapabilityBoundingSet = "";
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };
  };
}
