# NixOS module for the Syncthing exporter.
#
# The flake supplies `exporterScript` when it defines `nixosModules.exporter`,
# so the unit runs the script of this flake revision with the Python of the
# host's nixpkgs.
#
# The module has no secret manager. `environmentFile` is the path of a dotenv
# file with one `NAME=key` line for each `apiKeyEnv`. Point it at the file
# that your secret manager writes. The keys do not enter the Nix store.
{ exporterScript }:
{ config, lib, pkgs, utils, ... }:

let
  cfg = config.services.syncthing-plane-exporter;

  targetType = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.str;
        example = "nas-a";
        description = "Value of the `target` label. Each target has a different name.";
      };
      site = lib.mkOption {
        type = lib.types.str;
        example = "site-a";
        description = "Value of the `site` label.";
      };
      url = lib.mkOption {
        type = lib.types.str;
        example = "http://nas-a.example.net:8384";
        description = "Base URL of the Syncthing REST API of the target.";
      };
      apiKeyEnv = lib.mkOption {
        type = lib.types.strMatching "[A-Za-z_][A-Za-z0-9_]*";
        example = "ST_KEY_NAS_A";
        description = "Name of the environment variable that holds the API key of the target. Not the key.";
      };
      caFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = "/etc/syncthing-plane/nas-b-gui.pem";
        description = ''
          PEM file of the certificates that the exporter trusts for this
          target, in place of the system CAs. Only for an `https://` URL.
          The exporter still checks the host name, so the URL must use a
          name that the certificate holds. A certificate is public, so a
          path in the Nix store is fine. The unit runs as a dynamic user
          with `ProtectHome` and `PrivateTmp`, so use a file that every user
          can read, outside /home, /root and /tmp. Restart the unit after the
          file changes.
        '';
      };
    };
  };

  # World-readable in the store. It holds variable names, not keys.
  configFile = pkgs.writeText "syncthing-plane-exporter.json" (builtins.toJSON {
    inherit (cfg) timeoutSeconds targets;
  });
in
{
  options.services.syncthing-plane-exporter = {
    enable = lib.mkEnableOption "the read-only Prometheus exporter for Syncthing";

    listenAddress = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "IPv4 bind address of the exporter. The exporter has no authentication.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 9174;
      description = "Bind port of the exporter.";
    };

    timeoutSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 5;
      description = "Time limit in seconds for one request to a target.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.str;
      example = "/run/secrets/syncthing-plane-exporter.env";
      description = ''
        Path of a dotenv file with the API keys, one `NAME=key` line for each
        `apiKeyEnv`. systemd reads the file when the unit starts. Use a path
        outside the Nix store.
      '';
    };

    targets = lib.mkOption {
      type = lib.types.listOf targetType;
      default = [ ];
      example = [
        { name = "nas-a"; site = "site-a"; url = "http://nas-a.example.net:8384"; apiKeyEnv = "ST_KEY_NAS_A"; }
      ];
      description = "Syncthing API targets to scrape.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.targets != [ ];
        message = "services.syncthing-plane-exporter.enable requires at least one target.";
      }
      {
        assertion = lib.allUnique (map (target: target.name) cfg.targets);
        message = "services.syncthing-plane-exporter.targets: each target needs a different name.";
      }
      {
        assertion = lib.all (target: target.caFile == null || lib.hasPrefix "https://" (lib.toLower target.url)) cfg.targets;
        message = "services.syncthing-plane-exporter.targets: caFile needs an https:// URL.";
      }
      {
        # A path in the store is world-readable. An interpolated Nix path
        # would copy the key file there.
        assertion = !(lib.hasPrefix builtins.storeDir cfg.environmentFile);
        message = "services.syncthing-plane-exporter.environmentFile must be a path outside the Nix store.";
      }
    ];

    systemd.services.syncthing-plane-exporter = {
      description = "Read-only Prometheus exporter for Syncthing";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        DynamicUser = true;
        EnvironmentFile = cfg.environmentFile;
        # systemd quoting, not shell quoting: systemd expands `%` and `$` in ExecStart.
        ExecStart = utils.escapeSystemdExecArgs [
          "${pkgs.python3}/bin/python3"
          "-B"
          "${exporterScript}"
          "--config"
          "${configFile}"
          "--listen-address"
          cfg.listenAddress
          "--port"
          (toString cfg.port)
        ];
        Restart = "on-failure";
        # The exporter needs the network and nothing else. AF_UNIX is for
        # name lookup through the host's name service daemon.
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
        UMask = "0077";
      };
    };
  };
}
