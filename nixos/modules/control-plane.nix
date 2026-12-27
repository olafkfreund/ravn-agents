{ config, lib, pkgs, ... }:

let
  inherit (lib) mkEnableOption mkPackageOption mkOption mkIf types optional optionals optionalAttrs;

  cfg = config.services.ravn.controlPlane;

  databaseUrl =
    if cfg.database.url != null then cfg.database.url
    else "postgres://ravn@/ravn?host=/run/postgresql";
in
{
  options.services.ravn.controlPlane = {
    enable = mkEnableOption "the Ravn control plane (ravn-server)";

    package = mkPackageOption pkgs "ravn-server" { };

    bind = mkOption {
      type = types.str;
      default = "127.0.0.1:8080";
      description = ''
        Address the API binds to. Defaults to loopback; put a reverse proxy
        with TLS in front for remote access.
      '';
    };

    adminTokenFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Runtime file containing the admin API token, delivered as a systemd credential.";
    };

    viewerTokenFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Runtime file containing the read-only API token, delivered as a systemd credential.";
    };

    alertTokenFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Runtime file containing the token Alertmanager and generic webhooks present (#232), delivered as a systemd credential.";
    };

    insecureNoAuth = mkEnableOption "allowing public API access without authentication for development";

    logLevel = mkOption {
      type = types.enum [ "error" "warn" "info" "debug" "trace" ];
      default = "info";
      description = "Log verbosity.";
    };

    database = {
      createLocally = mkOption {
        type = types.bool;
        default = true;
        description = "Provision a local PostgreSQL with a `ravn` database.";
      };
      url = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "postgres://ravn:secret@db.example.com/ravn";
        description = ''
          Connection string. Required when `createLocally` is false; otherwise
          defaults to the local socket.
        '';
      };
    };

    nats = {
      createLocally = mkOption {
        type = types.bool;
        default = true;
        description = "Provision a local NATS server (loopback, JetStream).";
      };
      url = mkOption {
        type = types.str;
        default = "nats://127.0.0.1:4222";
        description = "NATS URL the control plane ingests from.";
      };
      user = mkOption {
        type = types.str;
        default = "ravn";
        description = "NATS user, used when `nats.passwordFile` is set.";
      };
      passwordFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        example = "/run/secrets/ravn-nats-password";
        description = ''
          Runtime file containing the NATS password, delivered as a systemd
          credential. The broker's own authentication is configured separately
          (`services.nats.settings.authorization` for a local one).
        '';
      };
    };

    oidc = {
      issuer = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC issuer URL for portal user auth (#26).";
      };
      clientId = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC client ID (#26).";
      };
    };

    enrollment = {
      enable = mkEnableOption "agent enrollment: sign agent CSRs into mTLS client certs (#19)";
      caCertFile = mkOption {
        type = types.path;
        example = "/var/lib/ravn/ca.crt";
        description = "PEM CA certificate used to sign agent certs (public; may be in the store).";
      };
      caKeyFile = mkOption {
        type = types.path;
        example = "/run/secrets/ravn-ca-key";
        description = ''
          PEM CA private key. Delivered to the service as a systemd credential —
          never copied into the world-readable Nix store.
        '';
      };
      bootstrapTokenFile = mkOption {
        type = types.path;
        example = "/run/secrets/ravn-bootstrap-token";
        description = ''
          File holding the shared bootstrap token agents present to enroll.
          Delivered via a systemd credential.
        '';
      };
      certTtlDays = mkOption {
        type = types.ints.positive;
        default = 90;
        description = "Validity of issued agent certificates, in days.";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.match "(127[.][0-9]+[.][0-9]+[.][0-9]+|[[]::1[]]):[0-9]+" cfg.bind != null
          || cfg.adminTokenFile != null || cfg.viewerTokenFile != null
          || (cfg.oidc.issuer != null && cfg.oidc.issuer != "") || cfg.insecureNoAuth;
        message = "A public services.ravn.controlPlane.bind requires adminTokenFile, viewerTokenFile, user OIDC, or insecureNoAuth.";
      }
      {
        assertion = cfg.database.createLocally || cfg.database.url != null;
        message = "services.ravn.controlPlane.database.url must be set when createLocally = false.";
      }
    ];

    users.users.ravn = {
      isSystemUser = true;
      group = "ravn";
    };
    users.groups.ravn = { };

    services.postgresql = mkIf cfg.database.createLocally {
      enable = true;
      ensureDatabases = [ "ravn" ];
      ensureUsers = [
        {
          # Name must match the database for ensureDBOwnership, and the OS user
          # for socket peer authentication.
          name = "ravn";
          ensureDBOwnership = true;
        }
      ];
    };

    services.nats = mkIf cfg.nats.createLocally {
      enable = true;
      jetstream = true;
      settings = {
        host = "127.0.0.1";
        port = 4222;
      };
    };

    systemd.services.ravn-server = {
      description = "Ravn control plane";
      documentation = [ "https://github.com/olafkfreund/ravn-agents" ];
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ]
        ++ optional cfg.database.createLocally "postgresql.service"
        ++ optional cfg.nats.createLocally "nats.service";
      wants = [ "network-online.target" ];
      requires = optional cfg.database.createLocally "postgresql.service";

      environment = {
        RAVN_BIND = cfg.bind;
        DATABASE_URL = databaseUrl;
        NATS_URL = cfg.nats.url;
        RAVN_LOG = cfg.logLevel;
      } // optionalAttrs (cfg.nats.passwordFile != null) {
        NATS_USER = cfg.nats.user;
        NATS_PASSWORD_FILE = "%d/nats-password";
      } // optionalAttrs (cfg.adminTokenFile != null) {
        RAVN_ADMIN_TOKEN_FILE = "%d/admin-token";
      } // optionalAttrs (cfg.viewerTokenFile != null) {
        RAVN_VIEWER_TOKEN_FILE = "%d/viewer-token";
      } // optionalAttrs (cfg.alertTokenFile != null) {
        RAVN_ALERT_TOKEN_FILE = "%d/alert-token";
      } // optionalAttrs cfg.insecureNoAuth {
        RAVN_INSECURE_NO_AUTH = "1";
      } // optionalAttrs (cfg.oidc.issuer != null) {
        RAVN_OIDC_ISSUER = cfg.oidc.issuer;
      } // optionalAttrs (cfg.oidc.clientId != null) {
        RAVN_OIDC_CLIENT_ID = cfg.oidc.clientId;
      } // optionalAttrs cfg.enrollment.enable {
        # CA cert is public; the key + token arrive as systemd credentials, so
        # we point at the runtime credentials dir (%d) — secrets never hit env.
        RAVN_CA_CERT = toString cfg.enrollment.caCertFile;
        RAVN_CA_KEY = "%d/ca-key";
        RAVN_ENROLL_TOKEN_FILE = "%d/enroll-token";
        RAVN_CERT_TTL_DAYS = toString cfg.enrollment.certTtlDays;
      };

      serviceConfig = {
        ExecStart = lib.getExe cfg.package;
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = 5;

        # Secrets delivered as systemd credentials: enrollment (#19), API
        # tokens (#169) and the NATS password (#178).
        LoadCredential = optionals cfg.enrollment.enable [
          "ca-key:${cfg.enrollment.caKeyFile}"
          "enroll-token:${cfg.enrollment.bootstrapTokenFile}"
        ] ++ optional (cfg.adminTokenFile != null) "admin-token:${toString cfg.adminTokenFile}"
          ++ optional (cfg.viewerTokenFile != null) "viewer-token:${toString cfg.viewerTokenFile}"
          ++ optional (cfg.alertTokenFile != null) "alert-token:${toString cfg.alertTokenFile}"
          ++ optional (cfg.nats.passwordFile != null) "nats-password:${toString cfg.nats.passwordFile}";

        # Fixed user so PostgreSQL peer auth maps to the `ravn` role.
        User = "ravn";
        Group = "ravn";
        StateDirectory = "ravn-server";

        # Hardening.
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ProtectProc = "invisible";
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
        UMask = "0077";
      };
    };

    meta.maintainers = with lib.maintainers; [ ];
  };
}
