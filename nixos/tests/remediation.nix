# End-to-end NixOS VM test for the supervised self-healing loop (#121).
#
# One machine runs the whole stack — control plane (ravn-server + Postgres +
# NATS), the agent (ravnd), and the privileged actuator — with remediation
# enabled. The test fails a systemd unit, waits for a proposal, approves it over
# the API, and asserts the actuator heals the unit and the record records success.
#
# To keep the test self-contained, it skips enrollment/mTLS and API auth (both
# orthogonal to the remediation path) and uses a fixed TEST-ONLY signing keypair
# so the server's signature and the actuator's verify key match. The whole signed
# path — sign → enqueue → pull → verify → privileged execute → result — is real.
{ self, pkgs }:

let
  # TEST-ONLY Ed25519 command-signing keypair (generated with
  # `cargo run --example keygen -p ravn-crypto`). Not used anywhere real.
  testPrivKey = "WCWrfmrlz7rYVC9I2zivG6CfCKamHqvnqmIYCNMAgZA=";
  testPubKey = "QIaLVa9mLXuRqvDLHaNdxN9g+zB9JArRAKuKrNUwWXk=";
  # A valid key nobody signs with, and the keyring that really holds testPubKey.
  otherPubKey = "MnBLsIYcCBZ0C5L0sYpbupAf5A5vOjsTkjgIeJ+t8Zw=";
  testKid = builtins.substring 0 16 testPubKey;
  root = "/var/tmp/ravn-cleanup";
  cleanupTemplate = mode: {
    name = "cleanup-${mode}.toml";
    path = (pkgs.formats.toml { }).generate "cleanup-${mode}.toml" {
      id = "cleanup-${mode}";
      version = 1;
      title = "VM cleanup ${mode}";
      risk_tier = "guarded";
      match = {
        source = "host_check";
        conditions."payload.detail" = "VM cleanup ${mode}";
      };
      steps = [
        {
          capability = "cleanup_tmp";
          inherit root;
          min_age_secs = 604800;
          max_files = 128;
          max_bytes = 67108864;
          dry_run = mode == "dry_run";
        }
      ];
    };
  };
  vmTemplates = pkgs.linkFarm "remediation-vm-templates" [
    {
      name = "failed-unit-restart.toml";
      path = ../../templates/failed-unit-restart.toml;
    }
    (cleanupTemplate "dry_run")
    (cleanupTemplate "apply")
  ];
  keyringFile = pkgs.writeText "command-keyring.json" (builtins.toJSON {
    active_kid = testKid;
    keys.${testKid} = testPubKey;
  });
in
pkgs.testers.runNixOSTest {
  name = "ravn-remediation";

  nodes.machine = { pkgs, lib, ... }: {
    # Import the module implementations directly and pass the Ravn packages
    # explicitly — the nixosModules wrappers use an overlay, but the test
    # framework owns each node's `pkgs`, so we wire packages by option instead.
    imports = [ ../modules/agent.nix ../modules/control-plane.nix ];

    # Control plane: server + local Postgres + NATS. No auth, no enrollment.
    # Use a TCP + trust Postgres so the server's sqlx URL is unambiguous (the
    # module's default unix-socket URL form isn't accepted by this sqlx version).
    services.ravn.controlPlane = {
      enable = true;
      bind = "127.0.0.1:8080";
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.ravn-server;
      database.url = "postgres://ravn@127.0.0.1:5432/ravn";
    };
    services.postgresql.enableTCPIP = true;
    services.postgresql.authentication = lib.mkForce ''
      local all all trust
      host  all all 127.0.0.1/32 trust
      host  all all ::1/128      trust
    '';

    # Agent + actuator, remediation enabled, pointed at the local control plane.
    services.ravn.agent = {
      enable = true;
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.ravn-agent;
      server.url = "nats://127.0.0.1:4222";
      # Base URL for command pull; with no bootstrap token the agent skips
      # enrollment but still uses this endpoint to pull commands.
      enrollment.endpoint = "http://127.0.0.1:8080";
      agentId = "018f0000-0000-7000-8000-000000000001";
      inference.enable = false;
      remediation = {
        enable = true;
        actuatorPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.ravn-actuator;
        commandSigningPublicKey = testPubKey;
        pollSecs = 2;
      };
    };

    specialisation.cleanup.configuration.services.ravn.agent.remediation.cleanupRoots = [ root ];
    specialisation.denied.configuration = {
      services.ravn.agent.remediation.cleanupRoots = [ root ];
      systemd.services.ravn-actuator.serviceConfig.SystemCallFilter = lib.mkAfter [ "~openat2:EPERM" ];
    };

    # The actuator starts on the wrong key, so the heal below only succeeds if it
    # accepts the root-owned keyring (a symlink into the store) and swaps it in.
    systemd.services.ravn-actuator.environment = {
      RAVN_COMMAND_KEYRING = "/etc/ravn/command-keyring.json";
      RAVN_COMMAND_PUBKEY = lib.mkForce otherPubKey;
    };

    # The server loads its templates and a fixed signing key from known paths.
    systemd.services.ravn-server.environment = {
      RAVN_TEMPLATES_DIR = toString vmTemplates;
      RAVN_COMMAND_KEY = "/etc/ravn/command.key";
    };
    environment.etc."ravn/command.key".text = testPrivKey;

    # ravnd reads its pinned command pubkey from its credential dir AND writes its
    # idempotency ledger there, so that dir must be writable — its StateDirectory,
    # not read-only /etc. Place the key via an ExecStartPre under the same
    # DynamicUser before ravnd starts (enrollment, which would normally write it,
    # is skipped in this test).
    systemd.services.ravnd.serviceConfig.ExecStartPre =
      let
        placeKey = pkgs.writeShellScript "ravnd-place-pubkey" ''
          set -eu
          mkdir -p "$STATE_DIRECTORY/credentials"
          printf '%s' '${testPubKey}' > "$STATE_DIRECTORY/credentials/command_pubkey.b64"
        '';
      in
      "${placeKey}";

    # A unit that can be healed: runs forever, but Restart=no so a SIGKILL leaves
    # it `failed`; a restart brings it back to `active`.
    systemd.services.dummy = {
      description = "Dummy healable unit";
      serviceConfig = {
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
        Restart = "no";
      };
    };

    virtualisation.memorySize = 2048;
    virtualisation.diskSize = 4096;
  };

  testScript = ''
    import json
    import shlex
    import uuid
    from datetime import datetime, timezone

    machine.start()
    machine.wait_for_unit("postgresql.service")
    machine.wait_for_unit("nats.service")
    machine.wait_for_unit("ravn-server.service")
    machine.wait_for_unit("ravn-actuator.service")
    machine.wait_for_unit("ravnd.service")
    machine.wait_until_succeeds("curl -sf http://127.0.0.1:8080/health", timeout=90)

    machine.succeed("systemctl reload ravn-server")
    machine.wait_until_succeeds("journalctl -u ravn-server | grep -q 'templates and policy reloaded'")
    machine.succeed("systemctl is-active --quiet ravn-server")

    # Drive the dummy unit into a failed state.
    machine.succeed("systemctl start dummy.service")
    machine.succeed("systemctl kill -s SIGKILL dummy.service")
    machine.wait_until_succeeds("systemctl is-failed dummy.service", timeout=30)

    # The failed-unit tap should yield a pending remediation proposal.
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:8080/api/remediations | grep -q dummy.service",
        timeout=90,
    )

    def pending_id():
        out = machine.succeed("curl -sf http://127.0.0.1:8080/api/remediations")
        for r in json.loads(out):
            p = r["proposal"]
            if (
                p["template_id"] == "failed-unit-restart"
                and p["params"].get("unit") == "dummy.service"
                and r["decision"]["decision"] == "pending"
            ):
                return p["id"]
        raise Exception("no pending proposal for dummy.service")

    rid = pending_id()

    # Written after the actuator started, as a key rotation would.
    machine.succeed("ln -s ${keyringFile} /etc/ravn/command-keyring.json")

    # Approve: the server signs + enqueues, ravnd pulls + verifies, the actuator heals.
    machine.succeed(f"curl -sf -X POST http://127.0.0.1:8080/api/remediations/{rid}/approve")

    # The dummy unit returns to active...
    machine.wait_until_succeeds("systemctl is-active dummy.service", timeout=60)

    # ...and the record reports a successful result.
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:8080/api/remediations | grep -q '\"status\":\"succeeded\"'",
        timeout=60,
    )

    # The actuator must be the privileged one; ravnd stays unprivileged.
    machine.succeed("test \"$(systemctl show -p User --value ravnd.service)\" != root")

    # vacuum_journal (#247): under the actuator's ProtectSystem=strict sandbox a
    # vacuum must be able to delete archived journal files.
    rw = machine.succeed("systemctl show -p ReadWritePaths --value ravn-actuator.service").strip()
    machine.succeed("journalctl --rotate && journalctl --rotate")
    count = "find /var/log/journal -name '*@*.journal' | wc -l"
    before = int(machine.succeed(count))
    out = machine.succeed(
        "systemd-run --wait --pipe -p ProtectSystem=strict "
        + (f"-p 'ReadWritePaths={rw}' " if rw else "")
        + "journalctl --vacuum-files=1 2>&1; echo exit=$?"
    )
    after = int(machine.succeed(count))
    print(f"rw={rw!r} before={before} after={after} {out}")
    assert "/var/log/journal" in rw and after < before, out

    base = machine.succeed("readlink -f /run/current-system").strip()
    root = "${root}"
    scratch = machine.succeed("mktemp -d /var/tmp/ravn-vm.XXXXXXXX").strip()
    agent = "018f0000-0000-7000-8000-000000000001"
    api = "http://127.0.0.1:8080/api/remediations"
    jq = "${pkgs.jq}/bin/jq"

    def sandbox(enabled):
        machine.wait_for_unit("ravn-actuator.service")
        machine.wait_until_succeeds("test -S /run/ravn/actuator.sock")
        def prop(key):
            return machine.succeed(f"systemctl show -p {key} --value ravn-actuator").strip()
        assert prop("PrivateTmp") == ("no" if enabled else "yes")
        assert prop("ProtectSystem") == "strict"
        paths = {p.lstrip("-") for p in prop("ReadWritePaths").split()}
        assert paths == {"/var/log/journal", "/run/log/journal"} | ({root} if enabled else set()), paths

    def use_guest_system(system):
        machine.succeed(f"{system}/bin/switch-to-configuration test")

    def command(mode, status):
        eid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        event = dict(id=eid, occurred_at=now, observed_at=now, agent_id=agent,
                     host="machine", title="VM cleanup", severity="warning", category_hints=[],
                     payload=dict(kind="host_check", check="disk", target="/var/tmp",
                                  recovered=False, detail=f"VM cleanup {mode}"))
        body = shlex.quote(json.dumps({"event": event}))
        machine.succeed(f"${pkgs.natscli}/bin/nats pub ravn.messages.{agent} {body}")
        query = shlex.quote(f'.[] | select(.proposal.event_id == "{eid}") | .proposal.id')
        rid = machine.wait_until_succeeds(f"curl -fsS {api} | {jq} -er {query}", timeout=60).strip()
        machine.succeed(f"curl -fsS -X POST {api}/{rid}/approve")
        machine.wait_until_succeeds(f"curl -fsS {api}/{rid} | {jq} -e '.result_status != null'", timeout=60)
        record = json.loads(machine.succeed(f"curl -fsS {api}/{rid}"))
        assert record["result_status"] == status, record
        assert record["issued_steps"][0]["dry_run"] == (mode == "dry_run"), record
        return record["detail"]

    # mkdir must fail if the host root already exists.
    machine.succeed(f"mkdir -m 0700 {root}")
    marker = f"{root}/eligible"
    def place_marker():
        machine.succeed(f"printf disposable > {marker} && touch -d '8 days ago' {marker}")
    def intact():
        machine.succeed(f"test $(cat {marker}) = disposable")
    place_marker()
    sandbox(False)
    assert "cleanup disabled" in command("apply", "rejected")
    intact()

    machine.succeed(f"mkdir {scratch}/other && mount -t tmpfs tmpfs {scratch}/other")
    for source, target in [(f"{scratch}/same", "same"), (f"{scratch}/other/file", "different")]:
        machine.succeed(f"printf sentinel > {source} && touch -d '8 days ago' {source} && "
                        f"touch {root}/{target} && mount --bind {source} {root}/{target}")
    machine.succeed(f"test $(stat -c %d {root}) = $(stat -c %d {root}/same)")
    machine.succeed(f"test $(stat -c %d {root}) != $(stat -c %d {root}/different)")
    machine.succeed(f"ln -s {scratch}/same {root}/link && printf keep > {root}/wrong-owner && "
                    f"chown 65534 {root}/wrong-owner && touch -d '8 days ago' {root}/wrong-owner")

    use_guest_system(f"{base}/specialisation/denied")
    sandbox(True)
    detail = command("apply", "failed")
    assert "mode=apply files=0 bytes=0" in detail and "Operation not permitted" in detail, detail
    intact()

    use_guest_system(f"{base}/specialisation/cleanup")
    sandbox(True)
    assert command("dry_run", "succeeded") == "mode=dry_run files=1 bytes=10"
    intact()
    assert command("apply", "succeeded") == "mode=apply files=1 bytes=10"
    machine.fail(f"test -e {marker}")
    machine.succeed(f"test -L {root}/link && test $(cat {root}/wrong-owner) = keep")
    for path in [f"{scratch}/same", f"{scratch}/other/file", f"{root}/same", f"{root}/different", f"{root}/link"]:
        machine.succeed(f"test $(cat {path}) = sentinel")

    place_marker()
    use_guest_system(base)
    sandbox(False)
    assert "cleanup disabled" in command("apply", "rejected")
    intact()

    # Verify the distribution unit and the actual documented drop-in together.
    unit = f"{scratch}/ravn-actuator.service"
    dropin = f"{unit}.d/cleanup.conf"
    machine.succeed(f"cp ${../../dist/systemd/ravn-actuator.service} {unit} && mkdir {unit}.d")
    machine.succeed(rf"sed -n '/^# \[Service\]$/,/^# ReadWritePaths=/s/^# //p' {unit} > {dropin}")
    machine.succeed(f"grep -Fx 'ReadWritePaths={root}' {dropin}")
    machine.succeed("install -D -m755 ${
      self.packages.${pkgs.stdenv.hostPlatform.system}.ravn-actuator
    }/bin/ravn-actuator /usr/local/bin/ravn-actuator")
    machine.succeed(f"SYSTEMD_UNIT_PATH={scratch}: systemd-analyze verify {unit}")
  '';
}
