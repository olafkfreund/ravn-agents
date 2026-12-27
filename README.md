# Ravn

**Self-hosted self-healing for Linux fleets — deterministic detection, signed and
auditable remediation, and AI that explains but never decides.**

Ravn watches your hosts and clusters — logs, failed services, SSH and sudo access,
config drift, system updates (NixOS, apt, dnf), Kubernetes events and node conditions — with
fast, deterministic detection: rules you can read, not a statistical model you have
to trust. When something breaks, Ravn matches the fault against pre-authored,
reviewed remediation templates; a human (or, for `safe` templates only, a policy
rule you opt in) approves; a tiny privileged actuator executes typed, whitelisted
capabilities. Every command is Ed25519-signed, precondition-checked, verified after
execution, and written to an audit trail. A small local language model runs the
*last mile* only:
turning a flagged event into a plain-language explanation and a suggested next
check. It never decides that something is wrong, and it never decides what to run.

Runs on **standalone Linux hosts**, on **Kubernetes**, and on **fully air-gapped
networks** — the model is local (CPU is enough), so nothing ever has to leave your
infrastructure.

Named for the raven — Odin's scouts that fly out across the world and return to
tell him what they saw.

> Status: early development, building in the open. Some pieces are ahead of
> others — the [Roadmap](docs/roadmap.md) says honestly what runs today and what
> is still in flight. Come say hello in
> [Discussions](https://github.com/olafkfreund/ravn-agents/discussions).

## Why Ravn

- **The LLM is never in the detection or action path.** Deterministic tooling
  decides *whether* something is wrong; reviewed templates and a default-deny
  policy decide *what runs*, and every command that results is signed. The model
  only writes the explanation. A slow or wrong model degrades the wording — never
  the alerting, never the fix.
- **Auditable by design.** Default-deny policy with risk tiers, Ed25519-signed
  command envelopes, a privilege-separated actuator that re-verifies every
  signature, circuit breakers, a runtime fleet kill switch and freeze, and an audit record for every
  proposal, approval, and outcome. *(The audit store is now durable in Postgres —
  restart-safe per [#143](https://github.com/olafkfreund/ravn-agents/issues/143), with an
  append-only history naming the actor per [#169](https://github.com/olafkfreund/ravn-agents/issues/169).)*
- **Self-hosted everywhere.** Single static binaries, first-class NixOS modules,
  OCI images, Kubernetes manifests. No SaaS dependency, no vendor lock-in, no
  data leaving your network — air-gapped deployments are a supported target, not
  an afterthought, because inference runs locally on CPU.

## Architecture at a glance

Three planes:

- **Edge** — `ravnd`, the agent on each host (plus a read-only controller per
  Kubernetes cluster): detection taps, local inference, and — on hosts — a small
  privileged actuator for approved fixes. The in-cluster K8s executor
  ([#146](https://github.com/olafkfreund/ravn-agents/issues/146),
  [#179](https://github.com/olafkfreund/ravn-agents/issues/179)) pulls signed
  commands, re-verifies them in-cluster, and heals a CrashLooping pod end to end
  on k3d in CI.
- **Control plane** — `ravn-server`: ingestion, storage, policy, approvals, API.
- **Portal** — the web UI: inventory, live messages, remediation approvals and
  audit, topology.

Full detail in [docs/architecture.md](docs/architecture.md).

## Remediation templates — the "approved list"

A remediation is a reviewed **TOML template** that binds a detected fault to a
sequence of typed, whitelisted capabilities (`reset_failed`, `restart_unit`,
`reload_unit`, `unit_state`, `nix_rollback`, `vacuum_journal` on hosts;
`delete_pod`, `restart_deployment`, `rollout_undo`, `scale_deployment` (up
only), `pod_state`, `deployment_state` in Kubernetes — there is no
arbitrary-shell capability by design).
Each template carries a **risk tier** that controls automation: `safe` is
eligible for policy auto-approval, `guarded` always requires a human, `dangerous`
never auto-executes. A template cannot declare a tier below its steps' floor:
`rollout_undo`, `scale_deployment` and `reload_unit` need at least `guarded`,
`vacuum_journal` needs `dangerous`. Default is propose-and-wait; you opt specific low-risk
templates into auto.

Adding a heal for *your* service is a config change, not a code change — copy a
pattern from the [template library](examples/remediation-templates/) (nginx
restart, a dependency-gated app restart, a manual Postgres restart, an OOMKilled
pod restart, a config-drift rollback) and drop it in your templates directory.
The server validates every template at startup, so a typo fails the boot loudly
instead of silently never matching.

To cut false positives, the failed-unit tap has a **grace period** (default 15s):
a unit must stay `failed` continuously before Ravn proposes anything, so a blip
that systemd's own `Restart=` recovers never becomes noise.

## Roadmap

What, how and when are laid out in [docs/roadmap.md](docs/roadmap.md) — including
which parts of self-healing are shipped versus still in progress.

## Get involved

Ravn is MIT-licensed and we'd love help. Good places to start:

- Browse issues labelled [`good first issue`](https://github.com/olafkfreund/ravn-agents/labels/good%20first%20issue)
  and [`help wanted`](https://github.com/olafkfreund/ravn-agents/labels/help%20wanted).
- Read [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup (Rust workspace, Nix
  devshell, portal with pnpm).
- Join the conversation in [Discussions](https://github.com/olafkfreund/ravn-agents/discussions) —
  questions, ideas, and the public devlog where we post progress and struggles.
- Follow the blog on our [GitHub Pages site](https://olafkfreund.github.io/ravn-agents/).

Whether you write Rust, React, run odd hardware, or just have logs that would make
a good test fixture — there's a way in.

## License

[MIT](LICENSE) © 2026 Olaf Krasicki-Freund and the Ravn contributors.
