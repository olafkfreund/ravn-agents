---
layout: page
title: Alert Ingest
permalink: /alert-ingest/
---

Ravn takes alerts from Prometheus Alertmanager, or from any tool that can POST
JSON, and stores each one as an event with source `alert`
([#232](https://github.com/olafkfreund/ravn-agents/issues/232)). By default an
alert is stored and, when the control plane has an inference model, explained.
It starts a remediation only when it opts in (see below).

## Enable it

Alert ingest is off until the control plane has an alert token. Until then both
endpoints answer `404`, also with `RAVN_INSECURE_NO_AUTH=1`.

- `RAVN_ALERT_TOKEN_FILE=/run/secrets/ravn-alert-token` (or
  `RAVN_ALERT_TOKEN` with the value itself).
- NixOS: `services.ravn.controlPlane.alertTokenFile = "/run/keys/ravn-alert";`
  delivers the file as a systemd credential.

The token must differ from `RAVN_ADMIN_TOKEN` and `RAVN_VIEWER_TOKEN`; the
server refuses to start otherwise. It is the only credential the endpoints
accept: the admin and viewer tokens get `401`. To rotate it, change the file
and restart `ravn-server`.

## Endpoints

| Endpoint | Body |
|---|---|
| `POST /webhooks/alertmanager` | Alertmanager's webhook payload, `version` `"4"` |
| `POST /webhooks/generic` | one alert object, or a JSON array of them |

Both need `Authorization: Bearer <alert token>`.

## Alertmanager

```yaml
receivers:
  - name: ravn
    webhook_configs:
      - url: https://ravn.example.com/webhooks/alertmanager
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/ravn-alert-token
```

Keep `send_resolved: true`, so Ravn can close an alert's event.

## Generic webhook

```sh
curl -X POST https://ravn.example.com/webhooks/generic \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"labels":{"alertname":"BackupFailed","host":"db-01"},"annotations":{"summary":"nightly backup failed"}}'
```

An alert object has Alertmanager's alert fields; only `labels` is required:

| Field | Type | Default |
|---|---|---|
| `labels` | string map | required |
| `annotations` | string map | empty |
| `status` | `firing` or `resolved` | `firing` |
| `startsAt` | RFC 3339 time | now |
| `endsAt` | RFC 3339 time; used only when resolved | now, when resolved |
| `generatorURL` | string | none |
| `fingerprint` | string, at most 128 bytes | derived from the labels |

## From alert to event

- **Host:** the `host` label; else the `instance` label without its port
  (`web-01:9100` → `web-01`, `[::1]:9100` → `::1`); else `alertmanager` or
  `webhook`, after the endpoint.
- **Agent:** the one enrolled agent with that host. With none, or with more
  than one, the event has the nil agent id. An alert never counts as a sign
  of life from an agent.
- **Severity:** the `severity` label when it is `info`, `notice`, `warning`,
  `error` or `critical` (any case); else `warning`.
- **Title:** `<alertname>: <summary annotation>`, or `<alertname>` alone. The
  name is the `alertname` label, or `alert`.
- **Fingerprint:** Alertmanager's; else the SHA-256 of the labels, so the same
  label set always gets the same fingerprint.

## Repeats and resolves

- An alert is open from its first firing notification until it resolves. A
  repeat of an open fingerprint stores nothing, also when two replicas or two
  Alertmanagers in HA receive it at once.
- A resolved alert closes its event: the title gains the prefix `resolved: `,
  and the payload's `status` becomes `resolved` with `ends_at`. A resolved
  alert with no open event is dropped, because Alertmanager repeats resolved
  alerts in later notifications.
- The same alert firing after its resolve is a new event.
- An alert that keeps firing stays open, also after its event expires
  (`RAVN_EVENT_RETENTION_DAYS`): it is not stored, explained or remediated
  again until it resolves. An open alert that no notification repeated for
  the retention period is closed, so a lost resolve frees its fingerprint then.
- A resolve that arrives before its firing (a sender that delivers out of
  order) is dropped, and the late firing then stays open until the retention
  sweep above.
- Alert events are not sent as `event` notifications (`RAVN_NOTIFY_FILE`,
  #231): Alertmanager already notifies them. A remediation proposal an alert
  starts is notified as any other.

## Remediation: opt in per alert

An alert starts a remediation only when all of these hold:

1. its label `ravn_remediate` is exactly `"true"`;
2. its host maps to exactly one enrolled agent (above);
3. a template has `source = "alert"` and its conditions match.

The remediation policy then decides as for any template: by default a
proposal waits for approval; `auto` needs a policy rule and the global auto
switch. Every other alert is stored and explained only. Agents cannot publish
alert events; the control plane drops one that arrives from an agent.

Templates read alert labels with the path `payload.labels.<name>` (a
Prometheus label name, `[A-Za-z_][A-Za-z0-9_]*`), in `match.conditions` and in
parameters. Ravn ships no alert template. An example that restarts the unit a
`UnitFailed` alert names in its `name` label:

```toml
id = "alert-unit-restart"
version = 1
title = "Restart the unit an alert names"
risk_tier = "safe"

[match]
source = "alert"
conditions = { "payload.labels.alertname" = "UnitFailed" }

[parameters]
unit = { type = "string", from = "payload.labels.name" }

[[steps]]
capability = "restart_unit"
unit = "{{unit}}"
```

With it, this Alertmanager alert proposes a restart of `nginx.service` on the
agent of `web-01`:

```json
{"labels": {"alertname": "UnitFailed", "instance": "web-01:9100",
            "name": "nginx.service", "ravn_remediate": "true"}}
```

## Responses and limits

| Code | Meaning |
|---|---|
| `202` | accepted; every alert is stored, deduplicated or dropped as above |
| `400` | not JSON, not the expected shape, an Alertmanager `version` other than `"4"`, or a fingerprint over 128 bytes (the whole request is refused) |
| `401` | no bearer token, or not the alert token |
| `413` | the body is over 2 MB (checked before the token) |
| `404` | no alert token is configured |
| `429` | rate limited |
| `503` | the database failed; Alertmanager retries, and the alerts already stored are not stored twice |

- A request body may be at most 2 MB.
- Each request takes one token from the ingest rate limiter
  (`RAVN_INGEST_RATE_LIMIT_CAPACITY`, default 100, refilled at
  `RAVN_INGEST_RATE_LIMIT_REFILL_RATE`, default 10 per second), whatever the
  number of alerts in it.
- Alertmanager does not retry a `4xx`; the server logs the refusal.
