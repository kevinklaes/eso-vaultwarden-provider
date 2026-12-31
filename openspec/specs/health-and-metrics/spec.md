# health-and-metrics Specification

## Purpose

What an operator and Kubernetes can see without a token: whether the provider is alive, whether it can
serve secrets, and its Prometheus metrics. These are served on a port of their own, which gives out no
secrets.

## Requirements

### Requirement: Health and readiness

On the operations port, `/healthz` SHALL answer 200 as soon as the provider listens, whether or not
Vaultwarden can be reached. `/readyz` SHALL answer 200 while secrets can be served, and otherwise 503
with the reason: no download has succeeded yet, or the copy went unconfirmed for longer than
`--max-stale` (see `vault-sync`).

#### Scenario: Before the first download

- **GIVEN** a provider that was started while Vaultwarden is down
- **WHEN** `/healthz` and `/readyz` are requested
- **THEN** `/healthz` answers 200, and `/readyz` answers 503 with "the vault has not been synced yet"

#### Scenario: Ready

- **GIVEN** a copy of the vault that was confirmed a moment ago
- **WHEN** `/readyz` is requested
- **THEN** the answer is 200

#### Scenario: Copy too old

- **GIVEN** a copy that went unconfirmed for longer than `--max-stale`
- **WHEN** `/readyz` is requested
- **THEN** the answer is 503

### Requirement: Metrics

`/metrics` on the operations port SHALL serve these metrics in the Prometheus text format, each with the
prefix `eso_vaultwarden_provider_`: `requests_total` (secret requests by `store` and `code`),
`syncs_total` (downloads of the vault by `result`, `ok` or `error`), `items`, `undecryptable_items`,
`last_sync_timestamp_seconds` and `policy_reload_errors_total`. In `requests_total`, `store` SHALL be
empty for a request without a valid token. The metrics SHALL hold no value of an item.

#### Scenario: Names

- **WHEN** `/metrics` is requested from a provider that has just started
- **THEN** all six metrics are listed with their types

#### Scenario: Requests counted

- **GIVEN** the store `team-a` made one request that ended in 200 and one that ended in 404, and one
  request came without a token
- **WHEN** `/metrics` is requested
- **THEN** `requests_total` is 1 for `team-a` with 200, 1 for `team-a` with 404, and 1 for an empty store
  with 401, and no served value appears

#### Scenario: Download counted

- **GIVEN** a provider that has downloaded the vault
- **WHEN** `/metrics` is requested
- **THEN** `syncs_total` has a count with the result `ok`

### Requirement: Separate ports

The operations port SHALL need no token and SHALL NOT serve secrets. The port of the secret API SHALL
serve neither health checks nor metrics.

#### Scenario: Operations port

- **WHEN** `/healthz`, `/metrics` and `/v1/secret` are requested on the operations port without a token
- **THEN** the first two are served, and `/v1/secret` answers 404

#### Scenario: Port of the secret API

- **WHEN** `/healthz` and `/metrics` are requested on the port of the secret API
- **THEN** both answer 400
