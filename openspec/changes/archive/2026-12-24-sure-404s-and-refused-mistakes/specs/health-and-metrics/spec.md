## MODIFIED Requirements

### Requirement: Separate ports

The operations port SHALL need no token and SHALL NOT serve secrets. The port of the secret API SHALL
serve neither health checks nor metrics.

#### Scenario: Operations port

- **WHEN** `/healthz`, `/metrics` and `/v1/secret` are requested on the operations port without a token
- **THEN** the first two are served, and `/v1/secret` answers 404

#### Scenario: Port of the secret API

- **WHEN** `/healthz` and `/metrics` are requested on the port of the secret API
- **THEN** both answer 400
