## MODIFIED Requirements

### Requirement: Startup mistakes and a clean stop

The provider SHALL end with an error that names the cause, instead of starting, on an unknown flag, a limit
or interval out of its range, a text flag whose value starts with `--`, an unknown log level, an invalid
policy, or a CA file without a certificate. The usage text SHALL NOT hold the value of `VAULTWARDEN_URL`.
Any other argument that is not a flag, or flag that cannot be read, SHALL be refused by its number, without
its text. On SIGTERM it SHALL stop without an error.

#### Scenario: Unknown flag

- **WHEN** the provider is started with a flag that it does not know
- **THEN** it ends with an error, which may name a misspelled flag

#### Scenario: Usage text without the login

- **GIVEN** a URL with a login in `VAULTWARDEN_URL`
- **WHEN** the provider is started with `-h` or with a flag that it does not know
- **THEN** it prints the usage text without the login

#### Scenario: Stray or malformed argument

- **WHEN** the Vaultwarden URL is given as an argument of its own, in a malformed flag, or as the value of
  a flag that takes an interval or a boolean
- **THEN** the provider ends with an error that gives the number of the argument and holds no part of the
  login, while a plain value, such as a word or a number, may be named

#### Scenario: Limit below 1

- **WHEN** `--max-kdf-memory` or `--max-response-size` is 0
- **THEN** the provider ends with an error that names the flag

#### Scenario: Interval without a meaning

- **WHEN** `--sync-interval` or `--full-sync-interval` is 0 or less, or `--policy-reload-interval` or
  `--max-stale` is less than 0
- **THEN** the provider ends with an error that names the flag and its limit

#### Scenario: Zero with a meaning

- **WHEN** `--policy-reload-interval` or `--max-stale` is 0
- **THEN** it is accepted: the policy is not reloaded, or the age of the copy has no limit

#### Scenario: Forgotten value

- **WHEN** the value of a flag that takes text starts with `--`, as in `--ca-file --allow-http` or
  `--ca-file=--allow-http`, also when the flag is given again with a value
- **THEN** the provider ends with an error that says which flag has no value, and does not repeat what was
  taken for the value

#### Scenario: Variable that starts with "--"

- **GIVEN** `POLICY_FILE` with the value `--odd`
- **WHEN** the provider is started without `--policy-file`
- **THEN** the value is not taken for a forgotten one, and is used as the path

#### Scenario: Unknown log level

- **WHEN** `--log-level` is `loud`
- **THEN** the provider ends with an error that names the flag

#### Scenario: Invalid policy

- **WHEN** the policy file is invalid at start
- **THEN** the provider ends with the policy's error

#### Scenario: CA file without a certificate

- **WHEN** `--ca-file` names a file that holds no certificate
- **THEN** the provider ends with an error that names the flag

#### Scenario: SIGTERM

- **GIVEN** a running provider
- **WHEN** it receives SIGTERM
- **THEN** it stops, and ends without an error
