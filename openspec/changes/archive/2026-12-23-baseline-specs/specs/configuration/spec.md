## Purpose

How the provider is set up: flags and environment variables, the service account's credential files, TLS
towards Vaultwarden and for its own API, and which mistakes keep it from starting. It also covers the
`hash-token` command. The policy file is in `access-policy`.

## ADDED Requirements

### Requirement: Flags and environment

The provider SHALL take its settings from flags. `--vaultwarden-url`, `--credentials-dir`, `--ca-file`,
`--policy-file`, `--log-level` and `--log-format` SHALL also be read from `VAULTWARDEN_URL`,
`CREDENTIALS_DIR`, `VAULTWARDEN_CA_FILE`, `POLICY_FILE`, `LOG_LEVEL` and `LOG_FORMAT`, and a flag SHALL
win over its variable.

#### Scenario: Defaults

- **WHEN** only the Vaultwarden URL and the policy file are given
- **THEN** the secret API listens on `:8080` and the operations port is `:8081`; changes are checked
  every minute, with a full download every 10 minutes and a policy reload every 30 seconds; a copy is
  served for at most 15 minutes unconfirmed; the limits are 256 MiB of Argon2id memory and 64 MiB per
  answer; and plain HTTP to Vaultwarden is not allowed

#### Scenario: From the environment

- **GIVEN** `VAULTWARDEN_URL` and `POLICY_FILE` in the environment
- **WHEN** the provider is started without those flags
- **THEN** it uses the values of the variables

#### Scenario: Flag and variable

- **GIVEN** `VAULTWARDEN_URL` in the environment
- **WHEN** the provider is started with another `--vaultwarden-url`
- **THEN** it uses the flag

### Requirement: Vaultwarden URL

The provider SHALL refuse to start without a Vaultwarden URL, or with one that is not an `https://` URL.
It SHALL accept an `http://` URL only together with `--allow-http`.

#### Scenario: No URL

- **WHEN** the provider is started without a Vaultwarden URL
- **THEN** it ends with an error that names `--vaultwarden-url`

#### Scenario: Not a URL

- **WHEN** the URL is `vault.example.com`, without a scheme
- **THEN** the provider ends with an error

#### Scenario: Plain HTTP

- **WHEN** the URL starts with `http://` and `--allow-http` is not given
- **THEN** the provider ends with an error that names plain HTTP

#### Scenario: Plain HTTP allowed

- **WHEN** the URL starts with `http://` and `--allow-http` is given
- **THEN** the URL is accepted

### Requirement: Credential files

The provider SHALL read the service account's credentials from the files `client-id`, `client-secret` and
`master-password` in the credentials directory. A line ending at the end of a file SHALL be ignored.
Other spaces SHALL be kept in the master password, and trimmed around the API key's id and secret. Only a
user's personal API key SHALL be accepted.

#### Scenario: Line endings and spaces

- **GIVEN** files that end in a line ending, and a master password that begins and ends with spaces
- **WHEN** they are read
- **THEN** the line endings are dropped, the master password keeps its spaces, and the API key's id has
  none around it

#### Scenario: File missing

- **GIVEN** a credentials directory without `client-secret`
- **WHEN** the provider is started
- **THEN** it ends with an error that names the missing file

#### Scenario: Organization API key

- **GIVEN** a `client-id` that starts with `organization.`
- **WHEN** the provider is started
- **THEN** it ends with an error that asks for a personal API key

### Requirement: TLS

The provider SHALL connect to an `https://` Vaultwarden only when its certificate is signed by a CA that
the system trusts or that is in `--ca-file`, and SHALL NOT follow redirects. With `--tls-cert-file` and
`--tls-key-file` it SHALL serve the secret API over TLS only.

#### Scenario: Own CA

- **GIVEN** a server whose certificate is signed by a private CA
- **WHEN** the provider connects with that CA in `--ca-file`
- **THEN** the connection is accepted

#### Scenario: Unknown CA

- **GIVEN** a server whose certificate is signed by a private CA
- **WHEN** the provider connects without `--ca-file`
- **THEN** the connection is refused

#### Scenario: Redirect

- **WHEN** Vaultwarden's address answers with a redirect to another host
- **THEN** the provider does not follow it, and the other host does not receive the access token

#### Scenario: Secret API over TLS

- **GIVEN** a certificate and its key
- **WHEN** the provider is started with both, and the secret API is called over HTTPS and over plain HTTP
- **THEN** HTTPS is answered, and the plain request is refused

#### Scenario: Certificate without key

- **WHEN** only one of `--tls-cert-file` and `--tls-key-file` is given
- **THEN** the provider ends with an error that says to set both

### Requirement: Startup mistakes and a clean stop

The provider SHALL end with an error that names the cause, instead of starting, on an unknown flag, a
`--max-kdf-memory` or `--max-response-size` below 1, an unknown log level, an invalid policy, or a CA
file without a certificate. On SIGTERM it SHALL stop without an error.

#### Scenario: Unknown flag

- **WHEN** the provider is started with a flag that it does not know
- **THEN** it ends with an error

#### Scenario: Limit below 1

- **WHEN** `--max-kdf-memory` or `--max-response-size` is 0
- **THEN** the provider ends with an error that names the flag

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

### Requirement: The hash-token command

`eso-vaultwarden-provider hash-token` SHALL read a token from standard input and print the `tokenHash`
value for the policy file, ignoring white space around the token. It SHALL refuse a token of fewer than
32 characters.

#### Scenario: Hash printed

- **WHEN** a token of 32 characters and a newline are piped into `hash-token`
- **THEN** it prints the `tokenHash` of the token without the newline, and succeeds

#### Scenario: Token too short

- **WHEN** a token of fewer than 32 characters is piped into `hash-token`
- **THEN** it fails, prints nothing to standard output, and the error suggests how to generate a token
