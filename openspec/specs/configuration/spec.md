# configuration Specification

## Purpose

How the provider is set up: flags and environment variables, the service account's credential files, TLS
towards Vaultwarden and for its own API, and which mistakes keep it from starting. It also covers the
`hash-token` command. The policy file is in `access-policy`.

## Requirements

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
It SHALL accept an `http://` URL only together with `--allow-http`. The URL MAY hold a login, which SHALL
be percent-encoded; a URL with an `@` after the host SHALL be refused. No log line, error, error answer or
metric SHALL hold the user name or the password.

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

#### Scenario: Login in the URL

- **GIVEN** a URL with a user name and a password, or with a user name only
- **WHEN** the provider is started
- **THEN** the URL is accepted, and the log names Vaultwarden's scheme, host and port without the login

#### Scenario: Login that is not percent-encoded

- **WHEN** the login in the URL holds a `/`, `?` or `#` as it is
- **THEN** the provider ends with an error that says to percent-encode the login

#### Scenario: Refused URL is not repeated

- **WHEN** a URL with a login is refused, for whatever reason
- **THEN** the error names `--vaultwarden-url` and the cause, and holds no part of the login

### Requirement: Credential files

The provider SHALL read the service account's credentials from the files `client-id`, `client-secret` and
`master-password` in the credentials directory. A line ending at the end of a file SHALL be ignored.
Other spaces SHALL be kept in the master password, and trimmed around the API key's id and secret. Only a
user's personal API key SHALL be accepted. The error for a file that cannot be read SHALL give its name and
the cause, without the directory.

#### Scenario: Line endings and spaces

- **GIVEN** files that end in a line ending, and a master password that begins and ends with spaces
- **WHEN** they are read
- **THEN** the line endings are dropped, the master password keeps its spaces, and the API key's id has
  none around it

#### Scenario: File missing

- **GIVEN** a credentials directory without `client-secret`
- **WHEN** the provider is started
- **THEN** it ends with an error that names `client-secret` and the cause, without the directory

#### Scenario: Organization API key

- **GIVEN** a `client-id` that starts with `organization.`
- **WHEN** the provider is started
- **THEN** it ends with an error that asks for a personal API key

#### Scenario: Usage text without the credentials directory

- **GIVEN** `CREDENTIALS_DIR` in the environment
- **WHEN** the provider is started with `-h`
- **THEN** the usage text shows the built-in directory as the default, not the value of the variable

### Requirement: TLS

The provider SHALL connect to an `https://` Vaultwarden only when its certificate is signed by a CA that
the system trusts or that is in `--ca-file`, and SHALL NOT follow redirects. With `--tls-cert-file` and
`--tls-key-file` it SHALL serve the secret API over TLS only. When the certificate or the key cannot be
used, it SHALL stop with an error that names the flag and the cause, and neither the log nor the error
SHALL hold the configured path.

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

#### Scenario: Certificate or key that cannot be used

- **WHEN** the file of `--tls-cert-file` or `--tls-key-file` is missing, or the key file holds no key
- **THEN** the provider stops, and its log and its error name the flag, or both flags when the pair is
  refused, with the cause and without the path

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
