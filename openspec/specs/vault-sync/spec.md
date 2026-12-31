# vault-sync Specification

## Purpose

How the provider keeps its copy of the service account's vault: when it asks Vaultwarden, how long it
serves a copy that it cannot confirm, and what happens when Vaultwarden is down, refuses the credentials
or sends something unreadable. The copy is held in memory only.

## Requirements

### Requirement: The copy follows the vault

The provider SHALL ask Vaultwarden every `--sync-interval` whether the vault changed, and download it
when it did. It SHALL also download it when the last download is older than `--full-sync-interval`. An
answer of "no change" SHALL confirm the copy as current.

#### Scenario: Nothing changed

- **GIVEN** a copy of the vault
- **WHEN** Vaultwarden reports no change
- **THEN** the vault is not downloaded, and the copy counts as confirmed at that moment

#### Scenario: Something changed

- **GIVEN** a copy of the vault
- **WHEN** Vaultwarden reports a change
- **THEN** the vault is downloaded and replaces the copy

#### Scenario: Full download after the interval

- **GIVEN** a last download that is older than `--full-sync-interval`
- **WHEN** Vaultwarden reports no change
- **THEN** the vault is downloaded all the same

### Requirement: Vaultwarden down after a sync

When a check or a download fails, the provider SHALL keep its copy and go on serving the items in it,
until the copy went unconfirmed for longer than `--max-stale`; then it SHALL answer secret requests with
503. With `--max-stale 0` it SHALL serve the copy without a time limit.

#### Scenario: Copy kept

- **GIVEN** a copy of the vault
- **WHEN** a check for changes or a download fails
- **THEN** the copy stays as it was, and the failure does not count as a confirmation

#### Scenario: Item served while Vaultwarden is down

- **GIVEN** a copy that was confirmed less than `--max-stale` ago, and a Vaultwarden that does not answer
- **WHEN** an item in the copy is requested
- **THEN** it is served

#### Scenario: Down for too long

- **GIVEN** a copy that went unconfirmed for longer than `--max-stale`
- **WHEN** an item in the copy is requested
- **THEN** the answer is 503

#### Scenario: No time limit

- **GIVEN** `--max-stale 0` and a copy that went unconfirmed for weeks
- **WHEN** an item in the copy is requested
- **THEN** it is served

#### Scenario: Vaultwarden is back

- **GIVEN** a download that failed after the vault changed
- **WHEN** Vaultwarden answers again
- **THEN** the changed vault is downloaded at the next check

### Requirement: Start and restart without Vaultwarden

The provider SHALL start, also after a restart, when Vaultwarden cannot be reached. It SHALL answer
secret requests with 503 until its first download succeeds, and keep trying until then.

#### Scenario: Started while Vaultwarden is down

- **GIVEN** a Vaultwarden that cannot be reached
- **WHEN** the provider is started, for the first time or again, and an item is requested
- **THEN** the provider keeps running, and the answer is 503 with "the vault has not been synced yet"

#### Scenario: Vaultwarden comes up later

- **GIVEN** a provider whose first download failed because Vaultwarden was still starting
- **WHEN** Vaultwarden answers
- **THEN** the vault is downloaded without a restart, and the regular checks begin

### Requirement: Refused credentials

When Vaultwarden refuses the API key, or the account cannot be unlocked, for example because the master
password is wrong, before the first successful download, the provider SHALL end with an error that says
which. After a successful download it SHALL keep running and treat the refusal like any other failed
check. A sign-in that fails for another reason, such as rate limiting, SHALL be retried.

#### Scenario: Wrong master password at start

- **WHEN** the provider is started with a wrong master password
- **THEN** the program ends with an error that says "wrong master password" and does not repeat it

#### Scenario: API key refused at start

- **WHEN** the provider is started with an API key that Vaultwarden refuses
- **THEN** the program ends with an error that says that the sign-in was refused

#### Scenario: Refused after a network failure

- **GIVEN** a provider that has not downloaded the vault yet, because Vaultwarden could not be reached
- **WHEN** Vaultwarden answers and refuses the API key, or the master password does not fit
- **THEN** the program ends with an error

#### Scenario: Refused later

- **GIVEN** a provider that has downloaded the vault
- **WHEN** Vaultwarden starts to refuse the API key
- **THEN** the provider keeps running with its copy

#### Scenario: Sign-in rate limited

- **WHEN** Vaultwarden answers a sign-in with 429
- **THEN** it counts as a failure to retry, not as refused credentials

### Requirement: Expired or revoked session

The provider SHALL sign in again by itself when its session with Vaultwarden has expired or was revoked.
When Vaultwarden refuses the new session as well, the check SHALL fail without further attempts.

#### Scenario: Session revoked

- **GIVEN** a session that Vaultwarden no longer accepts
- **WHEN** the provider asks for changes
- **THEN** it signs in once more, and the check succeeds

#### Scenario: Session expired

- **GIVEN** a session whose lifetime is over
- **WHEN** the provider asks for changes
- **THEN** it signs in first, and the check succeeds

#### Scenario: New session refused as well

- **GIVEN** a Vaultwarden that accepts the sign-in and then refuses every request
- **WHEN** the provider asks for changes
- **THEN** it signs in again once, and the check fails

### Requirement: Items that cannot be decrypted are skipped

An item that cannot be decrypted, or an organization whose key the service account cannot use, SHALL NOT
make a download fail. The provider SHALL skip and count the affected items, name the ids of at most 20
of them in the log, and serve all others. What a caller is told about them is in `secret-api`.

#### Scenario: Some items are unreadable

- **GIVEN** a vault with one readable item and several that are damaged or use another key
- **WHEN** it is downloaded
- **THEN** the readable item is served, and the others are counted as undecryptable

#### Scenario: Ids in the log

- **GIVEN** a vault with an undecryptable item
- **WHEN** it is downloaded
- **THEN** the log names that item's id

#### Scenario: Locked organization

- **GIVEN** an organization in which the service account's membership is not confirmed yet
- **WHEN** the vault is downloaded
- **THEN** that organization counts as locked, its items are skipped, and items of other organizations
  are served

### Requirement: Answers it does not accept

The provider SHALL treat a download as failed when the answer is not a vault, or is larger than
`--max-response-size`. It SHALL refuse to unlock the account when Vaultwarden reports an Argon2id memory
setting above `--max-kdf-memory`.

#### Scenario: Not a vault

- **WHEN** the answer to a download has status 200 but no item list
- **THEN** the download fails, and is not read as an empty vault

#### Scenario: Empty vault

- **WHEN** the answer to a download is a vault with an empty item list
- **THEN** the download succeeds with no items

#### Scenario: Answer too large

- **WHEN** the answer to a download is larger than `--max-response-size`
- **THEN** the download fails with an error that gives the limit

#### Scenario: Too much memory asked for

- **GIVEN** an account whose Argon2id memory setting is above `--max-kdf-memory`
- **WHEN** the vault is downloaded
- **THEN** unlocking is refused with an error that gives the setting and names the flag

### Requirement: Reads only, and keeps its credentials to itself

The provider SHALL send only sign-in and read requests to Vaultwarden, and SHALL never send it the master
password. Its log lines about signing in and downloading, and the error it ends with when its credentials
are refused, SHALL NOT hold a value of an item, the API key secret, the access token, the master password
or a login in the Vaultwarden URL. That login SHALL be sent with the sign-in.

#### Scenario: Requests to Vaultwarden

- **WHEN** the provider signs in, downloads the vault, checks for changes and signs in again
- **THEN** Vaultwarden receives only sign-ins and GET requests, and none holds the master password

#### Scenario: Logs of a running provider

- **GIVEN** the log level `debug`
- **WHEN** the vault is downloaded with one undecryptable item, and the API key is refused later
- **THEN** the log holds no value of an item, API key secret, access token or master password

#### Scenario: Credentials refused at start

- **WHEN** the provider ends because the API key was refused or the master password is wrong
- **THEN** neither its log nor its error holds the API key secret or the master password

#### Scenario: Login in the Vaultwarden URL

- **GIVEN** a Vaultwarden URL with a login
- **WHEN** the provider signs in, and a later request fails
- **THEN** the sign-in carries the login as basic authentication, and the log holds the address and the
  cause of the failure but no part of the login

#### Scenario: Proxy that cannot be reached

- **GIVEN** a proxy from the environment whose login is not percent-encoded, so that its user name is taken
  as the host and the start of its password as the port
- **WHEN** a request fails because that proxy is not found, cannot be reached or ends the connection
- **THEN** the error gives the cause without the host, address or port of the proxy

#### Scenario: Connection that breaks while an answer is read

- **WHEN** the connection breaks after the start of an answer, at the sign-in or at a later request
- **THEN** the error gives the cause without a host, address or port
