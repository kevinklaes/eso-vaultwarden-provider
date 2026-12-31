## MODIFIED Requirements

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
