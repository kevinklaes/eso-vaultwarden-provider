# Logs and errors never hold a secret from the settings

## Why

Logs are collected and read by more people than may read the secrets. The provider promises that its logs
hold none, but some messages repeat a setting that can hold a secret or point to one.

## What Changes

- A login in the Vaultwarden URL is left out of log lines, errors and the usage text. It is still sent
  with the sign-in.
- A Vaultwarden URL with an `@` after the host is refused: its login is not percent-encoded, and host and
  login cannot be told apart.
- An argument that cannot be read is refused by its number instead of its text.
- A token file, credentials file, certificate or key that cannot be read is named by its store, file name
  or flag, with the cause and without the configured value.
- The error for a proxy that cannot be reached no longer names its host, address or port: they can be a
  part of a login that is not percent-encoded.
- A policy error never repeats the value of `tokenHash` or `tokenFile`.
