# Tasks

## 1. Spec check

- [x] 1.1 `scripts/check-specs.sh` and `make specs`
- [x] 1.2 The `specs` job in CI

## 2. Specs

- [x] 2.1 `access-policy`
- [x] 2.2 `secret-api`
- [x] 2.3 `item-addressing`
- [x] 2.4 `item-properties`
- [x] 2.5 `vault-sync`
- [x] 2.6 `health-and-metrics`
- [x] 2.7 `configuration`

## 3. Tests

- [x] 3.1 Refusals: an organization or a namespace that is not granted, and error answers without secrets
- [x] 3.2 Id before name, and a missing property answered from the copy
- [x] 3.3 Policy errors that name the store or the line
- [x] 3.4 Identity items, and "hide passwords" on SSH keys and cards
- [x] 3.5 Requests to Vaultwarden and sync logs without secrets
- [x] 3.6 The whole program with Vaultwarden down, over TLS, stopped by SIGTERM, and refusing to start

## 4. Docs

- [x] 4.1 README "Specs" section and `make specs` in `docs/development.md`
- [x] 4.2 CHANGELOG bullet under Unreleased

## 5. Archive

- [x] 5.1 Archive the change with the pinned OpenSpec
