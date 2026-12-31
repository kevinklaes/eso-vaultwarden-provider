# Baseline specs for eso-vaultwarden-provider

## Why

The provider has no specs. What it promises, above all what a store's token may not read, is spread over
the docs, the code and the tests, so a later change has no baseline to modify and nothing in CI checks
one. This change writes that baseline from what the provider does today.

## What Changes

- Seven areas describe the provider as seen from outside: `access-policy`, `secret-api`,
  `item-addressing`, `item-properties`, `vault-sync`, `health-and-metrics` and `configuration`.
- Tests are added for scenarios that had none, so that every scenario is proven by a named test.
- The specs are checked in CI by the `specs` job and locally by `make specs`.
- No behaviour changes. Where the docs and the code disagree, the specs describe the code.

## Impact

- The Kubernetes manifests, the examples, CI and the release scripts have no spec.
