# Sure 404s, and mistakes that are refused

## Why

External Secrets may delete a Kubernetes Secret on a 404, but the provider answered 404 for a property
without asking Vaultwarden, and for a wrong path. Other mistakes were ignored: a query that cannot be read,
an interval without a meaning, and a flag whose value was forgotten.

## What Changes

- A property that the item lacks is 404 only after a check with Vaultwarden, as for an item that is not
  found, and 503 when Vaultwarden cannot be asked.
- Every path but `/v1/secret` on the port of the secret API gets 400 instead of 404.
- A query that cannot be read gets 400 instead of losing its unreadable part.
- `--sync-interval` and `--full-sync-interval` must be more than 0, `--policy-reload-interval` and
  `--max-stale` 0 or more. The provider does not start with another value.
- A text flag whose value starts with `--` is refused, because its value was forgotten.
- The error for a connection that breaks while an answer is read holds no address or port.
