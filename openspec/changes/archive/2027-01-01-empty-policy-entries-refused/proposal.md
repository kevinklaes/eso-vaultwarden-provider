# Empty entries in the policy are refused

## Why

An entry with nothing after its dash was dropped without a word. When it was the only entry of `namespaces`,
for example after the name was commented out, the grant then applied to every namespace instead of none.

## What Changes

- An empty entry, which is null, an empty text or only spaces, is a mistake in every list of the policy:
  `namespaces`, `collections`, `organizations`, `grants` and `stores`. The error gives its line.
- The provider does not start with such a file. A running one keeps the previous policy and counts the failure.
- `"*"` and a grant without the key `namespaces` keep their meaning.
