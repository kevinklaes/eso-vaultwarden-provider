# Contributing

Thanks for your interest. Bug reports, questions and pull requests are welcome.

## Reporting a bug

Open an issue with:

- the provider version (`eso-vaultwarden-provider --version`, or the image tag),
- the Vaultwarden and External Secrets Operator versions,
- what you expected and what happened,
- the relevant log lines of the provider. Logs contain item names and ids but
  no secret values; remove names you consider sensitive.

**Security problems do not belong in public issues.** See
[SECURITY.md](SECURITY.md).

## Changing the code

Development and CI happen on the maintainer's own forge; GitHub holds a
read-only copy. Issues and pull requests on GitHub are welcome. A pull request
there gets the quick checks: formatting, vet, the unit tests and the
manifests. For a first pull request they wait until the maintainer allows
them. The tests with a real Vaultwarden don't run there, so please run the
commands below yourself; the maintainer runs everything before merging. An accepted pull request is merged on that forge, not with GitHub's
merge button: the change then arrives on GitHub with the next sync, and the
pull request is closed with a comment. See
[Where development happens](docs/development.md#where-development-happens).

[docs/development.md](docs/development.md) describes the layout, the tests
and the conventions. In short:

```sh
make lint test          # must pass
make manifests          # must pass, if you changed deploy/
make vaultwarden        # throwaway Vaultwarden in Docker
make integration        # must pass
```

A pull request should:

- do one thing, and say what and why;
- come with tests for changed behaviour;
- update the documentation and `CHANGELOG.md` if users can see the change;
- add no dependency without a strong reason;
- contain **no code copied from Vaultwarden or the Bitwarden clients**. Their
  licences (AGPL, GPL) would decide this project's licence for it. Work from the public protocol documentation and from what a
  test server sends.

## Licence

The project is licensed under the [Apache License, Version 2.0](LICENSE).
By submitting a contribution you agree that it is licensed under the same
terms (section 5 of the licence). There is no CLA.
