# Security policy

## Reporting a vulnerability

Please do not report security problems in public issues.

Use GitHub's private reporting instead: on the repository's **Security** tab,
choose **Report a vulnerability**. Include what you found, how to reproduce it
and which version is affected.

You can expect an acknowledgement within a few days. Fixes are released as a
new version, and the report is credited unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes.

## Scope

The provider holds the credentials of a Vaultwarden account and a decrypted
copy of its vault. Reports of particular interest:

- reading an item outside the scope the policy grants,
- telling a denied item from a missing one,
- secret values or tokens in logs, metrics or error messages,
- mistakes in decryption or key handling,
- ways to make External Secrets delete or overwrite Secrets through the
  provider's answers.

What the provider protects, and what it deliberately does not, is described in
[docs/security.md](docs/security.md).
