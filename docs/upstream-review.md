# What the upstream review asked for

External Secrets has an open pull request that adds a Vaultwarden provider
inside the operator
([external-secrets#6197](https://github.com/external-secrets/external-secrets/pull/6197)),
and a follow-up that adds organization support and hardening
([#6353](https://github.com/external-secrets/external-secrets/pull/6353)).
Neither is merged. Their reviewers raised a number of concerns, and those
concerns apply to any Vaultwarden provider, so this page lists each one and
says how this project answers it: in code, in a test, in the documentation, or
not at all because it does not apply.

The comments were read from the pull request pages as they stood on
27 September 2026. Anything posted later is not reflected here.

## Concerns that apply

| # | Concern raised upstream | Where it is covered here |
| --- | --- | --- |
| 1 | **CI must pass first.** A maintainer asked the author to start by making CI green. | Every push runs lint, unit tests with the race detector, integration tests against four Vaultwarden releases and `latest` and an end-to-end test with a real External Secrets Operator ([development.md](development.md#tests)). A release is tagged from a green commit. |
| 2 | **Code that is roundabout, unintuitive or dangerous to use.** A maintainer found "extra loops and hoops" and asked for a simpler approach. | The read path is six small packages with one job each ([architecture.md](architecture.md#the-pieces)), three dependencies, no generated code and no linter suppressions except three for the SHA-1 that the protocol's RSA-OAEP requires. Behaviour that could surprise is refused instead of guessed: ambiguous names (409), unsure answers (503), malformed policy (start-up error). |
| 3 | **A secure note that holds JSON could not be read.** The provider tried to parse notes as JSON and failed on the reviewer's note. | `notes` is served as the text it is and never parsed, so no note can fail to load. External Secrets splits JSON itself, with `dataFrom.extract` or a template ([configuration.md](configuration.md#several-values-in-one-note)). Tested in `test/integration` (a JSON note comes back byte for byte) and in the end-to-end test (both ways of splitting it). |
| 4 | **Reading single fields of a login and plain notes.** The reviewer's test manifests covered `property` on login items and plain notes. | [Properties](configuration.md#properties) lists every property; unit, integration and end-to-end tests read usernames, passwords, custom fields, notes and whole items. |
| 5 | **CA bundle.** Listed as an open item; the original code skipped certificate verification. | Verification cannot be switched off. A private CA is added with `--ca-file` (the `private-ca` component) on top of the system's CAs, and tests check that a server signed by an unknown CA is refused. For the hop from External Secrets to the provider, the webhook store's own `caBundle` or `caProvider` applies ([security.md](security.md#traffic)). |
| 6 | **A provider document that explains usage.** | The [install guide](install-flux.md), [configuration reference](configuration.md), [troubleshooting](troubleshooting.md) and worked examples in [`deploy/examples`](../deploy/examples), which the end-to-end test applies unchanged. |
| 7 | **User experience.** Listed as an open item without detail. | Error messages say what to change: the policy loader names the store and the problem, the API's error texts are listed with their fixes in [troubleshooting.md](troubleshooting.md), and a store URL that lost its namespace is answered with a 400 that says so. |
| 8 | **Organization scope.** The follow-up adds stores limited to the personal vault or to one organization. | The policy grants, per store, the personal vault and any number of organizations, each down to single collections, optionally per Kubernetes namespace ([configuration.md](configuration.md#policy-file)). Organizations are named by id only, never by name, because a name can be changed by any manager. Ids are checked for their form when the policy is loaded, which is the follow-up review's request for format validation on the organization id. |
| 9 | **The account's private key is encrypted with the user key, not with the stretched master key.** Reported as a bug in the original code. | The key chain here is master key, stretched key, user key, private key, organization keys ([architecture.md](architecture.md#signing-in-and-decrypting)). It is checked against independently generated test vectors and against real Vaultwarden servers, where the wrong chain cannot decrypt anything. |
| 10 | **Argon2id.** Not wired up in the original code. | Supported and tested against real servers with an Argon2id account, next to PBKDF2. The memory the server can ask for is capped ([security.md](security.md#what-the-provider-refuses-to-do)). |
| 11 | **One error for every decryption failure**, so that the answer does not tell a wrong MAC from wrong padding. | `bwcrypto.ErrDecrypt` is the only error for a failed MAC, bad padding or a failed RSA unwrap. The MAC is compared in constant time before anything is decrypted. Tested with tampered ciphertexts. |
| 12 | **AES-CBC flagged by a static analyser.** | AES-256-CBC is what the vault format uses, so it cannot be replaced. It is only accepted together with its HMAC (encrypt-then-MAC); the unauthenticated legacy formats are refused. |
| 13 | **Cached tokens and keys.** The original cached them for five minutes. | The access token is kept until shortly before it expires or until Vaultwarden rejects it. Keys are kept for the life of the process and derived again only when the server's encrypted keys change ([architecture.md](architecture.md#keeping-the-copy-fresh)). |
| 14 | **Deterministic handling of ambiguous names.** | An item is addressed by id or exact name. Several readable items with the same name give a 409 that asks for the id; the provider never picks one. |

## Concerns that are answered differently

**Zeroing key material.** The follow-up wipes keys when a token is
invalidated. This provider does not, and says so: it serves from a decrypted
copy held in memory, so the keys are needed for as long as the process runs,
and Go cannot reliably wipe a value the garbage collector may have copied.
The protection is the isolation of the pod instead: its own namespace, no
Kubernetes API token, a read-only root filesystem, nothing written to disk
([security.md](security.md#known-gaps)).

**Decrypted values as bytes.** The follow-up returns decrypted data as byte
slices rather than strings. Inside `bwcrypto` this project does the same; the
snapshot then holds strings, because the values leave the process as JSON
text a moment later.

## Concerns that do not apply

**The write path.** A maintainer called the write path error prone: a write
could silently replace an existing value, and asked for an explicit policy
for items that already exist. This provider is read-only; it sends nothing to
Vaultwarden but sign-in and read requests. If writing is ever added, that
comment is the requirement: never overwrite silently, and make the behaviour
for an existing item an explicit choice.

**How the pull requests were built.** The follow-up was declined as too large
and as building on another open pull request, and its author was asked to
split it up. This project is a separate repository, so there is nothing to
split or to rebase on.

**Fixes inside the operator's own code.** The remaining review items of the
follow-up were about its test set-up, a complexity suppression and an unused
import in the operator's tree. They have no counterpart here.

## One thing to know before proposing this upstream

The maintainers pointed the authors to External Secrets' policy on
contributions written with the help of language models and asked for less of
it. Much of this project was written with such help (the commit trailers say
so). That policy governs contributions to their repository, not a separate
project like this one, but anyone who wants to offer this code upstream
should read it first.
