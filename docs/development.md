# Development

## Where development happens

Development and CI happen on the maintainer's own forge; GitHub holds a
read-only copy. Issues and pull requests on GitHub are welcome. GitHub runs
only the quick checks in `.github/workflows/github.yml`, so run
`make lint test`, `make manifests` and `make integration` yourself; the
maintainer runs the full CI before merging. Accepted pull requests are merged on
that forge and reach GitHub with the next sync. Never merge on GitHub: the
sync overwrites its `main`.

## Requirements

- Go 1.26 or newer
- Docker, for the container image and a local Vaultwarden
- `kubectl`, for `make manifests`
- For the end-to-end test: [kind](https://kind.sigs.k8s.io) and Helm

`make help` lists the common tasks:

```
  build          Build the binary into ./bin
  test           Run the unit tests with the race detector
  cover          Run the unit tests and print coverage per package
  fuzz           Fuzz the encrypted-string parser for 30 seconds
  lint           Check formatting and run go vet
  vaultwarden    Start a throwaway Vaultwarden for the integration tests (needs Docker)
  integration    Run the integration tests against VW_URL (see "make vaultwarden")
  e2e            Run the end-to-end test in the current kind cluster (see test/e2e/README.md)
  image          Build the container image
  specs          Check the specs in openspec/ (needs Node 22.20.0 or later)
  manifests      Render the example overlay, to check the manifests
```

## Layout

```
cmd/eso-vaultwarden-provider/   the binary: flags, wiring, shutdown
internal/bwcrypto/              Bitwarden encryption formats
internal/vault/                 Vaultwarden client, decryption, syncer
internal/policy/                policy file and access decisions
internal/server/                HTTP API, health, metrics endpoint
internal/metrics/               Prometheus text format
internal/vwtest/                test-only: seeds a throwaway Vaultwarden
test/integration/               tests against a real Vaultwarden
test/e2e/                       test with a real External Secrets Operator in kind
deploy/base/                    Kubernetes manifests (Kustomize base)
deploy/components/              optional Kustomize components
deploy/examples/                Flux, plain Kustomize and External Secrets examples
docs/                           documentation
```

[architecture.md](architecture.md) explains how the packages work together.

## Tests

There are three layers. The maintainer's CI runs all of them before a change
is merged.

### Unit tests

```sh
make test     # go test -race ./...
make cover
```

No network, no containers. Highlights:

- **`internal/bwcrypto`** is checked against test vectors in
  `testdata/vectors.json`. They were produced by an independent
  implementation, `testdata/gen_vectors.py`, using Python's `hashlib` and the
  `cryptography` package, so a mistake in the Go code cannot hide behind a
  matching mistake in its own tests. The vectors cover both key derivation
  functions, key stretching, the whole key chain from master password to
  organization key, and tampered ciphertexts. `FuzzParseEncString` fuzzes the
  parser for encrypted strings.
- **`internal/vault`** runs against an in-process fake of the Vaultwarden API
  that encrypts a vault the way real clients do: sign-in, token reuse and
  renewal, a rejected token, a locked organization, undecryptable items,
  "hide passwords", key rotation, oversized responses, an answer that is not
  a vault, an Argon2id memory setting above the limit, every item type. The
  syncer's tests cover a slow server, a caller that gives up and credentials
  that break before and after the first sync.
- **`internal/policy`** and **`internal/server`** are table tests over grants,
  scopes and every status code of the API.

### Integration tests

Run the real client and the real binary against a real Vaultwarden:

```sh
make vaultwarden      # throwaway Vaultwarden in Docker on port 8222
make integration
docker stop eso-vw-test
```

To test another server or version, start it yourself and set `VW_URL`. The
tests are behind the build tag `integration`.

> **Never point `VW_URL` at a Vaultwarden that holds real data.** The tests
> register accounts and create organizations and items with random names.

Each run registers fresh accounts, with PBKDF2 and with Argon2id, and builds
an organization with several collections: logins, notes and an SSH key, items
with and without their own key, two items sharing a name, a collection shared
with "hide passwords" (holding a password and a hidden custom field), a
collection the service account cannot see, a secure note whose text is JSON,
an item in the trash and a personal item. The tests then check that the provider serves
exactly what it should. `TestBinary` builds
the binary and drives it the way Kubernetes and External Secrets do: files for
credentials and policy, URL-escaped requests, metrics, a clean exit on
SIGTERM, and a search of the logs for anything secret.

Vaultwarden limits requests per address, and the tests register accounts and
sign in far more often than a person would. There are two limits: one for
sign-ins (ten in a burst by default) and, since Vaultwarden 1.37, one shared
by the endpoints that need no sign-in, such as registration. The throwaway
server is therefore started with

```
LOGIN_RATELIMIT_MAX_BURST=10000            LOGIN_RATELIMIT_SECONDS=1
UNAUTHENTICATED_RATELIMIT_MAX_BURST=10000  UNAUTHENTICATED_RATELIMIT_SECONDS=1
```

in the Makefile, in CI and in the end-to-end manifest. Older releases ignore
the second pair. Two things to know when changing them:

- Vaultwarden ignores a burst value above 65535 and falls back to the
  default, with only a line in its start-up log (`contains an invalid value
  for its type and is ignored`). The limit then looks relaxed and is not.
- Without the settings the tests do not fail every time. A fresh server
  absorbs one short run and fails on a longer or repeated one, with
  `429 Too many login requests` or `429 Too many requests`. The test client
  reports a 429 with a pointer to this section.

CI runs these against each Vaultwarden release in the README's compatibility
table and against `latest`, so a protocol change in a new release shows up as
a red build.

### End-to-end test

A real External Secrets Operator in a kind cluster reads a real Vaultwarden
through the provider and writes Kubernetes Secrets. It applies the documented
example stores unchanged, so the documentation cannot drift from what works.
See [`test/e2e/README.md`](../test/e2e/README.md).

## Specs

- [`openspec/specs/`](../openspec/specs/) says what the provider does today, one
  `<area>/spec.md` per area.
- A pull request that changes behaviour adds `openspec/changes/<name>/` (a
  proposal, the spec changes and a task list) and archives it with the pinned
  OpenSpec before merging. CI's `specs` job checks this.
- `make specs` runs the same check locally. It needs Node 22.20.0 or later and
  installs OpenSpec into `bin/`.
- CI, docs and dependency changes need no spec.

## Conventions

- `gofmt`, `go vet` clean (`make lint`).
- Every exported identifier has a doc comment. Package comments explain what
  the package is for.
- No secret value in a log line or an error message. Errors that reach the
  log are tested for this in `TestBinary`.
- New dependencies need a strong reason; see
  [architecture.md](architecture.md#design-decisions).
- A change in behaviour comes with a test and, if users can see it, with a
  line in `CHANGELOG.md` and the documentation.
- To offer this code to External Secrets itself, first read their policy on
  contributions written with the help of language models; see
  [upstream-review.md](upstream-review.md#one-thing-to-know-before-proposing-this-upstream).

## Protocol notes

Things learned about the Vaultwarden API that are not obvious:

- Sign-in with an API key is `POST /identity/connect/token` with
  `grant_type=client_credentials`, `scope=api` and device fields. The response
  includes the key derivation settings and the encrypted keys.
- `GET /api/accounts/revision-date` returns a timestamp that changes whenever
  anything the account can see changes. It is what makes polling cheap.
- Vaultwarden hides SSH-key items from clients that do not announce a client
  version of at least 2024.12.0 in the `Bitwarden-Client-Version` header. The
  provider sends a newer version.
- An organization's key is absent from the sync until the membership is
  confirmed.
- A collection shared with "hide passwords" still delivers the encrypted
  password; clients are expected to withhold it.

## Clean-room rule

Vaultwarden is licensed under the AGPL and the Bitwarden clients under the
GPL. This project contains no code from either, and contributions must not
copy from them. Work from the public protocol documentation and from what a
test server sends.

## Releasing

1. Update `CHANGELOG.md` and the image tag in
   `deploy/base/kustomization.yaml` and `deploy/examples/flux/source.yaml`.
   The new version needs its section in `CHANGELOG.md`, under the heading
   `## [X.Y.Z]` (a date after it is fine), before it is tagged: the release
   job in step 4 reads it.
2. Wait for CI on that commit to pass; it includes a build of the image for
   linux/amd64. Then tag the commit and push the tag to Forgejo (`origin`):
   `git tag v0.0.2 && git push origin v0.0.2`. Instead of pushing from a
   clone, you can create the tag on Forgejo under **Releases**, with target
   `main`. Tag each version once; it has no image until its tag is pushed.
   Wait for the *Publish image* run to turn green before announcing the
   version.
3. The *Publish image* workflow runs the unit tests and pushes the image to
   `<HARBOR_REGISTRY>/<HARBOR_PROJECT>/eso-vaultwarden-provider`, tagged
   `v0.0.2` and with the commit's sha, for linux/amd64 only.
   Then it copies the image by digest to
   `ghcr.io/kevinklaes/eso-vaultwarden-provider` with the same tags. Every
   push to `main` also gets a `:<commit sha>` image. The run's summary
   records both digests. While the secret `GHCR_TOKEN` is unset, the GHCR
   copy is skipped with a notice.
4. After *publish* succeeds on a tag, the *release* job of the same run
   creates the Forgejo release for the tag, or updates it if one exists (for
   example one made under **Releases** in step 2), so re-running it never
   makes a second release. Its body is the version's `CHANGELOG.md` section
   followed by the Harbor and GHCR image refs with the digest that was pushed,
   or a note that the GHCR copy was skipped. A tag whose version has no
   section in `CHANGELOG.md`, or an empty one, fails this job after the image
   is pushed. The job reads `CHANGELOG.md` at the tag, so the fix is a new
   patch version with its section. `make release-scripts` tests the job's
   scripts locally, and `sh hack/changelog-section.sh v0.0.2` prints what the
   body starts with.
5. After *release*, the *github-release* job of the same run creates the
   release for the tag on the GitHub copy
   (`github.com/kevinklaes/eso-vaultwarden-provider`), or updates it if one
   exists. It has the same notes and the GHCR refs, but not the Harbor refs,
   whose host is internal; it is marked latest only for the highest stable
   tag. It needs `GHCR_TOKEN` with the `repo` scope (`public_repo` once the
   GitHub repository is public); while the secret is unset the job is skipped
   with a notice. The tag's commit must already be on GitHub through the
   Forgejo push mirror: if GitHub answers 422, wait for the mirror and re-run
   the job. To mirror a tag released before this job existed (v0.0.2), run
   *Publish image* from `main` with the input `tag` set to that tag. It builds
   nothing: publish and release are skipped, the notes come from
   `CHANGELOG.md` at the tag, and the digest from the tag's Forgejo release.
   `make release-scripts` covers `hack/github-release.sh` and
   `hack/forgejo-release-digest.sh` too.
6. For a release published before the GHCR copy existed (v0.0.1) or while
   `GHCR_TOKEN` was unset, run the *Mirror release to GHCR* workflow from
   `main` with the `tag` and the Harbor `digest` from the release run's
   summary. It copies the Harbor image by digest, without rebuilding. A new
   GHCR package may start private: make it public once in the package
   settings and link it to the repository.

The manifests at a tag reference the image of the same version.
