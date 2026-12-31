# End-to-end test

Runs the whole path with real components in a throwaway Kubernetes cluster:

```
Vaultwarden (pod)  ◄──  eso-vaultwarden-provider (pod)  ◄──  External Secrets Operator  ──►  Secrets
```

`run.sh`:

1. deploys a Vaultwarden with empty, volatile storage;
2. seeds it (`seed/`): a service account, an organization with the collections
   *payments* and *platform*, a login in each, a secure note that holds JSON
   and one personal item;
3. deploys the provider from `deploy/base` with a generated policy;
4. applies the documented example stores from
   `deploy/examples/external-secrets` **unchanged**, plus the ExternalSecrets in
   `externalsecrets.yaml`;
5. checks that the right Kubernetes Secrets appear with the right values, and
   that the wrong ones are refused:

| ExternalSecret | Store | Expectation |
| --- | --- | --- |
| `payments/db` | SecretStore | single values, including a custom field |
| `payments/db-whole` | SecretStore | whole item through `dataFrom.extract` |
| `payments/note-json` | SecretStore | a secure note that holds JSON becomes one key per JSON key (`dataFrom.extract` with `property: notes`) |
| `payments/note-template` | SecretStore | one value picked out of the same note by a template |
| `payments/out-of-scope` | SecretStore | refused: item is in another collection |
| `platform/api-key` | ClusterSecretStore | allowed for the namespace `platform` |
| `platform/personal` | ClusterSecretStore | personal item, allowed for `platform` |
| `payments/db-via-cluster-store` | ClusterSecretStore | allowed for `payments` |
| `payments/platform-item-from-payments` | ClusterSecretStore | refused for `payments` |
| `other/anything-from-other` | ClusterSecretStore | refused: namespace has no grant |

On failure it prints the state of the ExternalSecrets and the logs of the
provider and of External Secrets.

## Running it locally

Needs Docker, [kind](https://kind.sigs.k8s.io), Helm, kubectl, Go and
`openssl`.

```sh
kind create cluster --name e2e

docker build --build-arg VERSION=e2e -t eso-vaultwarden-provider:e2e .
kind load docker-image eso-vaultwarden-provider:e2e --name e2e

helm repo add external-secrets https://charts.external-secrets.io
helm install external-secrets external-secrets/external-secrets \
  --version 3.0.0 \
  --namespace external-secrets --create-namespace --wait

make e2e

kind delete cluster --name e2e
```

The script uses the current kubectl context and creates the namespaces
`vaultwarden`, `eso-vaultwarden-provider`, `payments`, `platform` and `other`.
**Run it only against a throwaway cluster.**

## In CI

The `e2e` job in `.github/workflows/ci.yml` runs once per major version of
External Secrets Operator (its matrix), each in its own cluster, created with
`kind-ci.yaml`. On the Docker runner the job and the kind node are sibling
containers in a dind sidecar, so the job can't reach the API server on its
own `127.0.0.1`. `kind-ci.yaml` publishes the API server on `0.0.0.0` at a
port that Docker picks, and the job points the kubeconfig at that port of
`$CI_SERVICE_HOST` (the dind gateway) with `tls-server-name: localhost`, which kind's certificate
covers. Don't use `kind-ci.yaml` locally: it exposes the API server on every
interface.
