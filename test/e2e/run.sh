#!/usr/bin/env bash
# End-to-end test: a real External Secrets Operator reads a real Vaultwarden
# through the provider and writes Kubernetes Secrets.
#
# Expects, in the current kubectl context (a throwaway cluster, e.g. kind):
#   * External Secrets Operator installed in the namespace "external-secrets",
#   * the image "eso-vaultwarden-provider:e2e" loaded into the cluster.
# See test/e2e/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
PROVIDER_NS=eso-vaultwarden-provider
PF_PID=""

cleanup() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

diagnostics() {
  echo "::group::diagnostics"
  kubectl get externalsecrets -A -o wide || true
  kubectl get secretstores,clustersecretstores -A -o wide || true
  kubectl -n "$PROVIDER_NS" get pods -o wide || true
  kubectl -n "$PROVIDER_NS" describe pods | tail -40 || true
  kubectl -n "$PROVIDER_NS" logs deploy/eso-vaultwarden-provider --tail=200 || true
  kubectl -n external-secrets logs deploy/external-secrets --tail=80 || true
  echo "::endgroup::"
}
fail() {
  echo "FAIL: $*" >&2
  diagnostics
  exit 1
}

step() { echo; echo "== $*"; }

# ---------------------------------------------------------------- Vaultwarden
step "Deploying a throwaway Vaultwarden"
kubectl apply -f "$ROOT/test/e2e/vaultwarden.yaml"
kubectl -n vaultwarden rollout status deploy/vaultwarden --timeout=240s

step "Seeding it with accounts, an organization and items"
# Built before the port-forward starts: on a slow machine this takes minutes,
# and an idle port-forward may be gone by then.
(cd "$ROOT" && go build -o "$WORK/seeder" ./test/e2e/seed)
alive=false
for _ in $(seq 1 60); do
  if [ -z "$PF_PID" ] || ! kill -0 "$PF_PID" 2>/dev/null; then
    kubectl -n vaultwarden port-forward svc/vaultwarden 18222:80 >"$WORK/port-forward.log" 2>&1 &
    PF_PID=$!
  fi
  if curl -fsS -m 2 http://127.0.0.1:18222/alive >/dev/null 2>&1; then
    alive=true
    break
  fi
  sleep 1
done
if [ "$alive" != true ]; then
  cat "$WORK/port-forward.log" >&2
  fail "Vaultwarden did not answer through the port-forward"
fi
"$WORK/seeder" -url http://127.0.0.1:18222 -out "$WORK/seed"
kill "$PF_PID" 2>/dev/null || true
PF_PID=""

ORG="$(cat "$WORK/seed/org-id")"
PAYMENTS="$(cat "$WORK/seed/payments-collection-id")"

# ------------------------------------------------------------------- Provider
step "Deploying the provider"
TOKEN_PAYMENTS="$(openssl rand -hex 32)"
TOKEN_CLUSTER="$(openssl rand -hex 32)"
token_hash() { printf 'sha256:%s' "$(printf %s "$1" | sha256sum | cut -d' ' -f1)"; }

cat > "$WORK/policy.yaml" <<POLICY
stores:
  # Used by the SecretStore in the namespace "payments".
  - name: payments
    tokenHash: "$(token_hash "$TOKEN_PAYMENTS")"
    grants:
      - organizations:
          - id: "$ORG"
            collections: ["$PAYMENTS"]
  # Used by the ClusterSecretStore; scoped by the ExternalSecret's namespace.
  - name: cluster
    tokenHash: "$(token_hash "$TOKEN_CLUSTER")"
    grants:
      - namespaces: ["platform"]
        personal: true
        organizations:
          - id: "$ORG"
            collections: ["*"]
      - namespaces: ["payments"]
        organizations:
          - id: "$ORG"
            collections: ["$PAYMENTS"]
POLICY

kubectl create namespace "$PROVIDER_NS" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$PROVIDER_NS" create configmap eso-vaultwarden-provider-policy \
  --from-file=policy.yaml="$WORK/policy.yaml" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$PROVIDER_NS" create secret generic eso-vaultwarden-provider-credentials \
  --from-file=client-id="$WORK/seed/client-id" \
  --from-file=client-secret="$WORK/seed/client-secret" \
  --from-file=master-password="$WORK/seed/master-password" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -k "$ROOT/test/e2e/overlay"
kubectl -n "$PROVIDER_NS" rollout status deploy/eso-vaultwarden-provider --timeout=180s \
  || fail "the provider did not become ready"

# ------------------------------------------------------------ External Secrets
step "Creating stores and ExternalSecrets"
for ns in payments platform other; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
done

webhook_token() { # namespace token
  kubectl -n "$1" create secret generic vaultwarden-provider-token \
    --from-literal=token="$2" --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$1" label --overwrite secret vaultwarden-provider-token external-secrets.io/type=webhook
}
webhook_token external-secrets "$TOKEN_CLUSTER"
webhook_token payments "$TOKEN_PAYMENTS"

# The stores are the documented examples, unchanged.
kubectl apply -f "$ROOT/deploy/examples/external-secrets/clustersecretstore.yaml"
kubectl apply -f "$ROOT/deploy/examples/external-secrets/secretstore.yaml"
kubectl apply -f "$ROOT/test/e2e/externalsecrets.yaml"

expect_ready() { # namespace name
  kubectl -n "$1" wait --for=condition=Ready "externalsecret/$2" --timeout=120s \
    || fail "ExternalSecret $1/$2 did not become ready"
}
expect_denied() { # namespace name
  kubectl -n "$1" wait --for=condition=Ready=false "externalsecret/$2" --timeout=120s \
    || fail "ExternalSecret $1/$2 should have been refused"
  if kubectl -n "$1" get secret "$2" >/dev/null 2>&1; then
    fail "a Secret was created for the refused ExternalSecret $1/$2"
  fi
}
expect_value() { # namespace secret key expected
  local got
  got="$(kubectl -n "$1" get secret "$2" -o "jsonpath={.data.$3}" | base64 -d)"
  [ "$got" = "$4" ] || fail "Secret $1/$2 key $3 is '$got', expected '$4'"
  echo "ok: $1/$2 $3"
}

step "SecretStore in one namespace: single values"
expect_ready payments db
expect_value payments db username payments
expect_value payments db password payments-db-password
expect_value payments db port 5432

step "SecretStore: a whole item with dataFrom.extract"
expect_ready payments db-whole
expect_value payments db-whole name payments-db
expect_value payments db-whole password payments-db-password
expect_value payments db-whole port 5432

step "SecretStore: a secure note that holds JSON"
expect_ready payments note-json
expect_value payments note-json API_URL https://pay.example
expect_value payments note-json API_KEY k-123
expect_ready payments note-template
expect_value payments note-template api-key k-123

step "SecretStore: an item outside its collection is refused"
expect_denied payments out-of-scope

step "ClusterSecretStore: access follows the ExternalSecret's namespace"
expect_ready platform api-key
expect_value platform api-key password platform-api-key-value
expect_ready platform personal
expect_value platform personal notes "from the personal vault"
expect_ready payments db-via-cluster-store
expect_value payments db-via-cluster-store password payments-db-password
expect_denied payments platform-item-from-payments
expect_denied other anything-from-other

echo
echo "PASS: end-to-end test"
