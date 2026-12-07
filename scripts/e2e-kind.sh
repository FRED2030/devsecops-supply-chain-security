#!/usr/bin/env bash
# End-to-end admission test on kind:
#   1. an image from another registry is REJECTED
#   2. an UNSIGNED image from our registry is REJECTED
#   3. the SIGNED image (with SBOM attestation) is ADMITTED, pinned to its
#      verified digest, and serves traffic
#
# Usage: scripts/e2e-kind.sh <signed-tag> <unsigned-tag>
# Optional: GHCR_USER / GHCR_TOKEN when the GHCR package is private.
set -euo pipefail

SIGNED_TAG=${1:?signed tag, e.g. sha-<commit>}
UNSIGNED_TAG=${2:?unsigned tag, e.g. unsigned-<commit>}
CLUSTER=${CLUSTER:-secureship}
KYVERNO_CHART_VERSION=3.10.0
cd "$(dirname "$0")/.."

pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }

kind get clusters | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s
kubectl config use-context "kind-$CLUSTER" >/dev/null

echo "==> Kyverno"
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null
helm repo update kyverno >/dev/null
helm upgrade --install kyverno kyverno/kyverno --version "$KYVERNO_CHART_VERSION" \
  -n kyverno --create-namespace --wait --timeout 10m >/dev/null

echo "==> Namespace, registry credentials, policies"
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: secureship
  labels: { pod-security.kubernetes.io/enforce: restricted }
EOF
if [[ -n "${GHCR_TOKEN:-}" ]]; then
  for ns in kyverno secureship; do
    kubectl -n "$ns" create secret docker-registry ghcr-pull --docker-server=ghcr.io \
      --docker-username="${GHCR_USER:?}" --docker-password="$GHCR_TOKEN" \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  done
fi
# Helm's --wait returns when the pods are Ready, which can be a few seconds
# before Kyverno's own policy-validation webhook accepts connections. Retry
# until it answers, so the test does not depend on that race.
kubectl -n kyverno rollout status deployment/kyverno-admission-controller --timeout=300s >/dev/null
for attempt in $(seq 30); do
  if out=$(kubectl apply -f policies/workload-security.yaml -f policies/verify-image-signature.yaml 2>&1); then
    echo "$out"
    break
  fi
  [[ $attempt == 30 ]] && { echo "$out"; fail "Kyverno webhook never accepted the policies"; }
  sleep 5
done

# A hardened pod that satisfies every policy except, possibly, the image checks.
pod() {
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: { name: $1, namespace: secureship }
spec:
  imagePullSecrets: [{ name: ghcr-pull }]
  securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: app
      image: $2
      resources: { requests: { cpu: 10m, memory: 16Mi }, limits: { memory: 64Mi } }
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
EOF
}

# Wait until the webhooks are actually enforcing (policies compile asynchronously).
echo "==> Waiting for policies to enforce"
for _ in $(seq 60); do
  if ! pod probe docker.io/library/nginx:1.27 | kubectl apply --dry-run=server -f - >/dev/null 2>&1; then break; fi
  sleep 3
done

echo "==> Admission tests"
out=$(pod foreign docker.io/library/nginx:1.27 | kubectl apply --dry-run=server -f - 2>&1) \
  && fail "image from docker.io was admitted" \
  || { grep -q "ghcr.io/fred2030" <<<"$out" && pass "image from another registry rejected" || fail "unexpected error: $out"; }

out=$(pod unsigned "ghcr.io/fred2030/secureship:$UNSIGNED_TAG" | kubectl apply --dry-run=server -f - 2>&1) \
  && fail "UNSIGNED image was admitted" \
  || { grep -q "not signed by the SecureShip pipeline" <<<"$out" && pass "unsigned image rejected (signature check)" || fail "rejected for the wrong reason: $out"; }

sed "s|IMAGE_TAG|$SIGNED_TAG|" deploy/secureship.yaml | kubectl apply -f - >/dev/null \
  || fail "signed image was rejected"
kubectl -n secureship rollout status deployment/secureship --timeout=180s >/dev/null \
  || fail "signed deployment did not become ready"
image=$(kubectl -n secureship get pods -l app.kubernetes.io/name=secureship -o jsonpath='{.items[0].spec.containers[0].image}')
[[ "$image" == *@sha256:* ]] && pass "signed image admitted and pinned to digest: ${image##*/}" \
  || fail "image was not pinned to a digest: $image"

kubectl run curl -n default --rm -i --restart=Never --quiet --image=curlimages/curl:8.11.1 -- \
  -fsS http://secureship.secureship/version | grep -q '"version"' \
  && pass "signed workload serves traffic" || fail "service did not respond"

echo "All admission tests passed."
