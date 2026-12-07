# SecureShip: a signed, verifiable software supply chain

[![supply-chain](https://github.com/FRED2030/devsecops-supply-chain-security/actions/workflows/supply-chain.yml/badge.svg)](https://github.com/FRED2030/devsecops-supply-chain-security/actions/workflows/supply-chain.yml)

The pipeline secures the path from a commit to a running pod. Every image it ships is **scanned**, has an **SBOM**, is **signed without any long-lived key** (Sigstore keyless) and carries **SLSA build provenance**. The Kubernetes cluster runs an image only if **this repository's pipeline signed it**, and it pins the pod to the exact digest that was verified.

The workload is a small Go API in a 16 MB distroless image. The point of the project is the pipeline and the admission controls around it.

## Verify it yourself (live)

Every push to `main` publishes a signed image. You don't have to trust this README: check it.

| | |
|---|---|
| **Image** | [ghcr.io/fred2030/secureship](https://github.com/FRED2030/devsecops-supply-chain-security/pkgs/container/secureship) (public) |
| **Build provenance** | [Attestations for this repository](https://github.com/FRED2030/devsecops-supply-chain-security/attestations) |
| **Pipeline runs** | [supply-chain workflow](https://github.com/FRED2030/devsecops-supply-chain-security/actions/workflows/supply-chain.yml): the `e2e` job shows signed in, unsigned out |

```bash
IMAGE=ghcr.io/fred2030/secureship:sha-0dd3413bcabefe3f2fbb5a350a380bef10f70139

# Signed by this repository's workflow on main, recorded in the public Rekor log
cosign verify "$IMAGE" \
  --certificate-identity https://github.com/FRED2030/devsecops-supply-chain-security/.github/workflows/supply-chain.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# SLSA build provenance (needs the GitHub CLI)
gh attestation verify "oci://$IMAGE" --repo FRED2030/devsecops-supply-chain-security

# The unsigned twin from the same commit fails: "no signatures found"
cosign verify ghcr.io/fred2030/secureship:unsigned-0dd3413bcabefe3f2fbb5a350a380bef10f70139 \
  --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*'

# Run it
docker run --rm -p 8080:8080 "$IMAGE" & sleep 2; curl -s localhost:8080/version
```

No cosign installed? Use the container: `docker run --rm ghcr.io/sigstore/cosign/cosign:v3.1.6 verify ...`.

## How it works

```mermaid
flowchart LR
    C[commit] --> S1[gitleaks<br/>secrets, full history]
    C --> S2[go test + govulncheck<br/>code and dependency CVEs]
    C --> S3[Checkov<br/>Dockerfile, K8s, workflows]
    C --> S4[kyverno test<br/>policy unit tests]
    S1 & S2 & S3 & S4 --> B[build image]
    B --> T[Trivy<br/>fail on fixable HIGH/CRITICAL]
    T --> SB[Syft SBOM<br/>SPDX]
    SB --> P[push to GHCR<br/>by digest]
    P --> SG[Cosign keyless sign<br/>+ SBOM attestation]
    SG --> PV[SLSA provenance<br/>attest-build-provenance]
    PV --> V[verify all three]
    V --> K[kind + Kyverno:<br/>signed in, unsigned out]
```

| Stage | Tool | Stops |
|---|---|---|
| Secrets | **gitleaks** over the whole git history | Leaked keys and tokens |
| Code | `go vet`, `go test -race`, **govulncheck** | Bugs, and known CVEs in code paths the app actually calls |
| Misconfiguration | **Checkov** (Dockerfile, Kubernetes, GitHub Actions) | Root containers, missing limits, unsafe workflow settings |
| Policy tests | **Kyverno CLI** (28 tests) | Policies that don't block what they should, or block what they shouldn't |
| Image vulnerabilities | **Trivy** | Fixable HIGH/CRITICAL CVEs in the image |
| Inventory | **Syft** SBOM (SPDX JSON) | Not knowing what is inside the image |
| Integrity | **Cosign** keyless signature + signed SBOM attestation | Tampered or substituted images |
| Provenance | **actions/attest-build-provenance** (SLSA) | Images built somewhere other than this workflow |
| Admission | **Kyverno** `ImageValidatingPolicy` + `ValidatingPolicy` | Anything above reaching the cluster anyway |

## Keyless signing

The pipeline stores **no private key**. GitHub Actions gets a short-lived OIDC token, Sigstore's Fulcio exchanges it for a 10-minute certificate, and the signature is recorded in the public **Rekor** transparency log. The signing identity is the workflow itself:

```
https://github.com/FRED2030/devsecops-supply-chain-security/.github/workflows/supply-chain.yml@refs/heads/main
```

Only that identity is trusted. An image signed by anyone else, including the same workflow on another branch or a fork, is rejected.

Verify any published image yourself:

```bash
IMAGE=ghcr.io/fred2030/secureship@sha256:<digest>
ID=https://github.com/FRED2030/devsecops-supply-chain-security/.github/workflows/supply-chain.yml@refs/heads/main
cosign verify             --certificate-identity "$ID" --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE"
cosign verify-attestation --type spdxjson --certificate-identity "$ID" --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE"
gh attestation verify "oci://$IMAGE" --repo FRED2030/devsecops-supply-chain-security
```

## Admission policies (Kyverno 1.20, CEL)

All policies apply to the `secureship` namespace. `autogen` also applies them to Deployments, so a bad manifest is rejected at `kubectl apply` instead of failing later.

| Policy | Rule |
|---|---|
| `verify-image-signature` | Signed by the pipeline identity above, **with** a signed SPDX SBOM attestation. The tag is rewritten to the verified digest (`mutateDigest`). |
| `restrict-image-registries` | Images only from `ghcr.io/fred2030/` |
| `disallow-latest-tag` | A fixed tag or digest; never `:latest` or no tag |
| `require-hardened-pods` | `runAsNonRoot`, no privilege escalation, read-only root filesystem, drop `ALL` capabilities |
| `require-resource-limits` | CPU and memory requests and a memory limit |

The policies use Kyverno's current CEL-based `ValidatingPolicy` / `ImageValidatingPolicy` API (`policies.kyverno.io/v1`). Kyverno 1.20 no longer runs the legacy `ClusterPolicy` type.

## The end-to-end proof

On every push to `main`, CI builds a kind cluster, installs Kyverno and runs [`scripts/e2e-kind.sh`](scripts/e2e-kind.sh):

1. An image from Docker Hub is **rejected**: wrong registry.
2. An **unsigned** image from our own registry is **rejected**: not signed by the pipeline.
3. The **signed** image is **admitted**, the pod is pinned to `@sha256:…`, and it serves traffic.

## Hardening of the workload itself

- Distroless `static` base image: no shell, no package manager, 16 MB. Base images are **pinned by digest**.
- Runs as UID 65532 with a read-only root filesystem, all capabilities dropped and seccomp `RuntimeDefault`.
- A NetworkPolicy denies all egress and allows ingress only on 8080. The namespace enforces the **restricted** Pod Security Standard.
- HTTP server timeouts against slow-client attacks, graceful shutdown, and security headers (CSP, `nosniff`, `DENY` framing).
- The binary has its own `-healthcheck` mode, because distroless has no `curl`.
- Every third-party GitHub Action is **pinned to a commit SHA**, and each job gets only the permissions it needs.

## Run it locally

```bash
go test ./...                                             # unit tests
docker run --rm -v "$PWD:/w" -w /w ghcr.io/kyverno/kyverno-cli:v1.20.0 test policies/tests
docker build -t secureship:local . && docker run --rm -p 8080:8080 secureship:local
curl localhost:8080/api/quotes
```

The full admission test needs an image that the pipeline has signed:

```bash
./scripts/e2e-kind.sh sha-<commit> unsigned-<commit>     # creates a kind cluster with Kyverno
```

## Layout

```
cmd/secureship/                  Go API + tests
Dockerfile                       multi-stage, digest-pinned, distroless, non-root
policies/                        Kyverno ValidatingPolicy + ImageValidatingPolicy
policies/tests/                  kyverno test: good pod + one bad pod per rule
deploy/secureship.yaml           namespace, deployment, service, NetworkPolicy
scripts/e2e-kind.sh              admission e2e on kind
.github/workflows/supply-chain.yml
```
