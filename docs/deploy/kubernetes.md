<!-- diataxis: how-to -->

# Deploy BUSTA embeddings on Kubernetes

Use a disposable Docker environment with [kind v0.29.0](https://github.com/kubernetes-sigs/kind/releases/tag/v0.29.0), `kubectl` v1.33 and the [verified v2 Q8_0 GGUF](README.md#v2-q8_0-gguf). For this Kubernetes v1.33 cluster, `kubectl` v1.32 through v1.34 are within the supported skew. [Kubernetes version skew policy](https://kubernetes.io/releases/version-skew-policy/#kubectl)

The llama.cpp registry has no `server-b12651` image. This recipe uses the closest available CPU server image, b12648, pinned by digest. Pass the published fingerprint and long-input checks through the Service before use. [llama.cpp CPU server image definition](https://github.com/ggml-org/llama.cpp/blob/b12648/.devops/cpu.Dockerfile)

## 1. Create the kind cluster and stage the Secret

Run steps 1 and 2 in a dedicated Bash 3.2 or newer shell with Docker, kind, kubectl, OpenSSL, jq, and `shasum`. Check the version with `bash --version`. Export the context of your disposable Docker daemon, such as `export DOCKER_CONTEXT=desktop-linux` for local Docker Desktop. Set `GGUF` to the physical path of the verified model file. For the primary `extraMounts` route on Docker Desktop, stage it in a directory approved for file sharing. For restricted file sharing, use the node-copy route. [kind extra mounts](https://kind.sigs.k8s.io/docs/user/configuration/#extra-mounts)

The setup generates a fresh cluster name and one 64-character hex bearer token. It writes the key without a trailing newline to a mode-0600 file under the private run directory.

```bash
case ${BASH_VERSION:-} in
  ''|[012].*|3.[01]|3.[01].*)
    printf '%s\n' 'Bash 3.2 or newer is required.' >&2
    exit 2
    ;;
esac
set -euo pipefail
set +x
umask 077
: "${DOCKER_CONTEXT:?Export the context of the disposable Docker daemon}"
: "${GGUF:?Set the physical path to the verified GGUF}"
[[ "$GGUF" = /* && -f "$GGUF" ]] || exit 1
unset DOCKER_HOST
export DOCKER_CONTEXT KIND_EXPERIMENTAL_PROVIDER=docker
run_id=$(openssl rand -hex 8)
[[ "$run_id" =~ ^[a-f0-9]{16}$ ]] || exit 1
CLUSTER="ebsim-recipes-$run_id"
NODE="$CLUSTER-control-plane"
KUBE_WORK=$(mktemp -d "${TMPDIR:-/tmp}/ebsim-kind.XXXXXXXXXX")
KUBE_WORK=$(cd "$KUBE_WORK" && pwd -P)
export KUBECONFIG="$KUBE_WORK/kubeconfig"
KEY_FILE="$KUBE_WORK/api-key"
readonly CLUSTER NODE KUBE_WORK KUBECONFIG KEY_FILE DOCKER_CONTEXT KIND_EXPERIMENTAL_PROVIDER
create_started=no
NODE_ID=
cluster_nodes() {
  docker ps --all --quiet --no-trunc --filter "label=io.x-k8s.kind.cluster=$CLUSTER"
}
owned_node() {
  [[ "$1" =~ ^[a-f0-9]{64}$ &&
     ( -z "$NODE_ID" || "$1" = "$NODE_ID" ) &&
     "$(docker inspect -f '{{.Name}}' "$1")" = "/$NODE" ]]
}
cleanup() {
  local status=$? current
  if [[ "$create_started" = yes ]]; then
    if ! current=$(cluster_nodes) || { [[ -n "$current" ]] && ! owned_node "$current"; }; then
      printf 'Cleanup could not confirm node ownership. Run directory kept at %s\n' "$KUBE_WORK" >&2
      exit 1
    fi
    if [[ -n "$current" ]] && ! docker container rm --force --volumes "$current"; then
      printf 'Could not remove the owned node. Run directory kept at %s\n' "$KUBE_WORK" >&2
      exit 1
    fi
  fi
  rm -rf -- "$KUBE_WORK"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
kube() {
  kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" "$@"
}
key=$(openssl rand -hex 32)
[[ "$key" =~ ^[a-f0-9]{64}$ ]] || { printf '%s\n' 'Key generation failed' >&2; exit 1; }
printf '%s' "$key" > "$KEY_FILE"
unset key
printf 'Cluster %s on Docker context %s. Run directory %s\n' "$CLUSTER" "$DOCKER_CONTEXT" "$KUBE_WORK"
MODEL_FILE=BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf
MODEL_PATH="/ebsim-model/$MODEL_FILE"
IMAGE_REPO=ghcr.io/ggml-org/llama.cpp
IMAGE="$IMAGE_REPO:server-b12648@sha256:20db01dc9a92bff54a5b9fe4078caa52be6a0c1fa73859c6449e25b9cb67f998"
```

### Stage with a read-only host mount

Use a staging path without double quotes, backslashes, colons, or control characters. The path must work as both a YAML scalar and a Docker volume argument.

```sh
case "$GGUF" in
  *'"'*|*'\'*|*:*|*[[:cntrl:]]*)
    printf '%s\n' 'Choose a path without quotes, backslashes, colons, or control characters' >&2
    exit 1
    ;;
esac
cat > "$KUBE_WORK/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: "$GGUF"
        containerPath: "$MODEL_PATH"
        readOnly: true
YAML
```

### Stage with a copy into the kind node

For this route, create the cluster without an extra mount. Use this configuration in place of the primary one.

```sh
cat > "$KUBE_WORK/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
YAML
```

### Start the cluster

```sh
current=$(cluster_nodes)
[[ -z "$current" ]] || { printf '%s\n' 'Cluster name already in use' >&2; exit 1; }
create_started=yes
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --config "$KUBE_WORK/kind.yaml" \
  --image kindest/node:v1.33.1@sha256:050072256b9a903bd914c0b2866828150cb229cea0efe5892e2b644d5dd3b34f
current=$(cluster_nodes)
owned_node "$current" ||
  { printf '%s\n' 'Could not identify the single control-plane container' >&2; exit 1; }
NODE_ID=$current
readonly NODE_ID
```

For the node-copy route, put the model inside the node container and verify its size and SHA-256 there before applying the Deployment. Deleting the kind cluster removes the copy.

```sh
docker exec "$NODE_ID" mkdir -p /ebsim-model || exit 1
docker cp "$GGUF" "${NODE_ID}:$MODEL_PATH" || exit 1
test "$(docker exec "$NODE_ID" stat -c %s "$MODEL_PATH")" = 639150848 || exit 1
printf '%s  %s\n' 1d08042122c01565270106e9cbe364d2ff98d939c33a72dc0d02c354e35b4d7e "$MODEL_PATH" |
  docker exec -i "$NODE_ID" sha256sum -c - || exit 1
```

Create the namespace and Secret for either route. Read the entire staged file, reject NUL bytes or anything other than exactly 64 lowercase hex characters, and pipe the validated bytes to kubectl.

```sh
kube create namespace ebsim-deploy || exit 1
key=
if IFS= read -r -d '' key < "$KEY_FILE" || [[ ! "$key" =~ ^[a-f0-9]{64}$ ]]; then
  printf '%s\n' 'The staged key is missing or malformed' >&2
  exit 1
fi
printf '%s' "$key" | kube -n ebsim-deploy create secret generic ebsim-key --from-file=api-key=/dev/stdin || exit 1
unset key
```

### Preload the pinned CPU image on ARM64

Use this optional step when policy allows the Docker daemon to pull the image and the kind node cannot validate the registry certificate. It requires `tar` and Docker client and daemon API 1.48 or later for `docker image save --platform`. Check that the pinned registry index lists the ARM64 manifest and that the exported OCI archive contains that exact manifest before importing it. Register the normalized import name that containerd uses and the registry digest used by the Deployment. [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/) · [kind image archive loading](https://kind.sigs.k8s.io/docs/user/known-issues/#unable-to-kind-load-docker-images)

```sh
ARM64_DIGEST=sha256:5d5535b426435840a57d6d854956e88fc4b5d7d9fb3dbbadfc2e4bedb5908e3c
# BEGIN verify-arm64-registry
docker manifest inspect "$IMAGE" | jq -e --arg digest "$ARM64_DIGEST" \
  'any(.manifests[]; .digest == $digest and .platform.os == "linux" and .platform.architecture == "arm64")' >/dev/null
# END verify-arm64-registry
docker pull --platform linux/arm64 "$IMAGE"
archive="$KUBE_WORK/llama-arm64.tar"
docker image save --platform linux/arm64 --output "$archive" "$IMAGE"
# BEGIN verify-arm64-archive-index
tar -xOf "$archive" index.json | jq -e --arg digest "$ARM64_DIGEST" \
  '.manifests | length == 1 and .[0].digest == $digest' >/dev/null
# END verify-arm64-archive-index
# BEGIN verify-arm64-manifest-bytes
manifest_sha=${ARM64_DIGEST#sha256:}
actual_sha=$(tar -xOf "$archive" "blobs/sha256/$manifest_sha" | shasum -a 256)
[[ "${actual_sha%% *}" = "$manifest_sha" ]] || { printf '%s\n' 'Saved ARM64 manifest SHA-256 mismatch' >&2; exit 1; }
# END verify-arm64-manifest-bytes
kind load image-archive "$archive" --name "$CLUSTER"
IMPORTED=$(docker exec "$NODE_ID" ctr -n k8s.io images ls |
  awk -v digest="$ARM64_DIGEST" '$1 ~ /^import-/ && $3 == digest {print $1}')
test -n "$IMPORTED" || exit 1
docker exec "$NODE_ID" ctr -n k8s.io images tag "$IMPORTED" "docker.io/library/$IMPORTED" || exit 1
docker exec "$NODE_ID" ctr -n k8s.io images tag "$IMPORTED" "$IMAGE_REPO@$ARM64_DIGEST" || exit 1
IMAGE="$IMAGE_REPO:server-b12648@$ARM64_DIGEST"
```

## 2. Apply the Deployment and Service

```sh
cat > "$KUBE_WORK/embedding.yaml" <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ebsim
spec:
  replicas: 1
  selector:
    matchLabels: {app: ebsim}
  template:
    metadata:
      labels: {app: ebsim}
    spec:
      nodeSelector:
        kubernetes.io/hostname: "$NODE"
      containers:
        - name: llama-server
          image: $IMAGE
          imagePullPolicy: IfNotPresent
          args:
            - --model
            - /models/BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf
            - --alias
            - bsim-code-embed
            - --host
            - '0.0.0.0'
            - --port
            - '8080'
            - --embedding
            - --pooling
            - last
            - '-c'
            - '32768'
            - '-b'
            - '2048'
            - '-ub'
            - '2048'
            - '-fa'
            - 'on'
            - '-np'
            - '1'
          env:
            - name: LLAMA_API_KEY
              valueFrom:
                secretKeyRef:
                  name: ebsim-key
                  key: api-key
          ports:
            - name: http
              containerPort: 8080
          readinessProbe:
            httpGet:
              path: /health
              port: http
            periodSeconds: 5
          volumeMounts:
            - name: model
              mountPath: /models/BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf
              readOnly: true
      volumes:
        - name: model
          hostPath:
            path: /ebsim-model/BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf
            type: File
---
apiVersion: v1
kind: Service
metadata:
  name: ebsim
spec:
  type: ClusterIP
  selector: {app: ebsim}
  ports:
    - name: http
      port: 8080
      targetPort: http
YAML
kube -n ebsim-deploy apply -f "$KUBE_WORK/embedding.yaml" || exit 1
kube -n ebsim-deploy rollout status deployment/ebsim --timeout=5m || exit 1
kube -n ebsim-deploy get endpointslices -l kubernetes.io/service-name=ebsim
kube -n ebsim-deploy port-forward --address 127.0.0.1 service/ebsim 18088:8080
```

The readiness probe uses the server's public `/health` endpoint. Wait for this shell to show `Forwarding from 127.0.0.1:18088 -> 8080` before sending the key from the client shell. Keep the setup shell open during verification.

## 3. Connect EBSim and verify

Open a second Bash 3.2 or newer shell from the repository root. Set `KUBE_WORK` to the absolute run directory printed by the setup shell.

```sh
set +x
KUBE_WORK='/absolute/run/directory/from/setup'
EBSIM_API_KEY=$(cat "$KUBE_WORK/api-key") || exit 1
[[ "$EBSIM_API_KEY" =~ ^[a-f0-9]{64}$ ]] || exit 1
export EBSIM_API_KEY
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18088/v1
export EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS=1800
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --noproxy 127.0.0.1 --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

Keep the server context at 32768 for EBSim's 32767-token external-server input cap. A smaller server can reject an input before it reaches EBSim's cut threshold.

The exported timeout allows slow CPU requests to finish during the direct HTTP checks. The extension's headless requests still have a 300-second timeout. For KServe, carry over the model mount, pooling, and context settings and verify the published endpoint with the shared check.

## 4. Clean up the setup shell

After verification, press Ctrl+C in the original setup shell to stop its foreground port-forward. If the shell returns to a prompt, run `exit`. The exit trap uses the original Docker context, checks the exact cluster label and control-plane name chosen before creation, and removes the matching container by ID. If setup already recorded an ID, the trap requires the same ID. This also handles a partial create that leaves a single matching node before setup can record its ID. The trap then removes the private kubeconfig, key file, and run directory.

If the trap reports an ownership mismatch or a Docker error, it keeps the printed run directory for diagnosis. Check the exact Docker context, cluster name, and container ID before taking any further cleanup action.

[Deployment recipes](README.md)

## Verification

Verified 2026-12-03 on macOS ARM64 using Docker Desktop Engine 29.9.3, kind v0.29.0, the pinned Kubernetes v1.33.1 node image, and `kubectl` v1.33.1. The node-copy route used the verified `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf` and the pinned ARM64 CPU manifest above, which reported llama.cpp `b12648-44d50873b`.

- The Deployment rolled out and the EndpointSlice was ready. Through the loopback Service forward, discovery, normalized singleton and ordered batch embeddings passed. Missing and wrong bearer keys both returned HTTP 401.
- At context 32768, isolated Ghidra 12.2 reported a published fingerprint. Direct requests embedded 32765 and 32760 tokens in full and produced vectors distinct from each other and a 3001-token prefix. The 33125-token request returned HTTP 400 with `exceed_context_size_error`. The near-limit requests took 738 and 719 seconds.
- Full-context headless cut counts remain unverified. Both direct near-limit requests exceeded the extension's 300-second request timeout. In a separate diagnostic at context 16384, EBSim ingested 16376 tokens with zero cuts and preserved the input tail. The server rejected a 16565-token input because it was below EBSim's 32767-token cut threshold but above the server context.
- The `extraMounts` route was reviewed, not run on this Docker Desktop configuration because managed file sharing denied the bind mount. KServe, other architectures, and the Ghidra GUI were reviewed, not run in this check.
