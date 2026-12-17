<!-- diataxis: how-to -->

# Serve the BUSTA checkpoint with Text Embeddings Inference

Use Docker, the [verified v3 checkpoint](README.md#v3-safetensors-checkpoint) and [NGINX 1.28.3](https://nginx.org/en/CHANGES-1.28). Pin the TEI 1.10.0 image by tag and digest:

| Host | Image | Digest |
| --- | --- | --- |
| Linux arm64 or macOS Apple Silicon, CPU | `ghcr.io/huggingface/text-embeddings-inference:cpu-arm64-1.10` | `sha256:446c683eef5bbbdf1eb9899966b8e198921f671e92ee3fe3d7a5f6d770ea0a26` (index) |
| Linux x86_64, CPU | `ghcr.io/huggingface/text-embeddings-inference:cpu-1.10` | `sha256:f0a4bb206b9d4877746b5b9f638e138fe683eeb9787c14d541a12c993b562d86` (index, not run) |
| Linux NVIDIA Ampere (compute capability 8.0) | `ghcr.io/huggingface/text-embeddings-inference:1.10` | `sha256:347a25f9b347db5691c0b66ebba588dbb8778a91d4ff24824acd8fa18fa52120` (index, not run) |

Use the [verified safetensors archive](README.md#v3-safetensors-checkpoint) from the EBSim release.

The GPU command below is a candidate for full 32768-token input. It was reviewed without a GPU run. The CPU arm64 image verified the model's identity at a smaller batch size, where TEI silently truncated input. Pass the fingerprint and long-input checks on a GPU before using this recipe. [Verification](#verification)

## 1. Serve the checkpoint and publish discovery

TEI answers `/v1/embeddings` but has no `/v1/models` (404 on 1.10.0), and EBSim needs both. A small NGINX container on the same Docker network supplies discovery and forwards the embeddings route.

```sh
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18085/v1
export API_KEY="${EBSIM_API_KEY:?Load the client key}"
TEI_IMAGE=ghcr.io/huggingface/text-embeddings-inference:1.10@sha256:347a25f9b347db5691c0b66ebba588dbb8778a91d4ff24824acd8fa18fa52120
ALPINE_IMAGE=alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412
docker network create ebsim-net
docker run -d --rm --name ebsim-tei --gpus all --network ebsim-net --publish 127.0.0.1:18095:80 \
  --env API_KEY --env AUTO_TRUNCATE=false \
  --mount "type=bind,src=$MODEL_DIR,dst=/model,readonly" \
  "$TEI_IMAGE" \
  --model-id /model --served-model-name "$MODEL" --pooling last-token \
  --hostname 0.0.0.0 --port 80 --max-batch-tokens 32768 --max-client-batch-size 32
```

Keep `--max-batch-tokens` at 32768 with `AUTO_TRUNCATE=false`. The 32768-token CPU run was killed during warm-up in the 25 GB test container. A smaller CPU batch with `AUTO_TRUNCATE=true` served but silently cut longer inputs and returned HTTP 200. EBSim cannot detect that truncation. [Verification](#verification)

Docker Desktop with managed file sharing refuses a bind mount from a folder it has not been allowed to share. In that case load the checkpoint into a named volume and mount that instead:

```sh
docker volume create ebsim-model
tar -C "$MODEL_DIR" -cf - . | docker run -i --rm --volume ebsim-model:/m "$ALPINE_IMAGE" tar -xf - -C /m
# then use: --mount type=volume,src=ebsim-model,dst=/model,readonly
```

Start the discovery container. Keep the static alias identical to `--served-model-name`. The configuration travels in a volume for the same reason, so it works with or without file sharing.

```sh
umask 077
PROXY=$(mktemp -d)
PROXY=$(cd "$PROXY" && pwd -P)
cat > "$PROXY/nginx.conf" <<'NGINX'
pid /tmp/nginx.pid;
error_log stderr warn;
events {}
http {
    access_log off;
    server {
        listen 80;
        client_max_body_size 2m;
        location = /v1/models {
            default_type application/json;
            return 200 '{"object":"list","data":[{"id":"bsim-code-embed","object":"model","owned_by":"local"}]}';
        }
        location = /v1/embeddings {
            proxy_set_header Authorization $http_authorization;
            proxy_read_timeout 600s;
            proxy_pass http://ebsim-tei:80;
        }
        location / { return 404; }
    }
}
NGINX
NGINX_IMAGE=nginx:1.28.3@sha256:146adea4768b83c607d0bdfa4188464e3da6e0a3ad4475db1d1d8f64f27c29cc
docker volume create ebsim-tei-conf
tar -C "$PROXY" -cf - nginx.conf | docker run -i --rm --volume ebsim-tei-conf:/m "$ALPINE_IMAGE" tar -xf - -C /m
docker run --rm --network ebsim-net --mount type=volume,src=ebsim-tei-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -t || exit 1
docker run -d --rm --name ebsim-nginx --network ebsim-net --publish 127.0.0.1:18085:80 \
  --mount type=volume,src=ebsim-tei-conf,dst=/recipe,readonly \
  "$NGINX_IMAGE" nginx -c /recipe/nginx.conf -g 'daemon off;'
```

The discovery response is public on loopback and the embeddings route needs the bearer key (TEI answers 401 without it). Check `curl --fail --silent --show-error "$BASE/models"` without a key. The gateway forwards no `/tokenize` route, so EBSim cuts long inputs by bytes (32765 bytes on the first attempt). Verify normalized last-token vectors, the 32768 input boundary including special tokens, and explicit over-limit behavior. `--max-batch-tokens` is a batch budget, so establish the per-request limit with the boundary checks. When done, run `docker stop ebsim-nginx ebsim-tei`, then `docker network rm ebsim-net` and `docker volume rm ebsim-tei-conf` (and `ebsim-model` if you made it). [TEI CLI arguments](https://huggingface.co/docs/text-embeddings-inference/en/cli_arguments)

## 2. Connect EBSim and verify

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

[Deployment recipes](README.md)

## Verification

Identity verified 2026-12-01 on the TEI 1.10.0 arm64 CPU image with NGINX 1.28.3 on Docker Desktop 29.9.3 (macOS Apple Silicon, 10 CPUs, 25 GB Docker VM). The model was `BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz` from v3. Long inputs remain unverified and require a Linux GPU host.

- Discovery: TEI 1.10.0 returns 404 for `/v1/models`. The NGINX container supplied it; the shared smoke check passed through it (wrong and missing key both HTTP 401, normalized 1024-element vectors, batch order).
- Fingerprint: published. EBSim headless `configure-db` matched all 16 probes through the gateway (the identity check needed `-Dghidra.bsim.embedding.probeTimeoutSeconds=240` on this CPU build; the 30 s default timed out). The ingest of a small function stored one row.
- Memory: the recipe's `--max-batch-tokens 32768` was killed by the out-of-memory killer during warm-up (exit 137, `OOMKilled`) in the 25 GB VM, because the CPU backend's attention buffer grows with the square of the batch size. A value of 8192 started warming up but had not finished after 17 minutes and 15 GB, so it was stopped. With `AUTO_TRUNCATE=true` and 2048 it served.
- Long input at the 2048 limit that fit: a 3284-token function was answered with HTTP 200 and `prompt_tokens` 2048, and two bodies that differ only in the last tokens returned identical vectors (squared distance 0.000000, against 0.634 for two 1444-token bodies that differ), so the tail was silently dropped. EBSim ingest of the longer function reported 0 cuts, so it could not tell. This route is therefore unsafe for EBSim, and the 32768 boundary and over-limit rejection were not measured.
- The pinned TEI 1.10 GPU image was reviewed without a run. The [vLLM recipe](vllm.md) records a passing run with the same checkpoint on an NVIDIA host.
