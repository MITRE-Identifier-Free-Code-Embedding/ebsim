<!-- diataxis: how-to -->

# Add a BUSTA alias to LiteLLM

Use Docker on Linux and the loopback backend from the [llama.cpp recipe](llama-cpp.md), which checks the [v2 Q8_0 model digest](README.md#v2-q8_0-gguf). The model stays at the backend. Use separate credentials for the client and backend, loaded into `LITELLM_MASTER_KEY` and `LLAMA_UPSTREAM_KEY`. The [LiteLLM registry lists this build and image digest](https://github.com/berriai/litellm/pkgs/container/litellm/646451387?tag=v1.80.15-stable).

## 1. Set the alias and run the proxy

```sh
umask 077
PROXY=$(mktemp -d)
PROXY=$(cd "$PROXY" && pwd -P)
export MODEL=busta-code
export BASE=http://127.0.0.1:18086/v1
export LITELLM_MASTER_KEY="${LITELLM_MASTER_KEY:?Load the proxy key}"
export LLAMA_UPSTREAM_KEY="${LLAMA_UPSTREAM_KEY:?Load the llama.cpp key}"
export EBSIM_API_KEY="$LITELLM_MASTER_KEY"
IMAGE=ghcr.io/berriai/litellm:v1.80.15-stable@sha256:6cd1dcb054e13c3cea0508ba20e3eac47773f87f31292ca0b2fe29626f0d084f
cat > "$PROXY/config.yaml" <<'YAML'
model_list:
  - model_name: busta-code
    litellm_params:
      model: openai/bsim-code-embed
      api_base: http://127.0.0.1:18081/v1
      api_key: os.environ/LLAMA_UPSTREAM_KEY
      encoding_format: float
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
litellm_settings:
  set_verbose: false
YAML
docker run --rm --name ebsim-litellm --network host \
  --env LITELLM_MASTER_KEY --env LLAMA_UPSTREAM_KEY \
  --mount "type=bind,src=$PROXY/config.yaml,dst=/app/config.yaml,readonly" \
  "$IMAGE" --config /app/config.yaml --host 127.0.0.1 --port 18086
```

Linux host networking lets both services listen on loopback. Set a proxy master key in the format required by LiteLLM (`sk-` prefix). Use that key from EBSim and keep the upstream key at the proxy. The `encoding_format: float` line is required: without it LiteLLM forwards a null `encoding_format` and llama-server answers HTTP 400. Verified behavior of v1.80.15 with this config and no database:

- The alias returns the upstream's normalized last-token vectors, and a 32765-token direct request reaches the backend in full.
- A direct over-limit request is rejected with HTTP 400 and the upstream's context-size message.
- A missing key gets HTTP 401. A wrong key gets HTTP 400 (`No connected db.`), not 401, because LiteLLM looks up a non-master key in a database it does not have. Both are rejections. Run the shared check with `AUTH_DENIED_STATUS='400|401|403'` for this route.
- LiteLLM has no `/tokenize` route, so EBSim cannot count tokens through the alias and falls back to a character cut at 32765 bytes. A long function is therefore cut at about 32 KB (roughly 16000 tokens for source code), not at 32767 tokens. For full-length inputs, point EBSim at the llama.cpp backend directly.

For remote clients, terminate HTTPS before the loopback proxy. [OpenAI-compatible provider configuration](https://docs.litellm.ai/docs/providers/openai_compatible)

## 2. Connect EBSim and verify

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

[Deployment recipes](README.md)

## Verification

Fingerprint verified 2026-12-01 against the llama.cpp backend on the same host. EBSim cuts long inputs at 32765 bytes through this proxy.

- Proxy: LiteLLM 1.80.15 installed with pip into a virtual environment and run natively (the container image above was not run, no container runtime on the host). The backend was llama.cpp b12651 with `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf`, SHA-256 `1d08042122c01565270106e9cbe364d2ff98d939c33a72dc0d02c354e35b4d7e`.
- Config fix found: `encoding_format: float` was missing and caused HTTP 400 from the backend. It is now in the config.
- Fingerprint: published (headless `configure-db`, all 16 probes).
- Long input: direct requests of 32765 and 32760 tokens through the alias were embedded in full (usage reports the same counts), and the suffix check passed. A 33125-token request was rejected with HTTP 400. EBSim ingest through the proxy cut both the within-limit and the over-limit function once (the character fallback, because LiteLLM has no `/tokenize`): the backend received 16805 tokens for the 32765-token function.
- Key checks: missing key HTTP 401, wrong key HTTP 400 (no database), no key text in the responses.
