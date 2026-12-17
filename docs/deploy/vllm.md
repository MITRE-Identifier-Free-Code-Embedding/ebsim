<!-- diataxis: how-to -->

# Serve the BUSTA checkpoint with vLLM

Use a Linux NVIDIA host and the [verified v3 checkpoint](README.md#v3-safetensors-checkpoint). The verified setup ran [vLLM 0.33.0](https://github.com/vllm-project/vllm/releases/tag/v0.33.0) natively. The container form is included for hosts with Docker, the NVIDIA Container Toolkit and a driver compatible with the image's CUDA 13.0 runtime. Pass the published fingerprint check on your deployment.

Use the [verified safetensors archive](README.md#v3-safetensors-checkpoint) from the EBSim release.

## 1. Serve the local checkpoint

### Native vLLM 0.33.0 (verified)

Install vLLM in a virtual environment using the [GPU installation guide](https://docs.vllm.ai/en/v0.33.0/getting_started/installation/gpu/). Pin the package to `vllm==0.33.0`.

```sh
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18084/v1
export VLLM_API_KEY="${EBSIM_API_KEY:?Load the client key}"
vllm serve "$MODEL_DIR" \
  --runner pooling --convert embed --max-model-len 32768 --served-model-name "$MODEL" \
  --host 127.0.0.1 --port 18084 --disable-log-requests --enforce-eager \
  --pooler-config '{"pooling_type":"LAST","use_activation":true}'
```

On the shared test GPU, the run also set `--gpu-memory-utilization 0.058` to fit the available memory.

### Docker (reviewed, not run)

```sh
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18084/v1
export VLLM_API_KEY="${EBSIM_API_KEY:?Load the client key}"
VLLM_IMAGE=vllm/vllm-openai:v0.33.0@sha256:d825baf9ce4b1b6bfc5ecc7b79880c7e6748c65a72d697ce3d47607aafa84c6e
docker run --rm --name ebsim-vllm --gpus all --ipc=host \
  --publish 127.0.0.1:18084:8080 --env VLLM_API_KEY \
  --mount "type=bind,src=$MODEL_DIR,dst=/model,readonly" \
  "$VLLM_IMAGE" /model \
  --runner pooling --convert embed --max-model-len 32768 --served-model-name "$MODEL" \
  --host 0.0.0.0 --port 8080 --disable-log-requests \
  --pooler-config '{"pooling_type":"LAST","use_activation":true}'
```

The official image invokes `vllm serve`. The pooling override requests a normalized last-token embedding. With v0.33.0 the checkpoint starts as `Qwen3Model`. Keep the archive unchanged and remote model code disabled. `/v1/models` reports `max_model_len` 32768. In the direct over-limit probe with `truncate_prompt_tokens: -1`, vLLM truncated the input and returned HTTP 200. During ingest, EBSim used vLLM's tokenizer and cut the over-limit function once before embedding it. [Pooling configuration](https://docs.vllm.ai/en/v0.33.0/models/pooling_models/)

## 2. Connect EBSim and verify

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

[Deployment recipes](README.md)

## Verification

Passed 2026-12-01 with native vLLM 0.33.0 on an Ubuntu x86_64 host with an NVIDIA H100 NVL GPU (driver 580.173.02).

- Server: vLLM 0.33.0 (torch 2.14.0) installed with pip into a virtual environment and run natively with `--gpu-memory-utilization 0.058`. The host had no container runtime, so the Docker form was not run.
- Checkpoint: `BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz`, SHA-256 `8b55fab200486630aee45124a3e89c9f61c4160cdc0c687e0c20b10612be4111`, verified before extraction. Resolved architecture `Qwen3Model`, no override needed.
- Fingerprint: published. Headless `configure-db` matched all 16 probes (minimum cosine 0.99985, threshold 0.995).
- The server reported `max_model_len` of 32768. Direct requests of 32765 and 32760 tokens reported those exact usage counts and gave distinct vectors. The server truncated a direct over-limit request and returned HTTP 200. EBSim made 0 cuts for the 32765-token function and 1 cut for the over-limit function. The report records cut counts for ingest and token usage for the direct requests.
- Key checks: wrong and missing bearer keys were rejected and no key text appeared in the responses.
