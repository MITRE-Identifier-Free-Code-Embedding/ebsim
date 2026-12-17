<!-- diataxis: how-to -->

# Serve BUSTA embeddings with llama.cpp

Use the [b12651 release](https://github.com/ggml-org/llama.cpp/releases/tag/b12651) for Linux x64 CPU, an unused loopback port, and the [verified v2 Q8_0 GGUF](README.md#v2-q8_0-gguf). Set `EBSIM_API_KEY` from your secret store or an owner-only file with shell tracing disabled.

## 1. Verify and start the server

```sh
SERVER_ASSET=llama-b12651-bin-ubuntu-x64.tar.gz
SERVER_ARCHIVE="$ASSETS/$SERVER_ASSET"
if [ ! -f "$SERVER_ARCHIVE" ]; then
  curl --fail --silent --show-error --location "$EBSIM_RELEASE/$SERVER_ASSET" -o "$SERVER_ARCHIVE" || exit 1
fi
printf '%s  %s\n' 17b242259181d5b1b1f7719aba27929700a8b0dab39bfaef1b971a992b397b38 "$SERVER_ARCHIVE" \
  | shasum -a 256 -c - || exit 1
SERVER_DIR=$(mktemp -d "$ASSETS/llama.XXXXXX")
tar -xzf "$SERVER_ARCHIVE" -C "$SERVER_DIR" || exit 1
SERVER=$(find "$SERVER_DIR" -type f -name llama-server -print)
test -x "$SERVER" || exit 1
"$SERVER" --version
export MODEL=bsim-code-embed
PORT=18081
export BASE="http://127.0.0.1:$PORT/v1"
LLAMA_API_KEY="${EBSIM_API_KEY:?Load the server key}" "$SERVER" \
  --model "$GGUF" --alias "$MODEL" --host 127.0.0.1 --port "$PORT" \
  --embedding --pooling last -c 32768 -b 2048 -ub 2048 -fa on -np 1
```

Run the checks from another shell with the same variables. `-np 1` gives one slot the full context. Confirm 32768 in `/props` and measure the input boundary. Expect last-token pooling, unit vectors, and explicit rejection above the context. Confirm the pinned executable accepts a near-limit single input with the stated batch settings.

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "${BASE%/v1}/props" |
  jq -e '(.default_generation_settings.n_ctx // .n_ctx) == 32768'
```

## 2. Connect EBSim and verify

```sh
printf 'header = "Authorization: Bearer %s"\n' "$EBSIM_API_KEY" |
  curl --disable --config - --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

In **Configure Database**, select the external server, enter `$BASE` as the Server URL, and select the exact `$MODEL` ID. Use the client key from `EBSIM_API_KEY`. **Test server** should show `Identity: BUSTA-IFCE-Qwen3-0.6B`. Run the [shared acceptance procedure](README.md#verify-a-deployment) against this same URL and ID.

[Deployment recipes](README.md)

## Verification

Verified 2026-12-01 on an Ubuntu x86_64 host with NVIDIA H100 NVL GPUs (driver 580.173.02). Result: pass.

- Server: llama.cpp b12651 (build 12651, commit f5e6915c2), run natively, not in a container. The CUDA 12.8 archive and its cudart part ran on one GPU with the exact command above plus `LD_LIBRARY_PATH` for the part. Its archive digests match the v2 manifest. The CPU archive named in this page was verified with the F16 file only (same flags, fingerprint published, see the built-in engine Linux check); the Q8_0 plus CPU pairing was not run.
- Model: `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf`, SHA-256 `1d08042122c01565270106e9cbe364d2ff98d939c33a72dc0d02c354e35b4d7e`.
- Fingerprint: published. Headless `configure-db` matched all 16 probes (toolkit check: minimum cosine 0.999014 for this file on CUDA, threshold 0.995).
- Long input: `/props` reports 32768. Direct requests of 32765 and 32760 tokens (counts match the checkpoint tokenizer with its special token) were embedded in full and their vectors differ from each other and from a 15112-token prefix (squared distance 0.29 against 0 for a repeated input). A 33125-token request was rejected with HTTP 400 `exceed_context_size_error`. EBSim ingest of the 32765-token function made 0 cuts and the server processed 32765 tokens; the over-limit function made 1 cut and the server processed 32767 tokens.
- Key checks: wrong and missing bearer keys were rejected (HTTP 401 or 403, as the check requires) and no key appeared in the responses.
