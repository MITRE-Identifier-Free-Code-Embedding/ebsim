<!-- diataxis: how-to -->

# Deploy an EBSim embedding server

| Platform | Artifact | Use this when | Verification |
| --- | --- | --- | --- |
| [Remote GPU kit](remote-gpu-kit/README.md) | v2 Q8_0 GGUF | Run on one remote NVIDIA GPU with native Linux or Compose | Verified 2026-12-03 with b12651 on a shared H100 NVL Linux host at context 2048 and a V100 Compose host at 32768. Both passed authenticated smoke and headless fingerprint checks. Ghidra GUI reviewed, not run. |
| [llama.cpp](llama-cpp.md) | v2 Q8_0 GGUF | Run a dedicated embedding server on Linux | Passed 2026-12-01 with native b12651 on CUDA |
| [Ollama](ollama.md) | v2 F16 GGUF | Check the compatibility findings | Not compatible as of 2026-12-01. Version 0.13.0 tokenizes repeated characters differently (minimum cosine 0.99350). |
| [LM Studio](lm-studio.md) | v2 Q8_0 GGUF | Check compatibility on macOS | Incompatible in the ARM64 test on 2026-12-03 with 0.3.32 Build 2 and the llama.cpp Metal runtime 1.58.0. The embeddings endpoint returned HTTP 400. |
| [vLLM](vllm.md) | v3 safetensors | Add a pooling model on an NVIDIA host | Passed 2026-12-01 with native vLLM 0.33.0 on NVIDIA |
| [TEI](tei.md) | v3 safetensors | Evaluate Text Embeddings Inference on a Linux GPU host | Identity verified 2026-12-01 on TEI 1.10.0 arm64 CPU. Long inputs unverified. The 32768-token batch ran out of memory and a smaller batch silently truncated. GPU verification pending. |
| [LiteLLM](litellm.md) | Backend's v2 Q8_0 GGUF | Give an existing server a gateway alias and a separate client key | Fingerprint verified 2026-12-01 with native LiteLLM 1.80.15. EBSim cuts long inputs at 32765 bytes. |
| [OpenAI-compatible gateway](openai-gateway.md) | Backend's v2 GGUF (F16 verified) | Forward the OpenAI and helper routes with NGINX | Docker Desktop passed 2026-12-01 with NGINX 1.28.3 and llama.cpp b12651 on macOS arm64. Linux Docker Engine was reviewed without a run. |
| [Kubernetes](kubernetes.md) | v2 Q8_0 GGUF | Run a Deployment and expose it through a Service | ARM64 kind node-copy route verified 2026-12-03 with b12648 CPU. Rollout, authentication, published fingerprint, and direct 32768-context checks passed. Full-context headless cuts remain unverified. |

## Get the model artifact

Download the public assets or stage a copy of the same bytes. The following commands assume a Bash shell and a fresh physical directory for the artifacts.

```sh
umask 077
ASSETS=$(mktemp -d)
ASSETS=$(cd "$ASSETS" && pwd -P)
GGUF_RELEASE=https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF/resolve/main
EBSIM_RELEASE=https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/releases/download/v1.4.0
```

### v2 Q8_0 GGUF

The Q8_0 file metadata below comes from the extension's pinned manifest. Download the model to `$ASSETS` or place a copy there.

```sh
GGUF_NAME=BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf
GGUF="$ASSETS/$GGUF_NAME"
if [ ! -f "$GGUF" ]; then
  curl --fail --silent --show-error --location "$GGUF_RELEASE/$GGUF_NAME" -o "$GGUF" || exit 1
fi
printf '%s  %s\n' 1d08042122c01565270106e9cbe364d2ff98d939c33a72dc0d02c354e35b4d7e "$GGUF" \
  | shasum -a 256 -c - || exit 1
```

### v2 F16 GGUF

For the F16 reproducer, download the F16 file or stage a copy in `$ASSETS`.

```sh
F16_NAME=BUSTA-IFCE-Qwen3-0.6B-F16.gguf
F16_GGUF="$ASSETS/$F16_NAME"
if [ ! -f "$F16_GGUF" ]; then
  curl --fail --silent --show-error --location "$GGUF_RELEASE/$F16_NAME" -o "$F16_GGUF" || exit 1
fi
printf '%s  %s\n' 2aa1b528514d9bb8be445d9787001cb55f451daf4a4f652fa60c6c900d6c06fe "$F16_GGUF" \
  | shasum -a 256 -c - || exit 1
```

### v3 safetensors checkpoint

Download the safetensors archive from the EBSim release or use an operator-staged copy of the same bytes. Verify the entire archive before listing or extracting it. Use the new directory as the read-only model mount.

```sh
CHECKPOINT="$ASSETS/BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz"
if [ ! -f "$CHECKPOINT" ]; then
  curl --fail --silent --show-error --location "$EBSIM_RELEASE/${CHECKPOINT##*/}" -o "$CHECKPOINT" || exit 1
fi
test "$(wc -c < "$CHECKPOINT" | tr -d '[:space:]')" = 950806828 || exit 1
printf '%s  %s\n' 8b55fab200486630aee45124a3e89c9f61c4160cdc0c687e0c20b10612be4111 "$CHECKPOINT" \
  | shasum -a 256 -c - || exit 1
CHECKPOINT_ROOT=$(mktemp -d "$ASSETS/checkpoint.XXXXXX")
tar -xzf "$CHECKPOINT" -C "$CHECKPOINT_ROOT" || exit 1
MODEL_DIR="$CHECKPOINT_ROOT/BUSTA-IFCE-Qwen3-0.6B"
test -f "$MODEL_DIR/model.safetensors" || exit 1
```

## Verify a deployment

Use Bash 3.2 or newer, `curl` with `--fail-with-body`, `jq`, `grep`, OpenSSL, and an isolated Ghidra installation with the extension and its shipped fingerprint. See the [headless isolation instructions](../HEADLESS.md#isolate-built-in-engine-tests-and-real-checks). Use a disposable VM or Ghidra installation that can load the extension from isolated settings. Keep shell tracing, request logging, and HTTP verbose output off.

From the repository root, prepare a fresh scratch directory. Run the recipe's `BASE` and `MODEL` exports. When the route requires authentication, export `EBSIM_API_KEY` from an owner-only file or secret store. For a keyless loopback route, unset it.

```sh
VERIFY="$PWD/docs/deploy/acceptance.sh"
umask 077
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/ebsim-acceptance.XXXXXXXXXX") || exit 1
SCRATCH=$(cd "$SCRATCH" && pwd -P)
export SCRATCH
bash "$VERIFY" smoke || exit 1
```

For a trusted remote HTTPS gateway, set `EBSIM_ALLOW_REMOTE_HTTPS=1` after confirming the
destination in `BASE`. Plain HTTP is allowed only on loopback. The HTTP checks bypass proxies
for loopback requests and use the configured proxy settings for approved remote HTTPS.
For Kubernetes, use the recipe's loopback port forward.

The HTTP checks allow 600 seconds per request. For a slower CPU deployment, run
`export EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS=1800` before the direct checks.
Use a positive integer for the timeout in seconds. Ghidra headless requests use the
extension's own timeout.

The smoke check rejects wrong and missing credentials on keyed embeddings routes before the valid request. It asserts the selected ID is in `/v1/models`, checks a finite 1024-element unit vector, and compares each result in a two-input batch with its singleton control to establish order. The default squared-distance tolerance is `0.000001`; adjust `BATCH_NOISE` only after measuring same-input numerical drift. If the platform intentionally exposes discovery without a key, check that route separately and record its policy. A platform that rejects a wrong key with another status (LiteLLM without a database answers 400) can be allowed for that check only, by setting `AUTH_DENIED_STATUS='400|401|403'`; record the status it returned.

### Verify the input boundary

1. Generate two C files with a common numbered prefix and different semantic tails, plus a third file over the limit. The example statement counts are starting points. Use the local verified checkpoint tokenizer to tune counts, accounting for each backend's special tokens. `payload.txt` reproduces the source scanner's normalized signature and body with one LF between them and no trailing LF. For this ASCII fixture the result already conforms to `trim-v1`. Verify both within-limit payloads have 32760 to 32767 tokens including special tokens and exceed the platform's previous context where it had a smaller default. Verify the over-limit payload exceeds 32768 tokens.

   ```sh
   bash "$VERIFY" fixture 3800 "$SCRATCH/within-a" a
   bash "$VERIFY" fixture 3800 "$SCRATCH/within-b" b
   bash "$VERIFY" fixture 4300 "$SCRATCH/over" a
   ```

   In a prepared environment with the checkpoint's tokenizer library (`tokenizers`), count directly from the verified local `tokenizer.json`. Use the output that matches the server's special-token handling. Where the backend adds a token outside this tokenizer's post-processor, include it in the expected count.

   ```sh
   uv run --offline --no-sync python - "$MODEL_DIR/tokenizer.json" "$SCRATCH/within-a/payload.txt" <<'PY'
   import sys
   from pathlib import Path
   from tokenizers import Tokenizer

   tokenizer = Tokenizer.from_file(sys.argv[1])
   tokenizer.no_truncation()
   tokenizer.no_padding()
   text = Path(sys.argv[2]).read_text(encoding="utf-8").strip()
   for special in (False, True):
       ids = tokenizer.encode(text, add_special_tokens=special).ids
       print(f"special={special}: {len(ids)}")
   PY
   ```

2. Form `$SCRATCH/prefix.txt` by taking a token-aligned prefix common to both within-limit payloads at the suspected cutoff. With no smaller default, deliberately choose a shorter prefix before the differing tails. Use the verified local tokenizer or the backend tokenizer with that backend's special-token policy. Confirm the prefix has the intended count when encoded again. Send both complete payloads and the prefix through the page's published URL.

   ```sh
   bash "$VERIFY" direct "$SCRATCH/within-a/payload.txt" "$SCRATCH/a.json" || exit 1
   bash "$VERIFY" direct "$SCRATCH/within-b/payload.txt" "$SCRATCH/b.json" || exit 1
   bash "$VERIFY" direct "$SCRATCH/prefix.txt" "$SCRATCH/prefix.json" || exit 1
   ```

3. Calibrate a squared-distance threshold `NOISE` above repeated same-input drift and below the separation of independently known full and truncated controls. Use verified full and prefix requests on the checkpoint or a server with measured per-request counts. Then assert both tails differ from each other and from the prefix. For both full responses, compare observed counts to independently measured counts. Set `PREVIOUS_CONTEXT=0` where no smaller default applies.

   ```sh
   bash "$VERIFY" assert 'separates_suffixes($noise)' -s --argjson noise "$NOISE" \
     "$SCRATCH/a.json" "$SCRATCH/b.json" "$SCRATCH/prefix.json" || exit 1
   for sample in a b; do
     jq -e '.usage.prompt_tokens | numbers' "$SCRATCH/$sample.json" > "$SCRATCH/$sample-count.json" || exit 1
     if [ "$sample" = a ]; then expected=$EXPECTED_A; else expected=$EXPECTED_B; fi
     bash "$VERIFY" assert 'near_limit($expected; $previous)' \
       --argjson expected "$expected" --argjson previous "$PREVIOUS_CONTEXT" \
       "$SCRATCH/$sample-count.json" || exit 1
   done
   ```

   If the API omits usage, put the trusted server-side count for each request in its `a-count.json` or `b-count.json` and run the same `near_limit` assertion. If neither count is available, use verified checkpoint responses for both complete inputs and the cut control. Format each reference as a singleton OpenAI response, with index `0`, under `$SCRATCH`. Compare each route vector to its own full reference and to the cut control.

   ```sh
   bash "$VERIFY" assert 'favors_full($noise)' -s --argjson noise "$NOISE" \
     "$SCRATCH/"{a,b,reference-a,reference-b,reference-prefix}.json || exit 1
   ```

4. For a route configured to reject direct over-limit requests, require HTTP 400, 413, or 422 with a context-limit diagnostic.

   ```sh
   bash "$VERIFY" reject_over "$SCRATCH/over/payload.txt" || exit 1
   ```

### Verify EBSim identity and ingest

Run `configure-db` and `ingest-source` in fresh databases with the advertised alias and without `--dimension`. Configure must report `published` for the shipped fingerprint. This means all 16 probes matched at cosine 0.995 or higher. Each ingest must report `published` and store one function.

Set up per-request backend evidence before ingest. When the backend lacks safe counts, put an owner-only loopback observer in front of the page endpoint and set `BASE` to the observer URL for the headless phase. It must forward discovery and embeddings, as well as any tokenizer and context routes supported by the original endpoint. Forward authorization, request bodies, status and response bodies unchanged. Keep authentication checks and the direct boundary proof on the original URL.

Choose `WITHIN_MODE=full` and `WITHIN_CUTS=0` when EBSim sends the full within-cap payload. Choose `WITHIN_MODE=byte-cut` and `WITHIN_CUTS=1` only for the documented client fallback when `/tokenize` is missing, refused, or unusable. The over-cap case requires one cut. A temporarily failed tokenizer takes a different path: EBSim sends the full input and cuts only after a recognized context rejection.

```sh
export GHIDRA_INSTALL_DIR=/absolute/path/to/isolated-ghidra
bash "$VERIFY" headless "$SCRATCH/within-a" "$WITHIN_CUTS" || exit 1
bash "$VERIFY" headless "$SCRATCH/over" 1 || exit 1
```

Identify the accepted ingest request for each synthetic function. Record only counts, a digest of the decoded JSON `input`, and whether the distinctive tail survived. For token-array input, hash the compact JSON array and count its IDs. Derive the expected array independently by reserving space for the special tokens and taking the leading plain tokens that fit in 32767 total tokens, with the original special tokens in place. For string input, hash the decoded UTF-8 string, and count its tokens using the backend's special-token policy. Check the exact ASCII prefix independently for the byte-cut fallback (32765 bytes on the first attempt).

Store observer evidence in private `transmitted.json` files with `actual_sha256`, `actual_bytes`, `sent_tokens`, and `tail_present`. Add the independently calculated `expected_sha256`, `expected_bytes`, and original `source_tokens`. For a token-array request `actual_bytes` and `expected_bytes` measure the compact array. Set `OVER_MODE` to `token-cut` or `byte-cut` to match the observed EBSim path.

```sh
bash "$VERIFY" assert 'transmitted("within"; $mode)' --arg mode "$WITHIN_MODE" \
  "$SCRATCH/within-a/transmitted.json" || exit 1
bash "$VERIFY" assert 'transmitted("over"; $mode)' --arg mode "$OVER_MODE" \
  "$SCRATCH/over/transmitted.json" || exit 1
```

For keyed routes, copy the retained diagnostics into `$SCRATCH/retained` and scan them with `bash "$VERIFY" scan`. Repeat with upstream secrets added to the owner-only `key-patterns` file if gateway and upstream keys differ. The script reports whether the scan found a key; it skips the scan only when the smoke check recorded a keyless run in the same scratch directory. Retain only sanitized version and digest metadata, model filename, fingerprint verdict, token and cut counts, and tail evidence. Keep vectors, probe bodies, keys, and raw request and response files out of retained reports.

Copy the sanitized evidence you want to keep out of scratch and stop the servers, proxies and
port forwards from this run. Remove the acceptance scratch directory with `bash "$VERIFY" cleanup`.
