<!-- diataxis: how-to -->

# Ollama is not compatible with the BUSTA embedding model

Ollama 0.13.0 is **not compatible** with EBSim. Its tokenizer splits runs of a repeated character differently, reducing the minimum probe cosine to 0.99350. Choose a verified setup from the [llama.cpp](llama-cpp.md) or [vLLM](vllm.md) recipe.

## Why it fails

EBSim accepts a server only when all 16 fingerprint probes reach cosine 0.995 against the published vectors. With the [verified v2 F16 GGUF](README.md#v2-f16-gguf) imported through a Modelfile, Ollama 0.13.0 matches 15 probes to four decimals and misses one:

| Server | Minimum probe cosine | Verdict |
| --- | --- | --- |
| llama.cpp b12651 (CPU, F16) | 1.00000 | published |
| Ollama 0.13.0 (CPU, F16) | 0.99350 | different |

Comparing the same probe text across both backends isolated the tokenizer difference.

- Pooling and normalization are not the cause. The GGUF carries `pooling_type 3` (last token), and 15 of the 16 probes come back with cosine 1.0000 against the reference, with unit-length vectors on both routes (`/v1/embeddings` and native `/api/embed`).
- The end token is handled the same way. The GGUF asks for no BOS and an appended EOS (`add_bos_token false`, `add_eos_token true`, id 151643). llama.cpp's count includes the EOS. Ollama's reported `prompt_eval_count` excludes it, matches llama.cpp's count without the EOS on 15 of 16 probes, and gives matching vectors, so it appends the EOS internally. Appending the literal `<|endoftext|>` text on top of that lowers all cosines (minimum 0.98862), so that is not a workaround.
- The single failing probe (the 13th) is ASCII and already NFC. Ollama tokenizes it to 123 tokens where llama.cpp gives 122. Counting every prefix of the text, the counts first differ at the 105th character, in the hexadecimal constant `0xffffffffffff` (twelve `f` in a row).
- Runs of one repeated letter are tokenized differently. For `f` repeated n times, llama.cpp gives 2 tokens for n = 9 to 12 and 14 to 16 and 5 tokens at n = 40, while Ollama gives 3 at n = 10, 6 at n = 16 and 10 at n = 40. The counts differ for 28 of the 40 lengths. The probe with the longest such run is the one that falls below the threshold.
- No documented setting changes it. Context 32768, `num_batch 2048` and `OLLAMA_FLASH_ATTENTION=1` all gave the same 0.99350 minimum on both routes. Ollama has no Modelfile parameter or environment variable for the tokenizer.

Long runs of one character appear in code as hex constants, padding, or repeated separators. When Ollama splits those runs differently, the resulting vectors can drift from the stored ones.

## Reproduce the check

Prepare the [verified v2 F16 GGUF](README.md#v2-f16-gguf) under `$ASSETS`. Start the native [Ollama 0.13.0 release](https://github.com/ollama/ollama/releases/tag/v0.13.0) on loopback.

```sh
export MODEL=bsim-code-embed:latest
export BASE=http://127.0.0.1:11434/v1
unset EBSIM_API_KEY
cat > "$ASSETS/Modelfile" <<MODELFILE
FROM "$ASSETS/BUSTA-IFCE-Qwen3-0.6B-F16.gguf"
PARAMETER num_ctx 32768
MODELFILE
ollama create "$MODEL" -f "$ASSETS/Modelfile" || exit 1
curl --disable --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

Run the [shared acceptance procedure](README.md#verify-a-deployment) against this URL and model ID. `configure-db` reports that the server is not BUSTA-IFCE-Qwen3-0.6B. Recheck the minimum cosine before using a different Ollama release.

[Deployment recipes](README.md)

## Verification

Not compatible as of 2026-12-01. The native Ollama 0.13.0 standalone build ran on Ubuntu x86_64 (CPU only, loopback). Docker policy on the test host blocked the `ollama/ollama` image.

- The CPU run used `BUSTA-IFCE-Qwen3-0.6B-F16.gguf` with SHA-256 `2aa1b528514d9bb8be445d9787001cb55f451daf4a4f652fa60c6c900d6c06fe` and llama.cpp b12651 on Ubuntu x64 as the reference. An earlier GPU run used `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf` and measured a minimum cosine of 0.99234.
- Fingerprint verdict was `different`. Ollama's tokenizer split repeated characters differently, giving a minimum cosine of 0.99350 on F16 against a threshold of 0.995.
- In the earlier GPU run the OpenAI route accepted 32764 tokens in full and truncated a 33124-token request with HTTP 200. The native `/api/embed` route with `truncate:false` rejected that request with HTTP 400. EBSim refused the fingerprint at configuration, so there are no ingest cut counts.
