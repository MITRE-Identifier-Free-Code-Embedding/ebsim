<!-- diataxis: how-to -->

# Check BUSTA embedding compatibility in LM Studio

In the tested ARM64 macOS guest, LM Studio 0.3.32 Build 2 with `llama.cpp-mac-arm64-apple-metal-advsimd@1.58.0` imported the [verified v2 Q8_0 GGUF](README.md#v2-q8_0-gguf) as an LLM and refused requests to its embeddings endpoint. The steps below reproduce that result. [LM Studio 0.3.32 release notes](https://lmstudio.ai/changelog/lmstudio/lmstudio-v0.3.32)

## 1. Import, load and start

Run the commands in a Bash 3.2 or newer shell in the guest. Check the version with `bash --version`. Verify the signed app, install it in the guest's `/Applications` directory, and start it there. Record the GGUF runtime selected by `lms runtime ls`. If `lms` is outside the shell's path, use `~/.lmstudio/bin/lms`. [LM Studio CLI](https://lmstudio.ai/docs/cli)

```bash
case ${BASH_VERSION:-} in
  ''|[012].*|3.[01]|3.[01].*)
    printf '%s\n' 'Bash 3.2 or newer is required.' >&2
    exit 2
    ;;
esac
GGUF='/absolute/guest/path/to/BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf'
lms import "$GGUF" --copy --user-repo local/ebsim
lms ls
```

Wait for the file to appear in `lms ls` after import. Set `MODEL_KEY` to the key it lists for the Q8_0 file. The tested import appeared as `ebsim` under LLMs.

```sh
export MODEL=bsim-code-embed
export BASE=http://127.0.0.1:18083/v1
unset EBSIM_API_KEY
lms load "${MODEL_KEY:?Set the imported model key}" --context-length 32768 --identifier "$MODEL"
lms ps
lms server start --bind 127.0.0.1 --port 18083
lms server status
```

In the Developer view, check the exact model, its domain, and the loopback URL. Confirm the context of 32768 in `lms ps`. This recipe uses a keyless VM session.

## 2. Check discovery and embeddings

```sh
curl --disable --noproxy 127.0.0.1 --fail --silent --show-error "$BASE/models" |
  jq -e --arg model "$MODEL" 'any(.data[]; .id == $model)'
```

From the repository root, create the acceptance scratch and run the smoke check against the same URL and ID. The expected failure on the tested build leaves this shell available for cleanup.

```bash
VERIFY="$PWD/docs/deploy/acceptance.sh"
umask 077
if TEMP_ROOT=$(cd -- "${TMPDIR:-/tmp}" && pwd -P) &&
   SCRATCH=$(mktemp -d "${TEMP_ROOT%/}/ebsim-acceptance.XXXXXXXXXX") &&
   [[ "$SCRATCH" = /* ]] &&
   SCRATCH=$(cd -- "$SCRATCH" && pwd -P) &&
   [[ "${SCRATCH%/*}" = "${TEMP_ROOT%/}" &&
      "${SCRATCH##*/}" =~ ^ebsim-acceptance\.[a-zA-Z0-9]{10}$ &&
      "$SCRATCH" != "$(pwd -P)" && -O "$SCRATCH" &&
      "$(find "$SCRATCH" -prune -perm 0700 -print)" = "$SCRATCH" ]]; then
  export SCRATCH
  if bash "$VERIFY" smoke; then
    printf '%s\n' 'Continue with fingerprint and input boundary checks.'
  else
    printf '%s\n' 'Smoke check failed. Stop the server and unload the model.'
  fi
else
  unset SCRATCH
  printf '%s\n' 'Could not allocate private acceptance scratch. Stop the server and unload the model.' >&2
fi
```

Require a successful short embedding before proceeding, since discovery also lists models in the `llm` domain. If the smoke check passes on a different build, use the [shared acceptance procedure](README.md#verify-a-deployment) to verify the published fingerprint and the input boundary before using the deployment with EBSim.

After testing, stop the service with `lms server stop`, unload the model with `lms unload "$MODEL"`, and remove the imported copy from the guest's model directory. If scratch allocation succeeded, remove it with `bash "$VERIFY" cleanup`.

[Deployment recipes](README.md)

## Verification

Incompatible in the tested configuration on 2026-12-03. LM Studio 0.3.32 Build 2 ran in an 8 GiB ARM64 macOS 26.6.2 guest with `llama.cpp-mac-arm64-apple-metal-advsimd@1.58.0`. The verified `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf` loaded at context 32768 and discovery listed `bsim-code-embed` on loopback.

The Developer view showed the model in the `llm` domain. The first short `/v1/embeddings` request returned HTTP 400 with “No models loaded.” Isolated Ghidra 12.2 reported the same failure at the `EMBEDDINGS` stage before a fingerprint verdict. Batch order, long-input token counts and EBSim cut counts were reviewed, not run because the short embedding failed. Other app and runtime builds remain unverified.
