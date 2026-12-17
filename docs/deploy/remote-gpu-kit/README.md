<!-- diataxis: how-to -->

# Serve EBSim on one remote NVIDIA GPU

Use the matching BSimEmbedding extension zip on a Linux x86-64 host. The kit serves
`BUSTA-IFCE-Qwen3-0.6B` from the pinned Q8_0 GGUF. Both launch paths require CUDA offload and
use the three staged files without runtime downloads. Connect Ghidra through an SSH tunnel.

The kit runs llama-server at verbosity 4 to check CUDA offload. The server writes the API key's
last four characters to its native output pipe. The launcher discards that line so the key stays
out of CLI output and retained artifacts. Keep raw keyed native traces private.

## 1. Verify the extension and stage the artifacts

Download the extension zip from the EBSim release. Match its release or
pipeline to the source revision that built it. Get the recorded ZIP SHA-256 and the
`gradle/fingerprint-manifest.properties` file from that same source revision through the trusted
channel. Set the paths and checksum below before running the commands on the serving host.
Stage and launch in the same shell, using the service account for native use or an authorized
root shell for Compose. Keep the extension, GGUF, archives and key outside Git and the kit's
build context.

Use `unzip` or Python 3 to extract the verified ZIP. `python3 -m zipfile` does not preserve
Unix file modes. The commands in this guide invoke the host scripts through `sh`, and the image
build sets its entry point to mode `0755` regardless of the extracted file mode.

```sh
set +x
umask 077
ZIP=/absolute/path/to/verified-release-candidate.zip
ZIP_SHA256=replace_with_recorded_zip_sha256
PIN_FILE=/absolute/path/to/matching/source/gradle/fingerprint-manifest.properties

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/ebsim-remote.XXXXXXXXXX") || exit 1
STAGE=$(cd "$STAGE" && pwd -P) || exit 1
printf '%s  %s\n' "$ZIP_SHA256" "$ZIP" | sha256sum -c - >/dev/null || exit 1
if command -v unzip >/dev/null 2>&1; then
    unzip -q "$ZIP" -d "$STAGE" || exit 1
else
    python3 -m zipfile -e "$ZIP" "$STAGE" || exit 1
fi
export EBSIM_HOME="$STAGE/BSimEmbedding"
KIT="$EBSIM_HOME/docs/deploy/remote-gpu-kit"
MANIFEST="$EBSIM_HOME/data/fingerprint/manifest.json"
MANIFEST_SHA256=$(sed -n 's/^sha256=//p' "$PIN_FILE")
printf '%s  %s\n' "$MANIFEST_SHA256" "$MANIFEST" | sha256sum -c - >/dev/null || exit 1
```

Read the default model and the Linux x64 CUDA build from the verified manifest. The command
below writes the filename, size in bytes and SHA-256 for the model, server and runtime parts
in installation order.

```sh
jq -er '
  . as $manifest
  | (.files[] | select(.kind == "server" and .os == "linux" and .arch == "x64"
      and .variant == "cuda-12.8")) as $server
  | [$manifest.default_model_file, $server.name, $server.parts[]][] as $name
  | $manifest.files[] | select(.name == $name) | [.name, .size, .sha256] | @tsv
' "$MANIFEST" > "$STAGE/files.tsv" || exit 1
cat "$STAGE/files.tsv"
```

For v2 this lists, in order:

1. `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf`
2. `llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz`
3. `cudart-llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz`

Use copies of these exact files. Download the GGUF from Hugging Face and the two archives
from the GitHub release into a private incoming folder. [GGUF model files](https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF) · [EBSim v1.4.0 release](https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/releases/tag/v1.4.0)

Set `INCOMING` to the directory holding the three files. Verify each temporary copy before
publishing it under its pinned name. Leave the archives packed. Java verifies the staged files
again and extracts the server and runtime parts into the isolated cache.

```sh
INCOMING=/absolute/path/to/incoming
export EBSIM_ARTIFACT_DIR="$STAGE/artifacts" EBSIM_CACHE_DIR="$STAGE/cache"
mkdir "$EBSIM_ARTIFACT_DIR" "$EBSIM_CACHE_DIR" || exit 1
while IFS="$(printf '\t')" read -r name size sha256; do
    partial=$(mktemp "$EBSIM_ARTIFACT_DIR/.$name.XXXXXXXX") || exit 1
    if ! cp "$INCOMING/$name" "$partial" ||
        [ "$(wc -c < "$partial" | tr -d '[:space:]')" != "$size" ] ||
        ! printf '%s  %s\n' "$sha256" "$partial" | sha256sum -c - >/dev/null; then
        rm -f "$partial"
        printf 'Staged file failed verification: %s\n' "$name" >&2
        exit 1
    fi
    mv "$partial" "$EBSIM_ARTIFACT_DIR/$name" || exit 1
done < "$STAGE/files.tsv"
```

## 2. Select the GPU and make a key

Use a host driver compatible with the pinned CUDA 12.8 build and your GPU. On a shared host,
confirm the selected GPU has enough available memory and choose an unused host loopback port
before starting. Copy one full `GPU-` UUID from `nvidia-smi -L`. Generate a fresh key directly
into an owner-only file. Keep the module, artifacts, cache and key in separate paths, even when
using bind mounts. Keep the cache and its installed runtime owned by the service account and
free of group or other write access. Use a fresh private cache if it was previously shared.
Use native cache ancestors owned by root or the service account. A group- or world-writable
ancestor such as `/tmp` must be sticky, and root or the service account must also own the next
path entry.
Choose a native cache path without colons or semicolons, which Linux treats as library path
separators. Use paths without newlines for the module, Compose kit directory and Compose key
file. Transfer the key to the Ghidra operator through your approved secret channel.
The kit requires one bearer token of at least 16 characters. Use the hex key below to avoid
commas, whitespace and quoting characters that can affect the server's key parsing.

```sh
nvidia-smi -L
export EBSIM_GPU_UUID=GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
export EBSIM_KEY_FILE="$STAGE/api-key"
(umask 077; openssl rand -hex 32 > "$EBSIM_KEY_FILE") || exit 1
chmod 0600 "$EBSIM_KEY_FILE" || exit 1
```

Both launchers default to context 32768. For the short shared-host smoke only, export
`EBSIM_CONTEXT=2048`. Run the long-input checks separately at the default context.

## 3. Start the service

### Native Linux

Use Java 21 or later and Perl with the core `Fcntl` module. Run as the owner of the writable
cache and key file. The process binds to `127.0.0.1`. Set `EBSIM_PORT` to the chosen port, or
use `auto` and read the assigned port from `EBSIM_READY` before setting up the tunnel.

```sh
java -version
perl -MFcntl=O_RDONLY,O_NOFOLLOW,O_NONBLOCK,S_ISREG -e 1 || exit 1
export EBSIM_PORT=18081
sh "$KIT/run-remote-gpu"
```

Keep this terminal open. Wait for the CUDA offload summary and `EBSIM_READY`. Press Ctrl+C
in this terminal when finished to stop the server it owns.

### Docker Compose

Use Docker Engine 28 or later for host-loopback publication, the Compose plugin and a Docker
runtime that supports NVIDIA device reservations by UUID. Use BuildKit for image builds. The
inspected acceptance host has Engine 28.4.0, Compose 2.39.2 and NVIDIA driver 580.159.03. Use that
combination as a starting point for verification. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
[Compose GPU reservations](https://docs.docker.com/compose/how-tos/gpu-support/)

`compose-up` forces BuildKit for builds and returns any builder error. The classic builder
does not honor `Dockerfile.dockerignore`, which restricts what can be sent from the kit directory.

The kit requests `NVIDIA_DRIVER_CAPABILITIES=compute,utility` because some NVIDIA runtime hooks
mount NVML but omit `libcuda.so.1` without `compute`. The GPU reservation still selects one UUID.

Grant service UID/GID `10001:10001` read and traverse access to the module and artifact mounts,
ownership of the cache, and owner-only access to the mounted key. Keep the host cache parent
private. The service can check only the cache path it sees inside the container. For these
commands, use an authorized root shell with the variables from staging exported. The host-side launch check
needs to read the key after ownership changes to UID 10001. The container runs as UID 10001.
Set `COMPOSE_PROJECT_NAME` to an unused name for this deployment before starting. Keep that
name in the same shell for logs and teardown.

```sh
: "${COMPOSE_PROJECT_NAME:?Set COMPOSE_PROJECT_NAME to a unique name for this deployment}"
chmod -R a+rX "$EBSIM_HOME" || exit 1
chmod 0755 "$EBSIM_ARTIFACT_DIR" || exit 1
chmod 0644 "$EBSIM_ARTIFACT_DIR/"* || exit 1
chmod 0700 "$EBSIM_CACHE_DIR" || exit 1
chmod 0600 "$EBSIM_KEY_FILE" || exit 1
chown 10001:10001 "$EBSIM_CACHE_DIR" "$EBSIM_KEY_FILE" || exit 1
export EBSIM_HOST_PORT=18081 COMPOSE_PROJECT_NAME
sh "$KIT/compose-up" --build
```

Use `--no-build` for an image already built for that project. Start through [compose-up](compose-up),
which checks the single UUID and the key file before Docker assigns devices. The
[Compose configuration](compose.yaml) publishes
the container listener at `0.0.0.0:8080` to `127.0.0.1:$EBSIM_HOST_PORT` on the host. The image
receives the module, artifacts and key as read-only mounts and writes to its cache and `/tmp`.

```sh
kit_compose() {
    docker compose --env-file /dev/null --project-directory "$KIT" -f "$KIT/compose.yaml" "$@"
}
kit_compose logs -f ebsim
```

Wait for the CUDA offload summary and `EBSIM_READY` before connecting clients. The Compose
health probe checks `/health`. `EBSIM_READY` also confirms that an authenticated embedding
succeeded and an embedding request without a key was refused. Press Ctrl+C to stop following
the logs once the service is ready.

## 4. Connect Ghidra and verify the deployment

Run Ghidra in a disposable VM or follow the [Ghidra and engine isolation setup](../../HEADLESS.md#isolate-built-in-engine-tests-and-real-checks)
before starting it. Use a fresh test project and database in isolated storage. From the same
machine or VM as that Ghidra session, open a tunnel to the serving host. This example forwards
local port 18080 to server port 18081. Substitute the selected remote port if it differs.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:18081 embedding-host
```

Leave the tunnel open and check health from another local terminal.

```sh
curl --fail --silent --show-error --max-time 3 --noproxy '*' http://127.0.0.1:18080/health
```

In **Configure Database**, choose the external server and enter `http://127.0.0.1:18080/v1` in
**Server URL**. Enter the key in the API key field and click **Test server** to discover models.
Check that the discovered model ID is `BUSTA-IFCE-Qwen3-0.6B`. If several models appear, select
that ID and click **Test server** again. Confirm the published fingerprint before saving. Ingest
a program in the test database and confirm a search returns a match. Keep the HTTP endpoint on
loopback. Direct network access requires a separately managed HTTPS endpoint.

Run the [shared smoke, identity and ingest checks](../README.md#verify-a-deployment) through the
tunnel. Set `CLIENT_KEY_FILE` to your owner-only copy of the key. Set `LOCAL_MODULE` to the local
unpacked extension so `VERIFY` points at its installed acceptance script. Run the smoke and
linked boundary checks from this same shell with the loopback proxy bypass in place.

```sh
set +x
umask 077
export no_proxy=127.0.0.1 NO_PROXY=127.0.0.1
CLIENT_KEY_FILE=/absolute/path/to/client-key
LOCAL_MODULE=/absolute/path/to/BSimEmbedding
VERIFY="$LOCAL_MODULE/docs/deploy/acceptance.sh"
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/ebsim-acceptance.XXXXXXXXXX") || exit 1
SCRATCH=$(cd "$SCRATCH" && pwd -P) || exit 1
EBSIM_API_KEY=$(cat "$CLIENT_KEY_FILE") || exit 1
export SCRATCH EBSIM_API_KEY BASE=http://127.0.0.1:18080/v1 MODEL=BUSTA-IFCE-Qwen3-0.6B
bash "$VERIFY" smoke || exit 1
```

At context 32768, follow the [input boundary checks](../README.md#verify-the-input-boundary)
and [EBSim identity and ingest checks](../README.md#verify-ebsim-identity-and-ingest). Record the
observed token counts, the accepted within-cap request and the over-cap cut count. Put the
diagnostics you intend to retain in `$SCRATCH/retained`. Copy out sanitized evidence only after
`bash "$VERIFY" scan` exits successfully.

## 5. Stop the deployment and clean up

Close the isolated Ghidra session. On the client, run `bash "$VERIFY" cleanup` to remove
acceptance scratch, unset `EBSIM_API_KEY`, and close the SSH tunnel. On the serving host, press
Ctrl+C in the native service terminal, or use `kit_compose stop ebsim` for the service you started.

For a planned restart, keep the verified staging files, cache and owner-only key copies.
For a disposable Compose run, use `kit_compose down` with the same `COMPOSE_PROJECT_NAME`
to remove the owned project's containers and network. Once the service has stopped, remove
the generated server key at `$EBSIM_KEY_FILE` on the serving host and the client key copy at
`$CLIENT_KEY_FILE` on the Ghidra machine.

## Verification

- Native CUDA, 2026-12-03, on a shared H100 NVL Linux host. The pinned b12651 CUDA 12.8 build
  served `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf` at context 2048. CUDA offload, authenticated smoke
  through SSH and the published fingerprint in isolated Ghidra 12.2 headless passed. One
  function was ingested with 0 cuts. The default-context input boundary was outside this run.
- Linux Compose CUDA, 2026-12-03, on a V100 Compose host. The pinned b12651 CUDA 12.8 build
  served `BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf` at context 32768. The run used Docker Engine 28.4.0,
  Compose 2.39.2, NVIDIA driver 580.159.03 and image ID
  `sha256:daa20c6dbb7bf4f026c0f17eb9a1f307659016a4a8a88f3abbea77493eb70e96`.
  The runtime needed `NVIDIA_DRIVER_CAPABILITIES=compute,utility` to mount the CUDA driver.
  One GPU was visible. The V100 used JIT compilation from `compute_70` PTX and reached readiness
  about 40 seconds after container start. Authenticated smoke through SSH and the published
  fingerprint in isolated Ghidra 12.2 headless passed. Direct requests embedded 32765 and 32760
  prompt tokens in full. A 37625-token request returned HTTP 400. Headless EBSim ingests recorded
  0 cuts within the cap and 1 cut over the cap.
- Isolated Ghidra through SSH, 2026-12-03: reviewed, not run. The live fingerprint, ingest and
  search match are pending.

The Docker Desktop stub smoke, the per-request transmitted-input observer and exact-head CI
were outside these runs.
