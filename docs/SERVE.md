<!-- diataxis: how-to -->

# Run the embedding server in a terminal

1. Unpack the extension zip and open a terminal in its `BSimEmbedding` directory. The
   scripts use Java 21 or later. On Windows, use PowerShell 5.1 or later. The scripts
   check `JAVA_HOME`, then `PATH`, then the
   `JAVA_HOME_OVERRIDE` in `GHIDRA_INSTALL_DIR/support/launch.properties`. If you
   downloaded a wrapper separately, set `EBSIM_HOME` to the `BSimEmbedding` directory
   from the matching unpacked zip. On macOS or Linux, run a separately downloaded
   wrapper with `sh serve-embedding-model`, or run `chmod +x serve-embedding-model`
   before invoking it directly. The shell wrapper follows symlinks, so you can link
   the installed wrapper from a directory on your `PATH`.
2. Start the server. Use `--allow-download` if you want it to download any missing pinned
   files.

   On macOS or Linux, run the shell wrapper.

   ```sh
   ./scripts/serve-embedding-model --allow-download --port auto
   ```

   On Windows, run the PowerShell wrapper.

   ```powershell
   .\scripts\serve-embedding-model.ps1 --allow-download --port auto
   ```

3. When the command reports readiness, open **BSim → Embedding → Set Up Embedding BSim...**
   in the CodeBrowser. For a server you started in a terminal on this computer, choose
   **On a server I start myself on this computer** and click **Next**. Use the URL from the
   server already running and enter its key if required. Click **Next**, then **Test server**
   to check model discovery, a probe embedding, and the model's fingerprint before choosing a
   database folder. The command also emits an `EBSIM_READY` JSON line with the URL, model,
   quant, context, and whether a key is set.
4. Leave the terminal open while using the server. Press Ctrl+C to stop it.

## Serve without downloading

Omit `--allow-download` to use verified files already available through the built-in engine's
configured folder or cache. To require a particular directory, stage all the pinned files for
your platform and quant, including any server archive parts, in that directory and pass
`--folder "/path/to/artifacts"`. The filenames are listed in
`BSimEmbedding/data/fingerprint/manifest.json`. With `--folder`, the command verifies the pinned
inputs in that directory even if your cache already contains them. If a file is missing, supply
it there or remove `--folder` to use the cache and optional downloads.

Use `--cache PATH` to select a separate cache, for example when running an older extension
alongside a newer version that may clean shared files. If you enabled engine isolation through
`ebsim.engine.settingsFile` or `ebsim.engine.cacheDir`, use the `ebsim.engine.cacheDir` JVM
property to select the cache. If downloads fail with a certificate
error, configure the Java truststore used by the command, for example with
`JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/path/to/truststore.jks`.
For stack frames on unexpected Java errors, include `-Debsim.serve.debug=true`
in `JAVA_TOOL_OPTIONS`.

## Connect from another machine

For a dedicated Linux host with one NVIDIA GPU, follow the [remote GPU kit](deploy/remote-gpu-kit/README.md)
to stage the pinned files, start the keyed native or Compose service, and connect over SSH.

The default address is `127.0.0.1:8080`. If 8080 is busy, use a different port or `--port auto`.
To keep the listener on loopback on a remote host, open an SSH tunnel and use the local URL
for the [setup guide's server check](../README.md#verify-the-server). For example, if the remote
command prints `http://127.0.0.1:8080`, run the command below and connect locally to
`http://127.0.0.1:18080`.

```sh
ssh -N -L 18080:127.0.0.1:8080 embedding-host
```

To set a different listener address, use `--host ADDR`. A non-loopback bind without a key
prints a warning. For a keyed server, enter the same key in the client's API key field.
With `--api-key env:NAME`, the command reads the key from the named environment variable.
`--api-key generate` writes a key to an owner-only temporary file and prints the file's path
to stderr. The command removes that file when it shuts down. A literal value is also accepted
by `--api-key KEY`; use the environment form to keep the key out of the command line.

## Use your own files or print the launch command

Pass `--llama-server PATH` for your own executable or `--model PATH` for your own GGUF.
Each override skips the pinned checksum for that file. Any remaining pinned inputs still
follow the normal verification and download rules. Use the
[setup guide's server check](../README.md#verify-the-server) to check the model's fingerprint
before choosing a database folder.

Use `--help` to list options. The command defaults to a context of 32768 and uses Q8_0 on
Metal or CUDA and F16 on CPU. Pass `--cpu`, `--quant Q8_0|F16`, or `--context N` to
choose the device, quant, or context for this invocation.

To run the native command yourself, request `--print-only`. It can verify or prepare pinned
files under the same download rules and exits after printing one native invocation.
It leaves the requested port untouched and prints port 8080 for `--port auto`. When run,
the printed command clears inherited `LLAMA_ARG_*` and API key file variables.
Set `EBSIM_SERVER_KEY` securely in your terminal environment, then run these commands.

```sh
./scripts/serve-embedding-model --print-only --api-key env:EBSIM_SERVER_KEY
export LLAMA_API_KEY="$EBSIM_SERVER_KEY"
# Paste and run the printed command here.
```

In PowerShell, set `$env:LLAMA_API_KEY = $env:EBSIM_SERVER_KEY` before running the printed
command. Supply `LLAMA_API_KEY` separately from the printed command. With no `--api-key`
option, the printed command also clears `LLAMA_API_KEY` for the server.

On Windows PowerShell 5.1, Java writes directly to the console. To save the output, launch
the wrapper in a separate PowerShell process with `Start-Process -RedirectStandardOutput`.
In PowerShell 7.3 or later, capture the wrapper's output with a variable or pipeline.
