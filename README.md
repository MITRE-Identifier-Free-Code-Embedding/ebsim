# BSimEmbedding

**Approved for Public Release; Distribution Unlimited. Public Release Case Number 26-2769.**

© 2026 The MITRE Corporation.

BSimEmbedding is a Ghidra extension that adds an embedding-backed search workflow alongside
Ghidra's native BSim features. It does not replace built-in BSim actions. Instead, it adds new
actions under the `BSim` menu and a toolbar search action for comparing decompiled pseudo-C and
C/C++ source functions through an OpenAI-compatible embedding server.

Development disclosure: this extension was designed, implemented, and revised with extensive
AI-assisted generation.

![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Ghidra](https://img.shields.io/badge/Ghidra-12.0%20%7C%2012.1.4%20%7C%2012.2-orange)
![Java](https://img.shields.io/badge/Java-21%20%7C%2025-red)

## Contents

- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [Build And Install](#build-and-install)
- [Embedding Server](#embedding-server)
- [Core Workflows](#core-workflows)
- [Database Identity](#database-identity)
- [Data Sources And Name Sources](#data-sources-and-name-sources)
- [Search, Reverse Search, And Renaming](#search-reverse-search-and-renaming)
- [Source Repository Ingest](#source-repository-ingest)
- [Similar Region Highlighting](#similar-region-highlighting)
- [Persistence And Caches](#persistence-and-caches)
- [Maintenance Notes](#maintenance-notes)

Further reading: [GUI walkthrough](docs/GUI_WALKTHROUGH.md) ·
[Architecture](docs/ARCHITECTURE.md) · [Headless usage](docs/HEADLESS.md) ·
[MCP server](docs/MCP.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## How It Works

The extension stores function records in a local embedding database. Each record contains:

- A searchable text payload, such as Ghidra decompiler pseudo-C or parsed C/C++ source.
- The exact text shown in comparison views.
- Metadata describing where the function came from.
- An embedding vector produced by the configured model server.

At query time, the extension decompiles the selected/current binary function, embeds the pseudo-C,
and searches the local vector index. Results are shown in Ghidra with side-by-side comparison views,
syntax coloring, data-source filters, token-length filters, and conservative similar-region
highlighting.

The database can contain heterogeneous records at the same time:

- Pseudo-C from the current binary.
- Pseudo-C from other binaries you previously ingested.
- C/C++ functions parsed from GitHub repositories, local git repositories, bare mirrors, or local
  source directories.

Reverse search and automated naming are heterogeneous by design. A binary function can match a
source function or a function from another ingested binary, as long as the selected filters allow it.

## Quick Start

1. [Install the extension zip](#install) for your Ghidra version and restart Ghidra. Create a
   project if needed, import a program with several functions, and open and analyze it in the
   CodeBrowser. The [GUI walkthrough](docs/GUI_WALKTHROUGH.md#1-install-the-extension-and-open-a-program)
   shows these steps and the macOS decompiler prerequisite.
2. In the CodeBrowser, open **File → Configure**. Click **Configure** on the **Ghidra Core**
   card and find the **Search** category. Enable `EmbeddingBSimSearchPlugin` in the **Name**
   column (**Description** shows **Embedding BSim Search**).
3. Open **BSim → Embedding → Set Up Embedding BSim...**. Choose
   **On this computer, managed by Ghidra (recommended)** and click **Next**. On the connect
   screen, click **Next** again, then click **Check built-in engine**. Approve the listed
   downloads if prompted. When the check succeeds, click **Next**.
4. Choose a new database folder and click **Next**. On **Review setup**, select
   **Ingest the open program**, click **Finish**, and click **Close** to start ingest.
5. After ingest finishes, select a function with a decompiled body and run
   **BSim → Search Functions With Embeddings...** to see matches from the database.

The [setup guide walkthrough](docs/GUI_WALKTHROUGH.md#3-set-up-an-embedding-database) also covers
terminal-hosted and existing servers. For direct configuration with an external server,
[verify the server first](#verify-the-server).

## Build And Install

### Requirements

- A local Ghidra installation (tested with **Ghidra 12.0, 12.1.4 or 12.2**).
- To build: **JDK 21 or newer** for Ghidra 12.0 and 12.1, and **JDK 25** for Ghidra 12.2 (Ghidra 12.2
  itself requires JDK 25). The wrapper downloads Gradle 9.9.1. The 12.0 and 12.1 zips still run on
  the JDK 21 that those Ghidra versions use.

### Build

BSimEmbedding uses the standard Ghidra extension Gradle build. Point it at your Ghidra
installation with `GHIDRA_INSTALL_DIR` and run the bundled wrapper from the repository root:

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew buildExtension
```

This compiles the sources, bundles the vendored third-party jars from `lib/`, and writes an
installable zip to `dist/` named for the Ghidra version it was built against, e.g.
`dist/BSimEmbedding-<version>_ghidra-<ghidraVersion>.zip`.

The build also downloads the model's fingerprint manifest (probe texts and reference vectors, used
to recognize `BUSTA-IFCE-Qwen3-0.6B` on any server) from the location pinned in
`gradle/fingerprint-manifest.properties`, checks it against the pinned SHA-256, and packs it into
the zip as `data/fingerprint/manifest.json`; it is never committed. The download needs a JVM that
trusts the host's certificate. To build offline, pass a local copy with
`./gradlew buildExtension -PfingerprintManifestFile=/path/to/manifest.json`, keeping that copy
outside the repository; it must have the same SHA-256. The pinned manifest is the
`manifest.json` published with the model files in
[the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF](https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF).

Run the self-test suite:

```sh
./gradlew runTests
```

Release CI builds and tests the extension for each supported Ghidra version.

### Install

The extension zip must match your Ghidra version exactly. Another 12.1.x patch release shows an
"Extension Version Mismatch" prompt, so upgrade to 12.1.4 or build from source against your own
install (the same applies to any version not in the supported matrix).

In the Ghidra project window:

```text
File -> Install Extensions
```

Add the zip from `dist/` (matching your Ghidra version), complete the install, then restart Ghidra.

Headless usage is documented separately in [`docs/HEADLESS.md`](docs/HEADLESS.md). It covers `analyzeHeadless` examples,
commands, filters, JSONL output, source ingest, and non-interactive rename/undo workflows.

After restarting, open a program in the CodeBrowser. In that window, select **File → Configure**,
click **Configure** on the **Ghidra Core** card, and find **Search**. Enable
`EmbeddingBSimSearchPlugin` in the **Name** column (**Description** shows **Embedding BSim Search**)
and save the tool configuration. The extension's actions appear under **BSim** in the CodeBrowser.

## Embedding Server

### Built-in Engine

EBSim can run `BUSTA-IFCE-Qwen3-0.6B` locally with `llama-server`. It verifies the engine and
model files against the shipped manifest and checks the model's fingerprint before use. The
[setup guide walkthrough](docs/GUI_WALKTHROUGH.md#3-set-up-an-embedding-database) and
[headless guide](docs/HEADLESS.md#configure-with-the-built-in-engine) show how to set up the
engine with downloads or an offline folder.

The engine selects Metal on Apple Silicon and CUDA on Linux or Windows x64 when it detects an
NVIDIA driver and the shipped build supports it. Other supported configurations use CPU.
Windows verification runs in CI only.
Automatic model selection uses F16 on CPU and Q8_0 on Metal or CUDA. Open
**BSim → Embedding → Built-in Engine...** to force CPU, change settings for future starts, or
inspect running engines and the cache. The idle timeout defaults to 15 minutes.

To run the same model in your own terminal, use `serve-embedding-model` on macOS or Linux, or
`serve-embedding-model.ps1` on Windows. The wrappers ship with the extension, run with Java 21 or
later, and can reuse the built-in engine's verified files. Start the server in a terminal, then
verify the connection on the setup guide's **Check** step. See
[Run the embedding server in a terminal](docs/SERVE.md).

#### Troubleshoot fingerprint timeouts

If EBSim says the built-in engine was too slow to answer the fingerprint check, try the same
action again. The first probe for a launcher in a Ghidra session gets one longer retry if the
request times out. By default, that retry waits up to 120 seconds.

If the timeout keeps happening, add the following JVM settings to `support/launch.properties`
in your Ghidra installation. Then restart Ghidra or rerun the headless command.

```properties
VMARGS=-Dghidra.bsim.embedding.probeTimeoutSeconds=240
VMARGS=-Dghidra.bsim.embedding.probeAttempts=2
```

- `ghidra.bsim.embedding.probeTimeoutSeconds` sets the normal per-attempt limit in seconds
  (1 to 300, default 30). The first built-in probe's longer retry uses four times this limit,
  capped at the provider's request limit of 300 seconds.
- `ghidra.bsim.embedding.probeAttempts` sets the number of attempts for transient failures
  (1 to 4, default 2). EBSim uses one longer retry after the first built-in probe times out
  whenever the request limit allows more time.

### External Server

#### Verify the Server

Before opening **Configure Database...** for an external server, verify both OpenAI-compatible
endpoints using the URL, model ID and credentials you will use in Ghidra. `GET /v1/models` must list
the model, and `POST /v1/embeddings` must return HTTP 200 and a numeric vector for that model.

Open **BSim → Embedding → Set Up Embedding BSim...**, choose **On a server someone gave me**,
and click **Next**. Enter the URL and any required credentials, then click **Next** and
**Test server**. If several models appear, select the intended model and test again. The guide
checks both endpoints and the model's fingerprint using Ghidra's connection settings. Resolve
connection failures before continuing. You can finish setup in the guide, or cancel before
**Finish** and configure the verified server directly.

For a published model on loopback or an explicitly allowed remote HTTPS deployment, you can
also run the smoke check in [Verify a deployment](docs/deploy/README.md#verify-a-deployment).

#### Configure Database

After both endpoints pass, open **BSim → Embedding → Configure Database...**, choose a database
folder, and select **Server URL**. Enter the verified address in any of these forms:

```text
http://HOST:PORT
http://HOST:PORT/v1
http://HOST:PORT/v1/models
```

The plugin normalizes them to `/v1/models` and `/v1/embeddings`. Supply any required API key and
click **Test server**. If several models appear, select the verified model and test again. When
the server responds and the identity matches, click **OK** to save. If the **Identity** line says
the server runs a different model and the database is new, click **OK** to open the consent
prompt, where you can accept recording that model as a custom identity. **OK** runs the same
checks unless **Test server** already passed for the address in the field with the same model and
API key settings. A check's result is dropped if you edit the address while it runs, press
**Cancel** or close the dialog.

During discovery, the model list and probe embedding requests each get one attempt of up to
30 seconds. If either request fails, the dialog shows selectable `curl` commands to repeat the
checks. Headless `configure-db` includes those commands in its error record. See
[Headless usage](docs/HEADLESS.md#configure-a-database).

The configured model id and vector dimension are stored in the embedding database. Keep using the
same model for a database; changing models or embedding dimensions requires a new database or a full
re-ingest.

Every text the extension embeds (ingested functions, search queries, source functions and the
server check's probe) is trimmed before it is sent, the way the model was trained: rule `trim-v1`
removes, at both ends, every character Python's `str.isspace()` counts as space (29 of them,
listed in `tools/model-artifacts/README.md`). When a function is captured, leading and trailing
ASCII spaces, line breaks and control characters are already removed from its body, and a body
with nothing else is refused. `trim-v1` also removes the rarer spaces (such as U+00A0, U+0085 and
U+3000) at the ends of what is sent, so a body made only of those is sent as the empty string.
This trim applies only to what is sent; the stored body and the displayed text are not changed by
it.

### Input Length

The default input cap is 32767 tokens. Built-in databases use the saved context minus one to
leave room for the end-of-text token. A context of 8192 sets the cap to 8191 tokens.
EBSim calls the server's `/tokenize` when the text exceeds the cap minus two UTF-8 bytes,
including when its NFC form exceeds that bound. If the token count exceeds the cap, EBSim
keeps the first tokens that fit plus the end-of-text token and sends the cut input as token IDs.
Shorter texts are sent as they are, with no
tokenize call. When `/tokenize` is missing, refused or gives no usable tokens, the text is cut to
its longest prefix within the byte bound. That fits the cap on llama-server, which does
not normalize text, and on servers that apply this model's NFC normalizer (vLLM with the model's own
tokenizer); a tokenizer with another normalizer could still exceed it. When `/tokenize` fails (no
answer, or a 408, 429 or 5xx after one retry), EBSim stops asking it for the rest of the session and
sends long texts as they are. If the server rejects the input as too long, EBSim uses the same
cut and tries shorter cuts if needed, up to four in all. EBSim counts and logs each cut input
and reports an ingest or search error if the input still cannot fit. One long input does not
shrink the batch size for the rest of the session.

The extension also sends `truncate_prompt_tokens: -1` with embedding requests, but do not rely on
it: vLLM would truncate to its own `max_model_len`, which can be more than the cap, and silently.
EBSim's own cut is what keeps inputs at the cap. Large ingests are batched automatically. For
endpoint experiments, the hidden JVM properties `ghidra.bsim.embedding.maxBatchSize` and
`ghidra.bsim.embedding.maxBatchChars` can override the default batch sizing.

### Shared Servers, Models, And API Keys

The server does not have to be yours alone. EBSim works against a shared, multi-model server that
requires an API key, for example a team gateway at `https://host/llm/v1`.

**Choosing the model.** Click **Test server** in Configure Database. If the server lists one model,
EBSim uses it and shows it read-only in the **Model** row. If it lists several, the **Model** row
becomes a picker; choose one before pressing OK. An existing database keeps the model it was created
with, recognized by its fingerprint rather than its name: a server that runs the same model under
another name (an Ollama tag, a gateway alias) is accepted and the stored name is updated, while
adding functions with a server that runs a different model is refused. Headless runs choose with
`--model` (see `docs/HEADLESS.md`); with several models listed and no `--model`, the check fails and
names the models on offer.

**API key.** If the server needs a key, EBSim sends it as `Authorization: Bearer KEY` on every
request. The key is never written to the database, project files, logs, dialogs or `curl` commands.
Keys are looked up per server (scheme, host and port; a path prefix is ignored) in this order:

1. The environment variable named in the **API key variable** field (default `EBSIM_API_KEY`).
   When it is set, it wins. **This is the recommended way on a shared machine.**
2. A key typed into the **API key** field. By default it is used until Ghidra exits. Tick **Save key
   in my Ghidra preferences** to keep it across sessions.

If you type a key while the variable EBSim reads for that server is set, Test server and OK stop
and say so, because the variable would be used instead: the typed key is neither checked nor saved.
Clear the key field to use the variable, or unset the variable and restart Ghidra.

The default variable `EBSIM_API_KEY` is sent only to `https://` servers and to servers on this
computer (`127.0.0.1`, `::1` or `localhost`). It is never sent over plain `http://` to another host,
where anyone on the network could read it. To send a key to such a server, give it an API key
variable other than `EBSIM_API_KEY` in Configure Database, or type (and optionally save) a key for
it. Headless runs name the variable with `--api-key-env`.

The key rows belong to the server in the address field. They follow the address once you leave
the field (or press Test server or OK), not on every keystroke. A key typed for one server never
goes to another: if you change the address to a different server, the rows you edited stay with
the first server, a note says so, and they come back if you change the address back.

A saved key is stored in plain text, not encrypted, in your Java preferences for Ghidra: on macOS a
plist under `~/Library/Preferences`, on Linux a file under `~/.java/.userPrefs`, and on Windows the
registry under `HKEY_CURRENT_USER`. Do not save a key on a machine others can log in to; use the
environment variable instead. **Forget key** removes the saved key, the session key and any custom
variable name for the server shown, at once: it does not wait for OK, and Cancel does not undo it.
Keys must be printable ASCII with no spaces and at most 8000 characters: paste only the token,
without a `Bearer ` prefix. Leading and trailing whitespace and line breaks from copying are
trimmed.

Pure headless runs (`analyzeHeadless`) read keys from environment variables only, never from keys
saved through the GUI. Use `--api-key-env NAME` to name the variable.

If the server answers HTTP 401, the message says the server requires an API key (or rejected the
one sent) and names the variable EBSim read. For a plain `http://` server on another host with no
variable or key of its own, it also says that `EBSIM_API_KEY` is not sent there and how to send a
key. HTTP 403 with a key means the key was rejected;
without a key, it means the server refused the request and may require a key. These messages
appear for the server check and for later searches, ingests and naming requests alike. The `curl`
commands in the error dialog show `-H "Authorization: Bearer $VARIABLE"` using the variable name,
never the key.

### GGUF Model Files

`tools/model-artifacts/` builds `BUSTA-IFCE-Qwen3-0.6B` as llama.cpp GGUF files in F16 and Q8_0,
checks them against the reference model, and writes the
`manifest.json` with checksums and fingerprint vectors that future EBSim releases verify against.
The built-in engine defaults to Q8_0 on Metal and CUDA and F16 on CPU.
See [`tools/model-artifacts/README.md`](tools/model-artifacts/README.md). Serve them with
`llama-server --embedding --pooling last -c 32768` and keep inputs at 32767 tokens or fewer:
`llama-server` rejects a prompt that fills its whole context instead of truncating it.

### Apple Silicon

Use the built-in engine for managed setup or `serve-embedding-model` for a terminal-hosted server.
Both serve the pinned GGUF model with `llama-server` and use Metal acceleration by default.

If you already run vllm-metal, you can try serving the
[v3 safetensors checkpoint](docs/deploy/README.md#v3-safetensors-checkpoint) with pooling
and embedding conversion enabled. With vLLM Metal 0.33.0, a checkpoint declaring `Qwen3Model`
could load but report `Supported tasks: []`. If you see that symptom, add
`--hf-overrides '{"architectures":["Qwen3ForCausalLM"]}'` to `vllm serve` and run the server check
before configuring EBSim. See the
[vLLM Metal walkthrough](docs/GUI_WALKTHROUGH.md#qwen3model-checkpoint-issue-encountered-with-vllm-metal-0330)
for the original workaround.

For NVIDIA hosts, see the [vLLM deployment recipe](docs/deploy/vllm.md). The
[deployment recipe index](docs/deploy/README.md) lists the verified platforms and configurations.

## Core Workflows

Configure or inspect the database:

```text
BSim -> Embedding -> Configure Database...
BSim -> Embedding -> Database Status...
BSim -> Embedding -> Set Current Database As Project Default...
BSim -> Embedding -> Clear Project Default Database...
```

Ingest binary pseudo-C:

```text
BSim -> Embedding -> Add Current Program to Database
```

Ingest C/C++ source:

```text
BSim -> Embedding -> Ingest GitHub Repository...
BSim -> Embedding -> Ingest Local Git Repository...
BSim -> Embedding -> Ingest Local Source Directory...
```

Search and compare:

```text
BSim toolbar embedding search button
BSim -> Search Functions With Embeddings...
BSim -> Embedding -> Reverse Search Stored Function...
```

Rename from stored matches:

```text
BSim -> Embedding -> Apply Stored Match Names to Current Program...
BSim -> Embedding -> Undo Last Stored Match Names
```

**Known limitations**

Apply shares two timing limitations with Ghidra's own background commands.

- A Ghidra edit that starts just as Apply begins can join the batch. Apply may
  overwrite that edit, and if the edit aborts, Ghidra rolls back the whole batch.
- If another background write is already waiting, an edit started from the
  Ghidra window during Apply can make the window wait until Apply ends.

Optional decompiler hover suggestions:

```text
BSim -> Embedding -> Show Stored Matches on Decompiler Hover
```

Hover suggestions are off by default. When enabled, hovering the current decompiled function's own
name shows closest non-current name-source matches and offers a confirmable `Rename` button.

## Database Identity

The active embedding database is selected through `BSim -> Embedding -> Configure Database...`.
The selector shows recent database directories. The selected path is remembered in the user's tool
preferences and remains active until the user changes it.

A saved, non-transient Ghidra project can also have an explicit project default database. After
configuring the intended database, use:

```text
BSim -> Embedding -> Set Current Database As Project Default...
```

The plugin writes a small sidecar properties file next to the Ghidra project marker:

```text
<project-name>.embedding-bsim.properties
```

That file stores the database directory, embedding server address, model id, vector dimension, and
spec version. This is a visible recommendation for the project, not a hard lock. If no active
database is configured, embedding actions offer to use the project default. If an active database is
already configured, the plugin keeps using the active database and reports whether it matches the
project default in status/configuration UI.

Use `BSim -> Embedding -> Clear Project Default Database...` to remove the sidecar spec.

The project default uses the database path exactly as saved. In collaborative work, place the
database where every intended user can reach it, or have each user consciously choose their own
database instead.

### Headless model identity and vector rebuilds

Run `--command status --db /path/to/db` to check a 1.3.x database. The first status run scans
stored function bodies locally and caches the counts until `functions.tsv` changes. A clean
database is verified in place when `search-program` or an ingest first matches the published
fingerprint. If stored bodies differ from the inputs EBSim now sends, searches remain available
and ingest requires re-embedding those rows first.

Pass one of these argument sets to `EmbeddingBsimHeadless.java`.

```text
--command rebuild-vectors --db /path/to/db --apply
--command rebuild-vectors --db /path/to/db --only-differing --apply
```

The first command rebuilds every accepted row. `--only-differing` rebuilds just the differing
rows of a legacy database. Both require `--apply` and save the prior vectors in
`functions.tsv.before-rebuild`. Pass `--allow-custom-model` to consent to recording a different
verified model when running `configure-db`, `ingest-program`, `ingest-source`, or `rebuild-vectors`.

Look for `identity` in the configuration, status, ingest, search, rename suggestion, and rebuild
summaries on stdout and in JSONL.

| Field | Value |
| --- | --- |
| `kind` | `published`, `custom`, `legacy-unscanned`, `legacy-clean`, `legacy-differing`, `new-empty`, or `invalid` |
| `modelId`, `inputRule`, `verifiedOn`, `verifiedBy` | The published model ID, input rule, verification date, and EBSim version, with `null` for unavailable values |
| `storedRows`, `differingBodies` | Scan counts for `legacy-clean` and `legacy-differing`, otherwise `null` |
| `server` | The session's `verdict` (`published`, `database-custom`, `different`, `check-failed`, or `not-checked`), `severity`, and `message` |
| `rebuildRunning`, `backupPresent` | Whether the write lock and rebuild backup are present |
| `remedy` | The partial rebuild command when the identity is `legacy-differing` |

Ingest and rebuild summaries include `cutInputs`, the number of inputs shortened to fit the
server's token cap. Ingest also includes `identityMessage` with the decision and any recording or
stored-name notes. Rebuild reports its `scope` (`all-rows` or `differing-rows`), `rows`, `reembedded`,
`unchanged`, `keptVerbatim`, `backup`, and `nameNote` if the stored name changed. Identity refusal
errors carry `stage: IDENTITY` and include `remedy` for a database with differing legacy bodies.

## Data Sources And Name Sources

Every stored function has two independent roles:

- Searchable: the record can participate in vector similarity search.
- Name source: the record is allowed to provide a proposed function name.

This distinction matters for heterogeneous databases. A mostly unanalyzed binary can still be useful
for semantic comparison, but default names such as `FUN_00123456`, `sub_401000`,
`thunk_FUN_00123456`, `unknown`, and `function_123` should not be copied into another program by
hover rename or automated rename.

Current policy:

- Source-repo records are name sources unless the parsed function name looks anonymous.
- Newly ingested pseudo-C records are name sources only when Ghidra marks the function symbol as
  non-default and the name does not look anonymous.
- Older `v1`/`v2` database rows did not store Ghidra symbol-source metadata, so they derive name
  authority from the stored name pattern when read.
- Normal search and reverse search can still show search-only records. Hover rename and automated
  stored-match renaming use name-source records by default.

Use `BSim -> Embedding -> Database Status...` to inspect the active database, project-default match
status, server/model/dimension, whether the current program is present, and stored data sources with
function and name-source counts.

## Search, Reverse Search, And Renaming

Normal search starts from the selected/current function in the open program. The result window can
filter by data source, source type, token count, and result count. Matches are shown side by side
with syntax coloring and similar-region hints.

Reverse search starts from a stored database record. Current-binary pseudo-C rows search all
non-current records by default, so matches may come from source repositories or other ingested
binaries. Stored source/other-binary rows can also search toward the current program's pseudo-C
records.

The reverse-search picker includes:

- A top-match preview for stored pseudo-C rows.
- A top-match similarity column.
- A `Mutual Top` column.

`Mutual Top = Yes` means the row's top match points back to that same row across the
current-program/non-current-record split. For example, a current binary function may top-match a
source function or a pseudo-C function from another ingested binary; `Yes` means that stored match's
best current-program pseudo-C match is the original function. Blank means the reciprocal check is not
available for the current row/match scope.

The stored-match rename action searches name sources outside the current program's pseudo-C.
By default, both functions need at least 12 code tokens and the first match must score at least
0.020 above the runner-up. Existing names are preserved by default. Candidate sources can be
restricted to source repositories or other binaries.

The review opens with every row unchecked. Compare the current and proposed names, the match
scores, and the side-by-side code for the selected row. Check the names you want and click
**Apply selected names**. The action skips functions that changed after review or whose proposed
name is now in use. Applied names get a function-entry plate comment describing the stored match,
followed by any existing plate comment.

Undo is intentionally conservative. It restores only the most recent rename batch from the current
Ghidra session, restores the previous plate comment, and only touches functions whose names still
match the plugin-applied names. Later manual renames are left alone.

## Source Repository Ingest

Source ingest is limited to C/C++ in this version. It supports:

- Public GitHub repositories.
- Local git working-tree clones.
- Bare local mirrors.
- Arbitrary local source directories.

Supported file extensions:

```text
.c .h .cc .cpp .cxx .hh .hpp .hxx .ipp .inl
```

Source extraction uses bundled tree-sitter grammars. The scanner keeps function definitions with
bodies, including inline/template/header definitions, and skips prototypes, declarations,
deleted/defaulted methods, empty bodies, and tiny non-informative bodies.

GitHub ingest first tries GitHub archive downloads. Each archive is validated before extraction; if
the archive path repeatedly fails or returns truncated ZIP data, the action falls back to GitHub's
tree and raw-file HTTP APIs and downloads only supported C/C++ source files into the database cache.
Local git repository ingest requires the `git` command to be available to the Ghidra process. It
asks for a repository directory, an optional ref/branch/tag/commit, and an optional display label.
The selected ref is resolved to a commit and exported into the database-local source cache with
`git archive`; parsing uses that exported snapshot rather than the live working tree. Stored source
records use `ref@commit` as their reference so moving branches do not look like the same snapshot
after they change.

The scanner determines primary source language by supported-file byte totals: `C`, `C++`, or
`Mixed C/C++`.

## Similar Region Highlighting

The comparison view uses a local rules-based matcher to provide visual hints between the query and
match functions. This is not a text diff and does not call the embedding server. It is intentionally
conservative: uncertain regions are left unhighlighted.

The matcher works as follows:

1. Tokenize the displayed pseudo-C/source body while ignoring comments and whitespace.
2. Normalize noisy identifiers so decompiler temporaries and short local names have little
   influence.
3. Give more weight to meaningful call names, string literals, numeric constants, operators, and
   control-flow keywords.
4. Find exact high-signal anchors, such as meaningful string literals, named calls, uncommon
   constants, and specific control/operator patterns.
5. Split each function into statement/block windows.
6. Score anchored statements and candidate window pairs using weighted token overlap, token-order
   similarity, and rough length balance.
7. Keep non-overlapping pairs that pass a high confidence threshold and a minimum shared evidence
   threshold.

All high-confidence non-overlapping pairs are highlighted with subtle paired background colors.
There is no low-confidence highlight state; if the rules do not have enough evidence, the UI stays
quiet.

To step through the matched pairs, use the Previous and Next buttons beside the "Similar regions"
checkbox in the Embedding BSim Results comparison view, or the local actions Next Similar Region
(F3) and Previous Similar Region (Shift+F3). The actions are active only when the results window has
focus, and they can be rebound under Edit -> Tool Options -> Key Bindings. In the code panes, text
commands such as Copy and selection take priority over region shortcuts. Tab and Shift+Tab keep
their focus traversal behavior even when assigned to a region action. Regions are visited top to
bottom in the query pane, and stepping wraps around at both ends. Each step scrolls both panes so the
current pair sits near the top with a little context, and gives that pair a stronger tint and an
outline. A counter shows the position, for example "Region 2 of 5"; it reads "Region 0 of 5" before
you step, and "No similar regions" when there are none or highlighting is off.

For highlighting and token-count filters, a token is a code-shaped unit from the displayed function
text: a keyword, an identifier/call name, a string or character literal, a numeric literal, an
operator, or punctuation. Whitespace and comments are skipped. Short/noisy decompiler identifiers
such as `param_1`, `local_10`, and `FUN_1234` are deliberately down-weighted or normalized so they do
not dominate the match.

## Persistence And Caches

`functions.tsv` is the durable source of truth for all ingested pseudo-C and source records. Current
rows are written as `v3` records, which add the name-source flag while keeping `v1` and `v2` reads
compatible.

Lookup uses a database-local Apache Lucene HNSW index:

```text
lucene-hnsw-index/
```

The Lucene HNSW directory is a derived cache shared by normal search, reverse search, decompiler
hover, and stored-match renaming. If it is missing or stale, the plugin rebuilds it from
`functions.tsv`.

Other database-local caches include:

- Downloaded GitHub source trees.
- Exported local-git snapshots.
- Completed source parse results under `source-cache/parsed-source`.

Large repository ingest is restart-friendly in three layers:

1. GitHub downloads and local-git exports are reused when their manifests and extracted trees
   validate.
2. Completed source parses are reused from the parsed-source cache.
3. Embedded function batches are appended to `functions.tsv` as they finish; repeated ingest skips
   stable ids already present in the database.

These caches are rebuildable. Keep `functions.tsv` as the durable database artifact when debugging
or backing up important work.

## Maintenance Notes

The main code boundaries are:

- `EmbeddingBSimPlugin`: Ghidra actions, task launching, and program rename transactions.
- `LocalEmbeddingBsimStore` plus `LuceneEmbeddingIndex`: persistence, resume, and vector lookup.
- `ModelServerEmbeddingProvider`: OpenAI-compatible embedding-server transport and batching.
- `SourceRepoIngestService`, repo fetchers, `SourceRepoScanner`, and `SourceScanCache`: source
  acquisition, parsing, and parse-cache handling.
- `EmbeddingBSimResultsProvider`, `StoredFunctionPickerDialog`, and `CodeDisplayStyler`: result
  presentation, filtering, and comparison rendering.

For future growth, prefer moving new dialogs/tasks out of `EmbeddingBSimPlugin` once they become
substantial. That class is the integration point, not the best long-term home for new business
logic.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
The model files are published separately on Hugging Face as
[BUSTA-IFCE-Qwen3-0.6B](https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B) and
[BUSTA-IFCE-Qwen3-0.6B-GGUF](https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF).

## Public release and copyright

Approved for Public Release; Distribution Unlimited. Public Release Case Number 26-2769.

© 2026 The MITRE Corporation. This work was supported by the MITRE Independent Research
and Development program.
