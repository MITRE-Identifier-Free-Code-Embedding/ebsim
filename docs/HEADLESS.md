# BSimEmbedding Headless Usage

This file documents how to run BSimEmbedding from Ghidra's `analyzeHeadless` command through the
included script:

```text
EmbeddingBsimHeadless.java
```

The headless interface is intended for repeatable batch workflows. Always pass the database
explicitly with `--db`. Built-in engine startup shares its engine settings with the GUI.

## Installation And Script Visibility

Build an installable extension zip:

```sh
bash Ghidra/Extensions/BSimEmbedding/scripts/package-extension.sh
```

Install `Ghidra/Extensions/BSimEmbedding/dist/BSimEmbedding.zip` through Ghidra's extension
installer, then restart Ghidra. The zip includes:

```text
BSimEmbedding/lib/BSimEmbedding.jar
BSimEmbedding/ghidra_scripts/EmbeddingBsimHeadless.java
BSimEmbedding/docs/HEADLESS.md
```

After installation, `analyzeHeadless` should be able to locate `EmbeddingBsimHeadless.java` by
script name.

The extension jar must be installed or otherwise present on Ghidra's module classpath. Adding only
the development `ghidra_scripts` directory with `-scriptPath` is not enough, because Ghidra can find
the script source but the Java script compiler will not see `BSimEmbedding.jar`.

If the extension jar is already installed/loaded and you only need to point at a development copy of
the script source, add the script directory with `-scriptPath`:

```sh
-scriptPath /path/to/ghidra-codex-bsim/Ghidra/Extensions/BSimEmbedding/ghidra_scripts
```

## Development Smoke Test

The repository includes a headless smoke-test harness that captures the boilerplate needed to run
`analyzeHeadless` without touching a normal Ghidra installation:

```sh
BSIM_EMBEDDING_SERVER=http://127.0.0.1:8000 \
GHIDRA_INSTALL_DIR=/path/to/ghidra_<version>_PUBLIC \
TEST_BINARY=/path/to/sample.exe \
bash Ghidra/Extensions/BSimEmbedding/scripts/run-headless-smoke-test.sh
```

Set `GHIDRA_INSTALL_DIR` or `ANALYZE_HEADLESS` to choose the Ghidra under test; the script has no
built-in default. `ANALYZE_HEADLESS` defaults to `$GHIDRA_INSTALL_DIR/support/analyzeHeadless`.
When it is set, the Ghidra under test is the installation that owns it (symlinks resolved), and a
launcher outside an installation layout falls back to `GHIDRA_INSTALL_DIR`.

The script builds the extension zip with `./gradlew buildExtension` against the Ghidra under test
(so `JAVA_HOME` must be a JDK that version supports), stages it into a temporary Ghidra settings
directory, creates a temporary project and embedding database, generates a small C/C++ source
fixture, runs the core headless commands, and validates the JSONL output. It prints the temp work directory at the end so
the logs, project, database, and JSONL files can be inspected.

Useful optional variables:

```text
TEST_FUNCTION_ADDRESS=00401140
BUILD_EXTENSION=0
RUN_LOCAL_GIT=1
RUN_GITHUB_INGEST=1
RUN_RENAME_APPLY=1
RUN_ALL_FUNCTION_SEARCH=1
RUN_FULL_MATRIX=1
```

`RUN_RENAME_APPLY=1` mutates only the temporary imported project created by the script, and then
runs `undo-names` against the generated undo log. `RUN_GITHUB_INGEST=1` performs a public GitHub
HTTP source ingest. `RUN_LOCAL_GIT=1` creates and ingests a temporary local git repository.

## Basic Shape

Program commands use the script as a `-postScript` on a processed program:

```sh
analyzeHeadless PROJECT_DIR PROJECT_NAME \
  -process PROGRAM_NAME \
  -postScript EmbeddingBsimHeadless.java \
  --command COMMAND \
  --db /path/to/embedding-db \
  [command arguments]
```

Database-only commands use the same script as a `-preScript`:

```sh
analyzeHeadless PROJECT_DIR PROJECT_NAME \
  -preScript EmbeddingBsimHeadless.java \
  --command COMMAND \
  --db /path/to/embedding-db \
  [command arguments]
```

Use `-postScript` for `ingest-program`, `search-program`, `reverse-search`, `suggest-names`,
`apply-names`, and `undo-names`. Use `-preScript` for `configure-db`, `status`, `ingest-source`,
`remove-data-source`, and `rebuild-vectors`.

When a script argument value begins with a dash, use the `--key=value` form so Ghidra does not
confuse it with another headless option.

## Shared Arguments

Every command uses explicit arguments:

```text
--command COMMAND
--db /path/to/embedding-db
--output /path/to/results.jsonl
--include-bodies
```

`--output` is optional. When it is present, detailed records are written as JSONL. A concise summary
JSON object is always printed to stdout. Full pseudo-C/source bodies are omitted from JSONL unless
`--include-bodies` is present.

## Configure A Database

To run a foreground server and use its URL with `configure-db --server`, see
[Run the embedding server in a terminal](SERVE.md).

To use an existing server, check its platform and fingerprint in the
[deployment recipes](deploy/README.md). Configure the local embedding database and discover
model metadata from the server:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command configure-db \
  --db /data/bsim-embed-db \
  --server http://127.0.0.1:8000
```

If a folder contains `functions.tsv` without `embedding-bsim.properties`, `configure-db`
refuses to configure it. Restore the database metadata or choose a different folder.

Optional overrides:

```text
--model MODEL_ID
--dimension VECTOR_DIMENSION
--api-key-env NAME
```

If `--model` or `--dimension` is omitted, the script calls the server's OpenAI-compatible
`/v1/models` and `/v1/embeddings` endpoints to discover them. Each of these check requests waits
up to 30 seconds for an answer and is not retried. The stored model and dimension must remain
compatible for future use of that database.

During discovery, `--model` must name one of the models the server offers. When the server lists
several models and `--model` is omitted, `configure-db` fails at the `MODELS` stage with an error
that names the models on offer (at most 20, then "and N more"). Providing both `--model` and a
positive `--dimension` keeps the explicit override path: configuration skips discovery and does
not validate the model against the offered list.

`--api-key-env NAME` names the environment variable that holds the server's API key (default
`EBSIM_API_KEY`). The key is sent as `Authorization: Bearer KEY`. It applies to every command in the
run, since ingest and search also call the server. When the run shares a JVM with the Ghidra GUI,
the flag applies to the script's own thread only: the GUI and the MCP server keep their own key
settings while the run is in progress.

Without `--api-key-env`, the default variable `EBSIM_API_KEY` is sent only to `https://` servers
and to `127.0.0.1`, `::1` or `localhost`, never over plain `http://` to another host. To send a key
to a plain-http server on another host, name the variable explicitly; `--api-key-env EBSIM_API_KEY`
counts:

```sh
export TEAM_EMBED_KEY=...   # the token only, without "Bearer "
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command configure-db \
  --db /data/bsim-embed-db \
  --server https://llm.example.org/v1 \
  --model bsim-code-embed \
  --api-key-env TEAM_EMBED_KEY
```

Pure headless runs read keys from environment variables only. A key saved in the Ghidra GUI is not
used. The key never appears in the JSONL output, the summary or the `verify` commands; those show
`$TEAM_EMBED_KEY`. HTTP 401 means the server needs a key (or the variable is unset or wrong); for a
plain-http server on another host without `--api-key-env`, the message says the default variable was
not sent.
HTTP 403 with a key means the key was rejected; without a key, the server refused the request and
may require one. Ingest errors can include authentication guidance. Search errors report the
server endpoint and HTTP status. For HTTP 401 and 403, they also explain how to check or set the key.

If the server check fails, `configure-db` writes an `error` record that names the failed check.
`message` is the plain-language explanation, `stage` is `MODELS` or `EMBEDDINGS`, and `verify`
lists `curl` commands that repeat the check by hand. The embeddings command sends the same probe
request as the check. When the model list check failed, no model id is known yet, so that command
carries a `<model-id>` placeholder: replace it with an id the first command lists.

```json
{"recordType":"error","command":"configure-db","message":"Could not connect to the embedding server at 127.0.0.1:8000. Check that it is running and the address is right.","exceptionClass":"java.net.ConnectException","stage":"MODELS","verify":["curl 'http://127.0.0.1:8000/v1/models'","curl 'http://127.0.0.1:8000/v1/embeddings' -H 'Content-Type: application/json' -d '{\"model\":\"<model-id>\",\"input\":\"int bsim_embedding_probe(void) { return 0; }\\n\",\"truncate_prompt_tokens\":-1}'"]}
```

### Configure with the built-in engine

Use `--engine builtin` with `configure-db` to run the published model locally. This mode excludes
`--server`, `--model`, `--dimension`, `--allow-custom-model` and `--api-key-env`. EBSim uses the
engine settings for startup and stores the running engine's quantization and context in the
database as `ebsim-builtin:<quant>/c<context>`. Later commands use the saved address.
Windows verification runs in CI only.

For an air-gapped run, put the pinned model file, the server archive for your platform, and
any required runtime archives in one folder:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command configure-db \
  --db /data/bsim-embed-db \
  --engine builtin \
  --engine-folder /data/ebsim-engine-files
```

`--engine-folder PATH` must be absolute. Use it on later commands, such as `ingest-program`,
if they need to start the built-in engine with files from that folder.

EBSim checks the folder and the local cache. If files are missing, the command reports their
names and total size. Pass `--allow-download` to authorize downloads for that invocation.
Both `--engine-folder` and `--allow-download` are accepted by every command. Without
`--allow-download`, headless commands use only local files.

#### Isolate built-in engine tests and real checks

Run tests and real-engine checks with these JVM properties or in a disposable VM. Keep the
user's Java preferences and OS engine cache out of the check. Never run `defaults` or edit
preference plists to set up or clean up a check.

| JVM property | Effect |
| --- | --- |
| `ebsim.engine.settingsFile` | Reads engine settings from a UTF-8 properties file. A missing file starts with defaults. Saves atomically replace it with an owner-only file. |
| `ebsim.engine.cacheDir` | Overrides the cache root for downloads, installed artifacts, and launcher run folders. |

Both paths must be absolute and free of symbolic links. Set both to choose the locations
explicitly. With only the settings file, the cache is alongside it with `.cache` appended to
the filename. With only the cache directory, the settings file is `settings.properties` inside
it. Either property takes precedence over the saved cache-folder setting. The launcher uses the
resolved paths and settings from the client. The GUI keeps other plugin preferences in memory
for the isolated session.

For a local check, set the properties before starting `analyzeHeadless` or the GUI. Use the
physical path because temporary directories on macOS can be reached through symbolic links.

```sh
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }\
-Debsim.engine.settingsFile=\"$work/engine.properties\" \
-Debsim.engine.cacheDir=\"$work/cache\" \
-Dapplication.settingsdir=\"$work/ghidra-settings\" \
-Dapplication.cachedir=\"$work/ghidra-cache\" \
-Dapplication.tempdir=\"$work/ghidra-temp\""
```

Wait for the launcher and model server started by the check to stop before removing the scratch
directory. Use a fresh scratch directory for the next independent check.

## Status And Data Source IDs

Inspect database metadata and data sources:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command status \
  --db /data/bsim-embed-db \
  --output /tmp/bsim-status.jsonl
```

The JSONL includes `dataSource` records. Each one contains a `dataSourceId`. Use that exact value
with `remove-data-source` when you want to delete a source from the database.

For a built-in database, the `configure-db` and `status` summaries include an `engine` object
with `address`, `state`, `device`, `build`, and `modelFile`. The state is `running` when a
live launcher has published its endpoint, `stopped` when no endpoint is published, or
`unknown` when local status is unavailable. Unavailable fields are `null`. The object omits
the port and key. Running `status` reads the local publication without contacting the engine
or starting it.

## Embedding Identity

Commands that report identity include these fields in their stdout summary and in the `summary`
record written with `--output`.

| Field | Meaning |
| --- | --- |
| `identity.kind` | `new-empty`, `published`, `custom`, `invalid`, or a legacy state below. |
| `identity.modelId` | Recorded published model ID, or `null`. |
| `identity.inputRule` | Recorded input preparation rule and token cap, or `null`. |
| `identity.verifiedOn` | Date the database identity was verified, or `null`. |
| `identity.verifiedBy` | EBSim version that verified the database identity, or `null`. |
| `identity.server.verdict` | Server fingerprint verdict, or `not-checked` when no verdict is available. |
| `identity.server.severity` | Decision severity, or `null` when no decision is available. |
| `identity.server.message` | Explanation of the server decision, or `null`. |
| `cutInputs` | Number of inputs shortened to fit, reported at the top level by both ingest commands and `rebuild-vectors`. |
| `identity.storedRows` | Number of stored rows examined by the legacy scan, or `null` when no scan is available. |
| `identity.differingBodies` | Number of scanned bodies that differ after trimming, or `null` when no scan is available. |
| `identity.rebuildRunning` | Whether the database has a rebuild lock. |
| `identity.backupPresent` | Whether the pre-rebuild vector backup exists. |
| `identity.remedy` | Partial rebuild command, present for `legacy-differing`. |

`status` inspects the database without contacting the server. In a fresh headless run,
`identity.server.verdict` is `not-checked`. A shared JVM can report a cached verdict. `status`
can save local legacy scan counts and leaves the stored vectors and recorded identity intact.
`reverse-search` uses stored vectors and reports a cached verdict when available. It works
without a reachable embedding server.

`configure-db`, `ingest-program`, `ingest-source`, `search-program`, `suggest-names`, and
`rebuild-vectors` report their server checks in `identity.server.verdict` when a verdict is
available. `suggest-names` checks only when it has candidates to search. `apply-names` uses the
same planning check when needed. Its summary contains no `identity` object. An identity refusal
produces an `error` record with `stage` set to `IDENTITY`.

For a 1.3.x database with stored rows and no recorded identity, run `status` to scan the bodies.

- `legacy-clean` means every scanned body already matches the current trimming rule. A matching
  `search-program` or ingest can record the identity without rebuilding.
- `legacy-differing` means some bodies change after trimming. Before ingesting, use
  `--command rebuild-vectors --apply --only-differing` with the model that built the database.
- `legacy-unscanned` means the database has no current scan result. Run `status` again once the
  database is available for scanning, then follow the reported state.

Use `--command rebuild-vectors --apply` to re-embed all rows. Pass `--allow-custom-model` when
you consent to recording a verified custom model during configuration, ingest, or rebuild. For a
legacy ingest or a rebuild with `--only-differing`, use it only if that model built the existing
vectors.

The default input cap is 32767 tokens. The built-in engine uses its saved context minus one,
so a database configured for 8192 tokens has an input cap of 8191. `cutInputs` counts inputs
actually shortened to fit the cap.

## Ingest The Current Program

Decompile non-stub functions in the current program, embed the pseudo-C, and append missing records:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command ingest-program \
  --db /data/bsim-embed-db \
  --min-tokens 12 \
  --output /tmp/ingest-program.jsonl
```

`--min-tokens` is optional and defaults to `0`. It filters out very small decompiled functions
before embedding.

## Ingest C/C++ Source

GitHub source ingest is HTTP-only. It does not use the user's personal `git` configuration.

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command ingest-source \
  --db /data/bsim-embed-db \
  --source-kind github \
  --source https://github.com/vim/vim \
  --ref master \
  --output /tmp/ingest-vim.jsonl
```

Local source directory:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command ingest-source \
  --db /data/bsim-embed-db \
  --source-kind local-dir \
  --source /src/openssl \
  --label openssl/local-dir \
  --output /tmp/ingest-openssl-dir.jsonl
```

Local git repository or bare mirror:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command ingest-source \
  --db /data/bsim-embed-db \
  --source-kind local-git \
  --source /mirrors/project.git \
  --ref HEAD \
  --label project/mirror \
  --output /tmp/ingest-project-git.jsonl
```

`local-git` is the only source mode that invokes `git`, and only because it is explicitly selected.

Optional source-ingest arguments:

```text
--label NAME
--max-file-bytes N
```

`--label` controls the repository/display name for local directories and local git repositories.
The default maximum source file size is 2 MB. Source parsing is limited to C/C++ style extensions.

## Search Current Program Functions

Search all current-program functions against the database:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command search-program \
  --db /data/bsim-embed-db \
  --scope all \
  --top-n 10 \
  --match-scope name-sources-non-current \
  --min-match-tokens 12 \
  --output /tmp/search-all.jsonl
```

Search one function by entry address:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command search-program \
  --db /data/bsim-embed-db \
  --scope address \
  --address 00401230 \
  --top-n 20 \
  --match-scope all \
  --output /tmp/search-address.jsonl
```

Search functions by name:

```sh
--scope name --function FUN_00401230
```

Search filters:

```text
--top-n N
--match-scope all|name-sources|source|pseudo-c|other-binary|non-current|name-sources-non-current
--min-match-tokens N
--match-filter TEXT
```

`--match-filter` checks match metadata such as origin, function name, repository, file path,
program name, executable MD5, architecture, compiler, and source location.

## Reverse Search A Stored Function

Search from a stored function already in the database:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command reverse-search \
  --db /data/bsim-embed-db \
  --stable-id SOURCE_STABLE_ID \
  --top-n 25 \
  --match-scope name-sources-non-current \
  --output /tmp/reverse.jsonl
```

Use `status`, prior search output, or ingest output to obtain stable IDs.

## Suggest Stored-Match Names

Produce rename candidates without mutating the program:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command suggest-names \
  --db /data/bsim-embed-db \
  --min-binary-tokens 12 \
  --min-match-tokens 12 \
  --min-similarity 0.70 \
  --source-mode all \
  --mutual-top all \
  --output /tmp/name-suggestions.jsonl
```

Rename filters:

```text
--min-binary-tokens N
--min-match-tokens N
--min-similarity FLOAT
--min-margin FLOAT
--match-filter TEXT
--source-mode all|source|other-binary
--mutual-top all|yes|no
--overwrite-existing-names
```

By default, existing analyst-defined names are preserved.

Use `--min-margin` with `suggest-names` or `apply-names` to require a lead over the next
distinct name source in the selected scope. The value must be between 0 and 1. A missing
runner-up or a tie produces no suggestion. The minimum match size, text and mutual-top filters
apply to the winner after the comparison. The JSONL candidate records include
`runnerUpStableId`, `runnerUpSimilarity` and `margin`. Pass at most one of `--min-margin` and
`--min-similarity`. When both options are omitted, these commands use a minimum similarity of
0.70.

## Apply Names

Apply rename candidates non-interactively:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command apply-names \
  --db /data/bsim-embed-db \
  --apply \
  --undo-log /data/bsim-embed-db/rename-undo/sample.jsonl \
  --min-binary-tokens 12 \
  --min-match-tokens 12 \
  --min-similarity 0.75 \
  --source-mode all \
  --mutual-top yes \
  --output /tmp/apply-names.jsonl
```

`apply-names` fails unless `--apply` is present. It writes a persistent JSONL undo log. Applied
renames also add a plate comment describing the old name, new name, match, similarity, and mutual
top status.

## Undo Applied Names

Restore names/comments from an undo log:

```sh
analyzeHeadless /projects/rev demo-project \
  -process sample.exe \
  -postScript EmbeddingBsimHeadless.java \
  --command undo-names \
  --db /data/bsim-embed-db \
  --undo-log /data/bsim-embed-db/rename-undo/sample.jsonl \
  --output /tmp/undo-names.jsonl
```

Undo only restores a function if its current name still matches the name applied by this plugin.
Later manual renames are skipped.

## Remove A Data Source

First get the exact `dataSourceId`:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command status \
  --db /data/bsim-embed-db \
  --output /tmp/status.jsonl
```

Then remove it:

```sh
analyzeHeadless /tmp/ghidra-headless scratch \
  -preScript EmbeddingBsimHeadless.java \
  --command remove-data-source \
  --db /data/bsim-embed-db \
  --data-source-id 'SOURCE_REPO||example/project|main|https://github.com/example/project' \
  --apply \
  --output /tmp/remove-source.jsonl
```

`remove-data-source` fails unless `--apply` is present. Removal rewrites the persistent function
store and invalidates the derived vector index.

You may also match by exact metadata instead of `--data-source-id`:

```text
--origin GHIDRA_PSEUDO_C --executable-md5 MD5
--origin SOURCE_REPO --repository REPO --reference REF --source-uri URI
```

If metadata matches more than one data source, the command fails and asks you to use
`--data-source-id`.

## JSONL Records

Detailed output records currently use these `recordType` values:

```text
summary
dataSource
searchResult
renameCandidate
renameApplied
dataSourceRemoved
error
```

Ingest commands currently write summary records rather than one JSONL row per ingested function.
`undo-names` currently writes a summary of restored/skipped/failed counts.

If `search-program` cannot embed a query, its `error` record contains `command`, `message`,
and `exceptionClass`. The message identifies the server endpoint and HTTP status or exception
class, and explains that stored-function reverse search is available. A failed server check
during model discovery also includes `stage` and `verify` with the diagnostic commands. If the
server returned an incompatible vector, the message gives the expected and received dimensions.
A failed query aborts the remaining scripts for that program. In a writable project, Ghidra's
normal save still persists changes made by earlier scripts in the same run, even if those scripts
did not explicitly save. Check the error record even when `analyzeHeadless` exits with status zero.

Common fields include:

```text
programName
executableMd5
functionName
entryAddress
sourceOrigin
repository
reference
filePath
lineStart
lineEnd
stableId
similarity
mutualTop
tokenCount
nameAuthority
```

For search records, match fields are prefixed with `match`, for example:

```text
matchFunctionName
matchStableId
matchSourceOrigin
matchRepository
matchFilePath
```

## Practical Notes

- Run `configure-db` before any command that needs an existing embedding database.
- Keep one embedding model and dimension per database.
- Use `--match-scope name-sources-non-current` when you want suggestions from source repos and
  other ingested binaries, but not from the current binary itself.
- Use `--include-bodies` only for debugging or downstream tooling that really needs full code text.
- Large searches may build or refresh the Lucene/HNSW vector index before returning results.
- Headless mode has no confirmation dialogs. Mutating commands use explicit flags and persistent
  logs instead.
