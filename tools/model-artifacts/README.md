# model-artifacts

Tools that turn the `BUSTA-IFCE-Qwen3-0.6B` checkpoint into the GGUF files EBSim downloads
(F16 and Q8_0), check them against the reference model, pick the default download, and write
the `manifest.json` every consumer verifies against.

This directory is a standalone uv project. It is excluded from the extension zip
(`build.gradle`) and has its own CI job (`tools-python` in `.gitlab-ci.yml`).

## Workflow

Each step is its own command; each reads the previous step's outputs from `out/` (ignored by
git) and refuses inputs that do not describe the same files. The commands are console scripts
named `ma-<step>` (`uv run ma-build`, `uv run ma-parity`, ...), so they never clash with other
tools called `build` or `report` on PATH; the text below names a step by its plain name.

| Step | Command | Where | Writes |
| --- | --- | --- | --- |
| 1. Build | `ma-build` | any Mac or Linux host with the checkpoint | both GGUF files, `build-manifest.json` |
| 2. Parity corpus | `ma-corpus` | macOS with Ghidra | `out/corpus/` |
| 3. Parity | `ma-parity` | where the weights are | `parity.json` |
| 4. Fingerprint | `ma-fingerprint` | where the weights are | `fingerprint.json` |
| 5. Benchmark | `ma-benchmark run`, `ma-benchmark assemble` | Linux build host with the IFCE test split | `benchmark.json` |
| 6. Manifest | `ma-finalize` | anywhere with the outputs | `manifest.json` |
| 7. Report | `ma-report` | anywhere with the outputs | `report.html` |
| 8. Release | `ma-release` (dry run), `ma-release --apply` | anywhere with the outputs | every manifest file, the llama.cpp license and the manifest in one internal GitLab package |

## Rules

- Nothing model-derived (GGUF files, vectors computed from the weights, reports with scores)
  and no benchmark or test data is committed to git. Write outputs outside the repo or under
  an ignored folder.
- Embedding settings everywhere: last-token pooling, L2-normalized, context 32768, dimension
  1024.

## Setup

Install Bash, jq and ripgrep for the deployment acceptance script tests.

```sh
cd tools/model-artifacts
UV_SYSTEM_CERTS=1 uv sync      # UV_SYSTEM_CERTS=1 only behind TLS inspection
uv run pytest
uv run ruff check
uv run ruff format --check
```

## Build the GGUF files

```sh
cd tools/model-artifacts
UV_SYSTEM_CERTS=1 uv run ma-build --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B
```

Outputs go to `out/` (ignored by git); `ma-build` refuses an output folder that git would
track and refuses to overwrite existing GGUF files unless given `--force`. Every step runs in a
staging folder of its own (`out/.staging-<random>`, recorded as `out/.staging`); the files, `build-manifest.json` and `build-log.txt` move into `out/` only after
every check has passed (old manifest removed first, new one written last), so a failed run leaves
the previous build untouched and no manifest ever describes bytes that are not on disk.

Downloads are cached in `~/.cache/ebsim-model-artifacts/<tag>/` (`--cache` to change it; a
leading `~` is expanded). Every run re-checks each cached archive against `pins.toml` and checks
that the source archive's embedded commit equals `pins.toml`'s `commit`. The cache holds only
downloads and per-run folders:

- a download goes to a part file of its own and is renamed into place only after its size and
  SHA-256 verify (cached archives keep normal file permissions);
- each extracted tree, the converter's virtual environment and the build's staging folder are
  per-run folders (`<name>-<random>`), removed when the command finishes, also on failure,
  Ctrl-C or SIGTERM; nothing extracted earlier is reused, and no command removes another run's
  folder, so several commands can share one cache at once.

One build at a time per output folder: `ma-build` holds `<out>/.ma-build.lock` (created
exclusively, removed when the build ends, also on failure, Ctrl-C or SIGTERM). A second build
into the same `--out` stops at once and names the lock file. SIGKILL (`kill -9`), a power loss,
or (very unlikely) a signal in the instant between creating the lock file and arming its removal
can leave it behind: then check that no build is running, delete the file, and run again. (The
SIGTERM handling is installed by the `ma-*` console scripts; calling a module's `main()` from
Python leaves signal handling alone.)

After a crash or SIGKILL, leftovers can be:

- in the cache: per-run folders (`<cache>/<tag>/src-*`, `bin-*-*`, `converter-venv-*`), the
  fixed `src`, `converter-venv` and `bin-*` folders older versions used, and `*.part`
  downloads. Nothing removes them automatically. Delete them by hand, and only when no `ma-*`
  command is running (check with `pgrep -fl ma-` on macOS and Linux, or
  `Get-Process | Where-Object { $_.CommandLine -match 'ma-' }` in PowerShell 7 on Windows). Set
  the cache folder first: the default, or the folder you pass as `--cache`:

  ```sh
  CACHE=~/.cache/ebsim-model-artifacts      # or your --cache folder (macOS, Linux)
  find "$CACHE" -mindepth 2 -maxdepth 2 \( -name src -o -name 'src-*' -o -name converter-venv \
      -o -name 'converter-venv-*' -o -name 'bin-*-*' -o -name '*.part' \) -exec rm -rf {} +
  ```

  ```powershell
  $Cache = "$HOME\.cache\ebsim-model-artifacts"    # or your --cache folder (Windows)
  Get-ChildItem $Cache -Recurse -Depth 1 |
      Where-Object { $_.Name -match '^(src|converter-venv)(-.+)?$|^bin-.+-.+|\.part$' } |
      Remove-Item -Recurse -Force
  ```

- in a build's `--out`: a `.staging-<random>` folder (up to a full F16 GGUF). The next build into
  that `--out` removes it, while it holds the out lock (which proves no other build is using it);
- the out lock file above.

The cache can always be deleted entirely, again only when no `ma-*` command is running; it is
rebuilt on demand, at the cost of downloading the pinned archives again:

```sh
rm -rf "$CACHE"                       # macOS, Linux ($CACHE as set above)
Remove-Item -Recurse -Force $Cache    # Windows ($Cache as set above)
```

The build log and `build-manifest.json` record the per-run folders by their stable names
(`<cache>/<tag>/src`, `<cache>/<tag>/converter-venv`, `out/.staging`), so two builds of the same
inputs record the same commands.

`pins.toml` pins one llama.cpp release tag for converter, quantizer and server: the source
archive (converter and `gguf-py`) with its commit, SHA-256 and gguf version, and the release
asset holding `llama-server` and `llama-quantize` for each OS and architecture with size and
SHA-256.

The converter runs in `<cache>/<tag>/converter-venv`, recreated each run with Python 3.12.14
(`CONVERTER_PYTHON` in `build.py`) and installed with `uv pip sync --require-hashes` from the
committed `converter-requirements.txt`: every package at an exact version with hashes. The
lock names the tag it was compiled for, and `build` refuses a lock for another tag.

To move to a new tag: update every value in `pins.toml` (re-download each asset and check its
digest), then regenerate the lock from the new tag's requirements and set its tag line:

```sh
uv pip compile --universal --generate-hashes --emit-index-url --python-version 3.12 \
  <llama.cpp-TAG>/requirements/requirements-convert_hf_to_gguf.txt -o converter-requirements.txt
# then put "# llama.cpp tag: TAG" at the top and drop local paths from the "# via" comments
```

## Parity corpus

The parity check compares every GGUF file with the reference on real decompiled functions.
They come from open-source C compiled here, so nothing proprietary is involved:

| Project | Version | License | License text in the archive |
| --- | --- | --- | --- |
| [zlib](https://zlib.net) | 1.3.1 | Zlib | `zlib-1.3.1/LICENSE` |
| [Lua](https://www.lua.org) | 5.4.7 | MIT | `lua-5.4.7/doc/readme.html` (License section) |
| [SQLite](https://sqlite.org) (amalgamation) | 3.46.1 | Public domain (SQLite blessing) | header of `sqlite3.c` |

`corpus/sources.toml` pins each archive by URL and SHA-256 and lists the files compiled.
The corpus is derived from these projects' code, so it is generated into `out/corpus/` (ignored
by git) and never committed. Only our own files are committed: `corpus/sources.toml` and the
Ghidra script `corpus/ExportDecompiled.java`.

```sh
cd tools/model-artifacts
export JAVA_HOME=/path/to/jdk-25            # what Ghidra 12.2 needs
UV_SYSTEM_CERTS=1 uv run --group parity ma-corpus \
  --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B --ghidra /path/to/ghidra_12.2_PUBLIC
```

`corpus` compiles each project with `clang -O2` into one shared library, imports all of them
into a throwaway Ghidra project (`analyzeHeadless`), and exports every function's pseudo-C with
the decompiler settings EBSim uses (`FunctionPayloadExtractor`). Token counts use the
checkpoint's tokenizer on the model input (surrounding whitespace stripped, as the reference
does), including the end-of-text token it appends. The seeded selection takes:

- 270 functions of 16 to 2048 tokens;
- 46 longer ones: 15 in (2048, 4096], 15 in (4096, 8192], 10 in (8192, 16384] and 6 in
  (16384, 32767]. Nothing over 32767 tokens is kept, the most `llama-server -c 32768`
  accepts (see [The 32767-token input cap](#the-32767-token-input-cap)); `parity` refuses longer
  inputs before it starts a server;
- 50 fixed queries: the original C source of 40 short and 10 long corpus functions, cut from the
  source file with clang's AST, so every query's decompiled match is in the corpus.

Outputs: `out/corpus/corpus.jsonl`, `queries.jsonl` and `corpus-info.json` (projects, licenses,
compiler, Ghidra version, selection settings, counts and the SHA-256 of both files). Building
the corpus is macOS-only as written (the parity check runs where the weights are).

## Parity check

```sh
cd tools/model-artifacts
UV_SYSTEM_CERTS=1 uv run --group parity ma-parity --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B
```

`parity` needs the `build` outputs in `out/` and the corpus in `out/corpus/`. It:

1. checks the checkpoint is the one the files were built from (`model.safetensors` SHA-256 in
   `build-manifest.json`), that the manifest lists exactly one F16 and one Q8_0 file (no
   fewer, no others, so the check cannot pass by comparing less), and that both corpus files
   match `corpus-info.json`;
2. embeds every function and query with the reference: sentence-transformers at fp32 on the CPU
   (`--device mps` is possible), `max_seq_length` 32768, one input at a time. The vectors are
   cached in `out/parity-reference.npz`, keyed by the input texts, the checkpoint's SHA-256,
   the device and the installed sentence-transformers, transformers and torch versions;
3. for each GGUF file in `build-manifest.json`: re-checks its size and SHA-256 right before
   serving it, starts the pinned `llama-server` from just-verified release assets (a build
   with parts, such as a CUDA build, gets its parts unpacked after it in the same folder, never
   replacing a file with other bytes, and on Linux the parts' top folders first on
   `LD_LIBRARY_PATH`; `ma-benchmark` and `ma-fingerprint` start their servers the same way) with
   `--embedding --pooling last -c 32768 -b 32768 -ub 32768 -np 1` on the first port in
   8020-8029 that it manages to bind (a port taken in the meantime makes the server log a bind
   failure, and the next port is tried; ready means `/health` answers and the server's own log
   says it listens on that port), sends each input on its own in EBSim's request shape
   (`/v1/embeddings` with `truncate_prompt_tokens: -1`), and stops the server. The input sent
   is the model input: surrounding whitespace stripped, because sentence-transformers strips it
   before tokenizing and llama-server does not. Parity checks, input by input, that this rule
   gives exactly the tokens the reference embeds, and fails a file whose server token count
   differs from the reference on any input (the ids are listed);
4. computes per-input cosine (mean and minimum, overall and over inputs longer than 2048
   tokens) and, for the 50 queries ranking the corpus on each side, top-1 and top-10 agreement;
5. writes `out/parity.json` and exits with:

   - 0 when both files meet their thresholds;
   - 1 when the check ran and a file missed a threshold (`parity.json` says which);
   - 2 on a usage or environment error: bad arguments, a missing or inconsistent input, a
     server that cannot start or answer, or any unexpected exception. No `parity.json` is
     written, so a stale verdict is never refreshed by a run that could not finish.

The thresholds:

| File | Minimum cosine | Top-1 kept |
| --- | --- | --- |
| F16 | at least 0.9999 | reported only |
| Q8_0 | at least 0.999 | at least 48 of 50 queries |

`parity.json` also records, per file, the server command, every input's cosine and token count,
the queries whose top-1 moved, any input whose server token count differs from the reference
tokenizer's, and how far the server's vectors are from unit length. Timings are never part of
the result. Server logs go to `out/parity-server-<quant>.log`.

Options for measuring other engine settings (memory, speed) against the same corpus:

- `--server-arg ARG` (repeatable) appends one argument after the production flags; llama-server
  uses the last occurrence of a flag, so `--server-arg=-ub --server-arg=8192` overrides
  `-ub 32768`. Write a value that starts with a dash as `--server-arg=-fa`. The result records
  them under `server_args`, and each file's `server_command` shows the full command.
- `--result PATH` writes the verdict to PATH instead of `out/parity.json`; the server logs go
  next to it as `<result name>-server-<quant>.log`. Use it so a measurement never replaces the
  release's `parity.json`. Its folder must exist; that is checked before the reference step.
- `--max-tokens N` (1 to 32767) sends each input over N tokens as token ids cut the
  reference's way to N (end-of-text kept), as a server started with `-c N+1` needs. A cut
  input's vector is not comparable with the full-length reference, so it is left out of every
  threshold and listed under `cut_inputs` with its cosine; the server's token count for it
  must be N. The cosine statistics skip cut inputs. The Q8_0 top-1 check skips each query
  that was cut or whose reference or served top-1 is a cut input, listed under
  `top1_excluded`, and still allows at most 2 top-1 changes among the queries it checks. The
  reported `top1_kept`, `top1_lost` and top-10 agreement use every vector as served, as a
  search would. The result records `max_tokens` (null without the option). An option that
  cuts every input stops with an error before any server starts.
- A smaller context needs both flags: `--server-arg=-c --server-arg=X` together with
  `--max-tokens X-1`. Without `--max-tokens`, the first input of X tokens or more is refused
  with HTTP 400 partway through the run.

```sh
UV_SYSTEM_CERTS=1 uv run --group parity ma-parity --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B \
  --out /path/to/outputs --result /tmp/parity-c8k.json --max-tokens 8191 \
  --server-arg=-c --server-arg=8192 --server-arg=-b --server-arg=8192 \
  --server-arg=-ub --server-arg=8192 --server-arg=-fa --server-arg=on
```

Whitespace matters. Ghidra's pseudo-C starts with a newline and ends with two. Embedded raw by
`llama-server`, decompiled inputs reach only cosine 0.9955 on average (minimum 0.978) against
the reference, for F16 and Q8_0 alike. Stripped, they match. Any client of these files must
send stripped text to get the reference's vectors; the exact rule is in
[Trimming: the exact rule](#trimming-the-exact-rule).

Expected warning: every reference run (parity, fingerprint, benchmark) prints "The tokenizer you
are loading from ... with an incorrect regex pattern ... This will lead to incorrect
tokenization. You should set the `fix_mistral_regex=True` flag". transformers 4.57.6 prints it
for this checkpoint's tokenizer; it does not apply here. The token-count gates prove it: parity
and fingerprint found 0 inputs whose `llama-server` token count differs from the reference's
(366 corpus inputs, 16 probes). Do not set the flag: it would change the reference's tokens.

## Fingerprint

```sh
cd tools/model-artifacts
UV_SYSTEM_CERTS=1 uv run --group parity ma-fingerprint --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B \
    [--build-out /folder/with/build-manifest.json] [--other-model /path/or/name ...]
```

The probes are `probes/probes.json`: 16 short C snippets written for this toolkit (half
source-style C, half in the style of Ghidra pseudo-C), stored already trimmed because every
client trims its input before embedding. `fingerprint`:

1. reads `build-manifest.json` and the GGUF files from `--build-out` (default: `--out`), and
   checks, as `parity` does, that the manifest lists exactly one F16 and one Q8_0 file and that
   the checkpoint is the one they were built from;
2. embeds the probes with the fp32 reference and rounds the vectors to float32, each value
   written as its shortest float32 decimal;
3. serves each file (size and SHA-256 re-checked first) with the pinned `llama-server` and the
   parity settings, embeds the probes, and checks them with `matches` against the stored
   float32 vectors: every probe at cosine 0.995 or more (`THRESHOLD` in `fingerprint_ref.py`),
   and the same token count as the reference. F16 and Q8_0 are one identity, so both must
   match;
4. embeds the probes with each `--other-model` (a different sentence-transformers model) and
   requires that it does not match; a model of another dimension is rejected by the dimension
   check;
5. writes `out/fingerprint.json` (per-file and per-model cosines, probe token counts, the
   fingerprint and whether everything passed). `finalize` takes the fingerprint from this file;
   `build-manifest.json` stays the build's own record and is never modified.

Exit codes follow `parity`: 0 pass, 1 a file did not match or another model did, 2 the check
could not run. Server logs go to `out/fingerprint-server-<quant>.log`. Hugging Face models can
be given as a local snapshot folder; set `HF_HUB_OFFLINE=1` to keep the run offline.

The threshold was 0.999 in the approved design. The lead lowered it to 0.995 (#15) after the
correct Q8_0 file reached a minimum probe cosine of 0.99956 on the CPU build and only 0.99911 on
the benchmark's hybrid CUDA and CPU build. The base model before fine-tuning
(`Qwen/Qwen3-Embedding-0.6B`) scores 0.20, so 0.995 still rejects it by a wide margin. At 0.995
the fingerprint identifies the vector space, not the file: lower quantizations of this checkpoint
would likely match too. The manifest's SHA-256 is the file check.

## Benchmark and default choice

Run on the Linux build host that holds the IFCE test split. The test data,
its vectors and its text stay on that machine, and only `out/benchmark.json` (scores and run
metadata) leaves it. The VM run uses the paper's environment (`~/ifce-eval/.venv`, which has
sentence-transformers, torch and datasets) with `tools/model-artifacts/src` on `sys.path`:

```sh
python -I -c 'import sys; sys.path.insert(0, sys.argv.pop(1)); from model_artifacts.benchmark import cli; cli()' \
    tools/model-artifacts/src run --engine reference \
    --test-set ~/ifce-eval/decompiled_summaries_TEST_copy_idd --checkpoint /path/to/BUSTA-IFCE-Qwen3-0.6B \
    --out WORK/out --cache WORK/cache       # then F16, Q8_0, reference-2048; then: assemble --out WORK/out
```

`out` must hold `build-manifest.json` and both GGUF files (or pass `--build-out`). Each
`run --engine` first removes that engine's earlier `scores-<engine>.json`, then writes a new one.
`assemble` (also `--build-out`) checks that every engine ranked the same query ids and that every
scores file comes from one run: the checkpoint the GGUF files were built from, one test set (same
arrow files and rows) and, for F16 and Q8_0, exactly the files in `build-manifest.json`. A
scores file left from another run is refused. Then it writes `benchmark.json`.

- Metric: exactly `~/ifce-eval/eval_ret.py` (the paper's evaluation): every test row's source
  and decompilation form one pool of 2N candidates, the query's own entry is excluded, and the
  rank is 1 plus the candidates scoring strictly above the paired target. Both directions,
  MRR, R@1 and R@10, plus each query's reciprocal rank keyed by the row's `function_id`.
- Engines: `reference` (fp32 sentence-transformers, `max_seq_length` 32768), `F16` and `Q8_0`
  (the pinned CUDA `llama-server`, `cuda-12.8` in `pins.toml`, with the parity settings, one
  input per request), and `reference-2048` (the paper's 2048-token setting, a sanity check
  against the published Decomp-to-Src MRR 0.4104, not part of the rule).
- Inputs are trimmed for every engine, and capped at 32767 tokens for `llama-server` (see
  [The 32767-token input cap](#the-32767-token-input-cap)).
- Default rule: `decide_default` on the Decomp-to-Src reciprocal ranks of F16 and Q8_0. The
  same comparison for Src-to-Decomp is reported as information only.
- Fingerprint on CUDA: each server also embeds the 16 probes; `fingerprint_cuda` records the
  minimum cosine against the fp32 CPU reference vectors and flags any below 0.9993 (a review
  level, not the 0.995 match threshold).
- Shared GPUs: the engine picks the GPU with the most free memory and refuses to start below
  `--min-free-gib`. The reference caps its own GPU memory (`--gpu-mem-gib`, default 5), runs
  inputs up to `--gpu-max-tokens` (4096) on the GPU with the memory-efficient attention
  kernel only, and longer inputs on the CPU (fp32). With the production settings `llama-server`
  needs about 8.4 GB on one GPU (3.7 GB is the 32768-token compute buffer); with less free,
  llama.cpp's automatic fit keeps only some layers on the GPU and runs the rest on the CPU, so
  the benchmark adds `-t 4 --poll 0` (`--server-threads`) to keep CPU use modest.
- Delete the work folder afterwards (`vectors-<engine>.npy` there are test-data derived).

## The 32767-token input cap

`llama-server` started with `-c 32768` refuses any prompt of 32768 tokens or more: HTTP 400
with `exceed_context_size_error`, even for a prompt of exactly 32768 tokens, and it ignores
`truncate_prompt_tokens`. The reference (sentence-transformers) instead truncates such an input
to 32768 tokens, keeping the end-of-text token.

So the benchmark sends an input over 32767 tokens as token ids, truncated the reference's way to
32767: one token fewer than the reference embeds. On the IFCE test split that is 17 of 59000
inputs (all decompilations). **Every EBSim client of `llama-server` must cap its inputs at 32767
tokens the same way** (context minus one, end-of-text kept), or long functions get an HTTP error
instead of an embedding. This is carried to embedding-identity (#17) and the built-in engine
(#12).

## Trimming: the exact rule

Every input is embedded trimmed, exactly as sentence-transformers trims it before tokenizing:
Python `str.strip()` with no argument (`parity.model_input`). It removes, at both ends, every
character for which Python's `str.isspace()` is true. Those are exactly these 29 code points:

```text
U+0009 U+000A U+000B U+000C U+000D U+001C U+001D U+001E U+001F U+0020 U+0085 U+00A0
U+1680 U+2000 U+2001 U+2002 U+2003 U+2004 U+2005 U+2006 U+2007 U+2008 U+2009 U+200A
U+2028 U+2029 U+202F U+205F U+3000
```

Nothing else is changed: no inner whitespace, no normalization. Java's `String.trim()` removes
every code point up to U+0020 and none above, so it differs both ways: it also removes control
characters Python keeps (U+0000 to U+0008, U+000E to U+001B) and keeps U+0085, U+00A0, U+3000
and the other whitespace above U+0020. Java's
`String.strip()` (`Character.isWhitespace`) is close but leaves U+0085, U+00A0, U+2007 and
U+202F. A Java client (embedding-identity #17) must strip exactly the set above, for example
`Character.isWhitespace(c) || c == 0x85 || c == 0xA0 || c == 0x2007 || c == 0x202F` over the
leading and trailing code points.

## Final manifest

```sh
cd tools/model-artifacts
uv run ma-finalize --build-out /folder/with/the/outputs
```

`finalize` reads `build-manifest.json` and both GGUF files from `--build-out`, plus `parity.json`,
`fingerprint.json` and `benchmark.json` (each defaults to `--build-out`; `--parity`,
`--fingerprint` and `--benchmark` take other paths) and `pins.toml`, and writes
`manifest.json` to `--out` (default `--build-out`):

- both model files with name, kind, format, quant, size and SHA-256 from `build-manifest.json`,
  their bytes re-hashed here;
- every `llama-server` release asset in `pins.toml` (each OS, architecture and variant: `cpu`,
  `cuda-12.8` for linux/x64 or `cuda-12.4` for windows/x64) by asset name, size and SHA-256,
  each followed by its parts (the CUDA runtime archive of a CUDA build) as `server-part`
  entries;
- the fingerprint from `fingerprint.json`: the 16 probes, float32 vectors and threshold 0.995;
- `default_model_file`: the file `benchmark.json`'s decision chose;
- with `--with-checkpoint`, `hf_checkpoint` describes the safetensors archive. Finalize
  verifies its bytes and checks that the original build recorded the pinned weights digest;
- the llama.cpp tag and gguf version.

It refuses (exit 2, nothing written, an earlier `manifest.json` removed) a failed parity or
fingerprint check, a result measured on other bytes than the built files, probes other than
`probes/probes.json`, a fingerprint made at another threshold, a benchmark default that is not a
built file, or a build from another llama.cpp tag than `pins.toml`. The written file is read back
with `load_manifest` before it replaces anything.

## Prepare the original checkpoint archive for v3

Use the original batch-512 checkpoint and its matching GGUF build outputs. The seed42 and
seed43 reruns have different weights. Keep the release folder and scratch outside the checkout.

1. Run `shasum -a 256 "$CHECKPOINT/model.safetensors"` and compare it to
   `checkpoint.model_safetensors_sha256` in the original `build-manifest.json`. Stop if the
   digest differs or the original build, parity, fingerprint or benchmark evidence is missing.
2. Check `modules.json` for the root Transformer, `1_Pooling` and `2_Normalize`. The pooling
   config selects the last token and the stateless Normalize module has an empty directory.
   Check that `config_sentence_transformers.json` has `default_prompt_name` set to `null`.
   The pinned checkpoint's tokenizer configuration needs no `chat_template.jinja` for
   inference. The file list below contains only the inference files, license and notice.
3. Confirm the archive contents and attribution with the release owner. The backup's model
   card identifies the checkpoint and its Qwen base model as Apache-2.0. Save the canonical
   [Apache-2.0 license text](https://www.apache.org/licenses/LICENSE-2.0.txt) as
   `$SCRATCH/LICENSE`. The `NOTICE` below retains the model card's attribution and base model.
4. From `tools/model-artifacts` after `uv sync`, save this script as `$SCRATCH/pack.py`. It
   emits a USTAR archive with sorted member paths, owner and group 0, directory mode `0755`,
   file mode `0644` and mtime 0. The gzip wrapper uses level 6, an empty filename and mtime 0.

```python
import gzip
import hashlib
import io
import os
import stat
import sys
import tarfile
import zlib
from contextlib import contextmanager
from pathlib import Path

checkpoint = Path(sys.argv[1])
license_file = Path(sys.argv[2])
root = "BUSTA-IFCE-Qwen3-0.6B"
notice = (
    b"BUSTA-IFCE-Qwen3-0.6B\n"
    b"Developed by The MITRE Corporation. Authors: Eric Wolos and Michael Doyle.\n"
    b"Fine-tuned from Qwen/Qwen3-Embedding-0.6B.\n"
    b"The checkpoint and base model are licensed under Apache-2.0 (see LICENSE).\n"
)
directories = {"", "1_Pooling", "2_Normalize"}
files = {
    "1_Pooling/config.json",
    "added_tokens.json",
    "config.json",
    "config_sentence_transformers.json",
    "merges.txt",
    "model.safetensors",
    "modules.json",
    "sentence_bert_config.json",
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "vocab.json",
}


@contextmanager
def open_directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_regular_file(path, parent=None):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as error:
        raise SystemExit(f"Expected a regular file: {path}: {error.strerror}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"Expected a regular file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as source:
            yield source, info.st_size
    finally:
        os.close(fd)


with open_regular_file(license_file) as (source, _):
    license_bytes = source.read()
if hashlib.sha256(license_bytes).hexdigest() != (
    "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
):
    raise SystemExit("Unexpected Apache license bytes")

print(sys.version.split()[0], "zlib", zlib.ZLIB_RUNTIME_VERSION, file=sys.stderr)
with (
    open_directory(checkpoint) as checkpoint_fd,
    open_directory("1_Pooling", checkpoint_fd) as pooling_fd,
    open_directory("2_Normalize", checkpoint_fd),
    gzip.GzipFile(
        filename="", mode="wb", compresslevel=6, mtime=0, fileobj=sys.stdout.buffer
    ) as compressed,
    tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive,
):
    included_text = {"LICENSE": license_bytes, "NOTICE": notice}
    for name in sorted(directories | files | included_text.keys()):
        member = tarfile.TarInfo(f"{root}/{name}" if name else root)
        member.uid = member.gid = member.mtime = 0
        member.uname = member.gname = ""
        member.mode = 0o644
        if name in directories:
            member.type = tarfile.DIRTYPE
            member.mode = 0o755
            archive.addfile(member)
        elif name in included_text:
            data = included_text[name]
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        else:
            prefix, _, basename = name.rpartition("/")
            parent = pooling_fd if prefix else checkpoint_fd
            with open_regular_file(basename, parent) as (source, size):
                member.size = size
                archive.addfile(member, source)
```

Run this block in Bash from `tools/model-artifacts`. Pack twice on the same host and record the
Python and zlib versions printed by the script. The subshell keeps failure handling local to
the block.
The v3 archive was packed with CPython 3.12.14 and zlib 1.2.12.

```sh
(
  set -euo pipefail
  umask 077
  asset=BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz
  uv run python "$SCRATCH/pack.py" "$CHECKPOINT" "$SCRATCH/LICENSE" > "$RELEASE_DIR/$asset"
  uv run python "$SCRATCH/pack.py" "$CHECKPOINT" "$SCRATCH/LICENSE" > "$SCRATCH/$asset"
  size=$(wc -c < "$RELEASE_DIR/$asset" | tr -d '[:space:]')
  printf '%s bytes\n' "$size"
  test "$size" -lt 2147483648
  shasum -a 256 "$RELEASE_DIR/$asset" "$SCRATCH/$asset"
  cmp "$RELEASE_DIR/$asset" "$SCRATCH/$asset"
  expected=$(uv run python -c 'import tomllib; print(tomllib.loads(open("pins.toml").read())["hf_checkpoint"]["weights_sha256"])')
  weights=$(tar -xOzf "$RELEASE_DIR/$asset" BUSTA-IFCE-Qwen3-0.6B/model.safetensors | shasum -a 256)
  if [ "${weights%% *}" != "$expected" ]; then
    printf '%s\n' 'Archived model.safetensors SHA-256 differs from pins.toml' >&2
    exit 1
  fi
  tar -tvzf "$RELEASE_DIR/$asset"
)
```

Compare the members to the allowlist in `pack.py`. Each file must be regular and live under
`BUSTA-IFCE-Qwen3-0.6B/`. Leave the model card and comparison image, optimizer state, pickle,
training data, hidden files, links and credentials outside the archive.

Keep `[hf_checkpoint]` in `pins.toml` with `asset`, `size` in bytes and `sha256` from the archive
and `weights_sha256` from the original weights. The default commands use the v2 inventory.
Copy the two original GGUFs and their `build-manifest.json`, `parity.json`,
`fingerprint.json` and `benchmark.json` into `$RELEASE_DIR` alongside the archive.

```sh
uv run ma-finalize --build-out "$RELEASE_DIR" --with-checkpoint
uv run ma-release --folder "$RELEASE_DIR" --cache "$SCRATCH/release-cache" \
  --with-checkpoint --package-version v3
```

Compare the v3 manifest with the shipped v2 manifest. Removing the optional `hf_checkpoint`
property from v3 must leave the same model metadata, ordered file inventory with server parts,
default and fingerprint. Check the dry run for the internal v3 URLs, the checkpoint just before
`manifest.json`, and the absence of registry conflicts. If the registry listing is unavailable,
the dry run has not checked for conflicts. Keep these exact archive bytes for verification.
Publish only with the owner's approval after the vLLM run passes. The owner approved the
internal v3 publication on 2026-12-01, and v3 was published that day. TEI long inputs remain
unverified. To upload an approved checkpoint release, repeat the dry-run command with `--apply`.

## Report

```sh
uv run ma-report --build-out /folder/with/the/outputs
```

Writes `report.html` next to the outputs (or `--out`): one self-contained page (inline CSS, no
scripts or external assets) with the build facts, the parity table, the fingerprint on CPU and on
the benchmark's hybrid CUDA backend, the benchmark MRR table in both directions with the
bootstrap CI and the default, the 2048-token sanity check, the backend deviation, the input cap
and the manifest's files. It needs a valid `manifest.json`.

## Release (internal GitLab only)

This is a maintainer step for the internal registry. The extension uses the public GGUF
repository and the GitHub release assets by default.

```sh
uv run ma-release --folder /folder/with/the/outputs           # dry run: prints what would happen
GITLAB_TOKEN=... uv run ma-release --folder ... --apply        # uploads
```

Uploads every file `manifest.json` lists, llama.cpp's license and the manifest itself to the
generic package registry of `ifce/ebsim` on gitlab.mitre.org: package
`model-BUSTA-IFCE-Qwen3-0.6B`, version `v2` (`--package-version` for another one). Version `v2`
holds the schema 2 manifest (with the CUDA runtime parts), the only schema `ma-finalize` writes.
Version `v1` is frozen: it holds the schema 1 manifest (no parts) and its 11 files.
A checkpoint release requires `--with-checkpoint` on both commands and an explicit new
`--package-version` on `ma-release`, such as `v3`.
Versions `v1` and `v2` reject checkpoint releases before contacting the registry.

**One base URL.** Every file the manifest names (both GGUF files, the 8 pinned `llama-server`
archives and their 2 CUDA runtime parts) sits in that one package folder, so a client resolves
every manifest file name against one base URL, or against one local folder holding the same
files. For testing the base URL is:

```text
https://gitlab.mitre.org/api/v4/projects/ifce%2Febsim/packages/generic/model-BUSTA-IFCE-Qwen3-0.6B/v2
```

The `llama-server` archives and their parts are mirrored from the pinned llama.cpp release
(`release_url` in `pins.toml`), taken from the download cache (`--cache`, default
`~/.cache/ebsim-model-artifacts`) when a verified copy is there. The MIT license notice must
travel with redistributed binaries, so the release also uploads `llama.cpp-<tag>-LICENSE` from the
pinned source archive (its SHA-256 is pinned in `pins.toml`). The license is not a manifest
entry: clients do not download it, it sits beside the archives for anyone who does.

Upload order: server archives (each followed by its parts in their listed order), the license,
both GGUF files, the optional checkpoint archive, and finally `manifest.json`. The archives and
parts, which server lists each part, and the order of each server's parts must match `pins.toml`.

- A dry run is the default. It re-hashes the GGUFs and any checkpoint against the manifest,
  checks which archives are already cached, lists the package version's existing files anonymously (the
  project is readable without a token), and prints every file with its size, SHA-256, source,
  target URL and action. Nothing is downloaded or uploaded.
- `--apply` needs a writable cache (`--cache`): it downloads missing archives into it.
- `--apply` takes the token from `GITLAB_TOKEN`, or else `glab config get token --host
  gitlab.mitre.org`. It then downloads every archive that is not cached and verifies the size
  and SHA-256 of every file against the manifest and `pins.toml` before uploading anything; a
  mismatch refuses the whole run. The token is sent only as the `PRIVATE-TOKEN` header and is
  never printed, logged or written to a file.
- When a checkpoint needs to be uploaded, `--apply` copies it into a private temporary
  directory and verifies the copy's size and SHA-256 before the first upload. The upload reads
  that copy, so allow temporary disk space for another copy of the checkpoint.
- Existing package version: a file already stored with the same name and SHA-256 is skipped (so
  a run that stopped halfway can be repeated), and a file stored with the same name but another
  SHA-256 refuses the whole run before any upload (the dry run reports it as `CONFLICT` and exits
  2). A new build needs a new `--package-version`.
- Each upload stops the run on an HTTP error, and the size and SHA-256 GitLab reports for the
  stored file must match.
- The only accepted host is gitlab.mitre.org. Public publication is a separate release step.

## Modules

| Module | What it does |
| --- | --- |
| `manifest.py` | `Manifest` dataclasses, `write_manifest` and `load_manifest`. Loading (and writing) validates: sizes above 0, SHA-256 as 64 lowercase hex characters, unique file names, `default_model_file` naming exactly one listed model file, one fingerprint vector per probe, each vector of the model's dimension. Server and server-part files need `os`, `arch` and `variant`, one server per (os, arch, variant); each server-part is listed by exactly one server and shares its platform; only a schema 2 server with parts carries a `parts` key (non-empty, in unpacking order); model files need `quant` and have all three null. Writes schema 2, reads 1 and 2. Errors raise `ManifestError`. |
| `default_rule.py` | `decide_default(f16_rr, q8_rr)` applies the agreed rule to per-query reciprocal ranks keyed by query id: Q8_0 is the default when the paired-bootstrap 95% CI of MRR(F16) minus MRR(Q8_0) contains 0, or when that drop is at most 0.005; otherwise F16. Both inputs must cover the same query ids; each bootstrap draw resamples the same ids for both files. |
| `fingerprint.py` | `matches(reference, candidate, threshold)` compares probe vectors by cosine; the server is the model when every probe reaches the threshold (0.995 in the manifest). |
| `fingerprint_ref.py` | CLI `ma-fingerprint`: the probe reference vectors, the check of both GGUF files and of other models, and the manifest's `fingerprint` section (above). Probe loading, float32 storage and the verdict are pure functions with unit tests. |
| `build.py` | CLI `ma-build`: downloads (or re-verifies cached copies of) the pinned converter, gguf package and `llama-quantize`, installs the locked converter environment, converts the checkpoint to F16, quantizes to Q8_0, checks the GGUF metadata (last-token pooling, dimension 1024, context at least 32768), and writes the files plus `build-manifest.json` (partial: sizes, SHA-256, tool versions, checkpoint digest) and `build-log.txt`, publishing them only after every step passed. |
| `corpus.py` | CLI `ma-corpus`: compiles the pinned open-source projects, decompiles them with Ghidra headless and selects the parity corpus and its 50 queries (above). |
| `benchmark.py` | CLI `ma-benchmark`: the retrieval benchmark and default choice (above). Ranking, pairing, batching, GPU choice, the CUDA fingerprint figures and `benchmark.json` assembly are pure functions with unit tests. |
| `parity.py` | CLI `ma-parity`: the reference-versus-`llama-server` comparison (above). The statistics and threshold checks are pure functions with unit tests on synthetic vectors. |
| `finalize.py` | CLI `ma-finalize`: the final `manifest.json` (above), with every consistency check unit-tested on small fixtures. |
| `report.py` | CLI `ma-report`: renders `report.html` (above). |
| `release.py` | CLI `ma-release`: the internal GitLab upload of every manifest file plus llama.cpp's license under one base URL (above), dry run unless `--apply`. URL building, the plan, download verification, the existing-version check and the upload are unit-tested with a fake HTTP layer and a fake download. |

## Manifest layout

```json
{
  "schema_version": 2,
  "model": {"id": "BUSTA-IFCE-Qwen3-0.6B", "dimension": 1024, "pooling": "last",
            "normalize": true, "context_length": 32768},
  "llama_cpp_tag": "b12651",
  "gguf_version": "0.19.0",
  "files": [
    {"name": "BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf", "kind": "model", "format": "gguf",
     "quant": "Q8_0", "size": 639150848, "sha256": "<64 hex>", "os": null, "arch": null,
     "variant": null},
    {"name": "llama-b12651-bin-macos-arm64.tar.gz", "kind": "server", "format": "tar.gz",
     "quant": null, "size": 16644358, "sha256": "<64 hex>", "os": "macos", "arch": "arm64",
     "variant": "cpu"},
    {"name": "llama-b12651-bin-win-cuda-12.4-x64.zip", "kind": "server", "format": "zip",
     "quant": null, "size": 358031654, "sha256": "<64 hex>", "os": "windows", "arch": "x64",
     "variant": "cuda-12.4", "parts": ["cudart-llama-bin-win-cuda-12.4-x64.zip"]},
    {"name": "cudart-llama-bin-win-cuda-12.4-x64.zip", "kind": "server-part", "format": "zip",
     "quant": null, "size": 391443627, "sha256": "<64 hex>", "os": "windows", "arch": "x64",
     "variant": "cuda-12.4"}
  ],
  "fingerprint": {"probes": ["..."], "vectors": [[0.0]], "threshold": 0.995},
  "default_model_file": "BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf"
}
```

Files are listed by name only. Every listed file, models, `llama-server` archives and their
parts alike, resolves against ONE configurable base URL or ONE local folder holding all of them,
so switching hosts changes nothing here. `release` puts every file under one such folder (see
[Release](#release-internal-gitlab-only)).

### Contract for consumers (built-in engine #12, embedding-identity #17)

`load_manifest` is the reference reader for validating the file inventory and fingerprint.

- Required keys: `schema_version` (1 or 2; `write_manifest` writes 2), `model` (`id`,
  `dimension`, `pooling`, `normalize`, `context_length`), `llama_cpp_tag`, `gguf_version`,
  `files`, `fingerprint` (`probes`, `vectors`, `threshold`) and `default_model_file`. Each file
  needs `name`, `kind` (`model`, `server` or, in schema 2, `server-part`), `format`, `quant`,
  `size` and `sha256`; `os`, `arch` and `variant` are always written (null for a model file, all
  three set for a server or server-part file, one server per `os`/`arch`/`variant`).
- Schema 2 can include a top-level `hf_checkpoint` object with a portable `.tar.gz` basename,
  format `tar.gz`, positive byte size and lowercase SHA-256 in `name`, `format`, `size` and
  `sha256`. The Python reader rejects extra checkpoint keys. Omit the key when there is no
  archive. Resolve it against the same base URL.
  Only entries in `files` participate in built-in engine acquisition and default selection.
- File names are used as cache paths. Each `files[].name` must be a single component
  matching `[A-Za-z0-9._+-]+`. Readers refuse `.`, `..`, names ending in a dot, and
  Windows device names such as `CON`, `NUL`, `COM1` and `LPT1` regardless of case or
  extension.
- Parts, one strict rule: only a schema 2 `server` entry may carry a `parts` key, and then it
  is a non-empty list of file names. Every other entry (`model`, `server-part`), every server
  without parts, and every entry of a schema 1 manifest has no `parts` key at all: an empty
  list or null is refused, not read as "none". A server without the key has no parts.
- Each listed part name is a `server-part` entry in `files`; each `server-part` is listed by
  exactly one server (once) and has its server's `os`, `arch` and `variant`, and `quant` null.
  A server-part does not count against one server per platform. A schema 1 manifest has no
  `server-part` entries.
- Unpacking: a client downloads and verifies the server archive and all its parts, then unpacks
  the server archive first and each part after it in the listed order, all into one folder.
  Only the order inside `parts` determines unpacking order. The order of entries in `files`
  carries no meaning.
- Archive validation: check every archive of the set (the server and all its parts) before
  creating the unpack folder, and refuse the whole set if any member fails. The entire set
  shares a budget of 20 times the sum of the verified compressed archive sizes and 100,000
  tar headers or zip entries. A member may declare at most 8 GiB. Tar extension records count
  toward both budgets and may hold at most 64 KiB each. Trailing tar padding after the first
  zero block may occupy at most 64 KiB. Check names as stored, before any archive library
  rewrites them:
  - zip: the name in the central directory, decoded as UTF-8 when general purpose bit 11 is
    set (a name so flagged that is not valid UTF-8 refuses the set; report the member's index)
    and as CP437 otherwise. Ignore the Unicode Path extra field (0x7075) and refuse a member
    whose library name differs from the stored one (Python cuts a name at a NUL, turns `\`
    into `/` on Windows and reads that extra field).
  - tar: the pax `path` record if present, else a GNU long name (`L`) record, else the ustar
    `prefix` and `name` fields joined by `/`; for a link target, the pax `linkpath`, a GNU long
    link (`K`) or the `linkname` field. Decode as strict UTF-8 (otherwise refuse). A ustar field
    or GNU record ends at its first NUL and may hold only NULs after it; a NUL anywhere else,
    or anywhere in a pax value, refuses the set. A name ending in `/` refuses the set unless
    the member's stored type is a folder (`5`); Python reads an old-style regular file (type
    NUL) ending in `/` as a folder and drops trailing slashes.

  A member's path is its stored name less one trailing `/` that marks a folder. Split it on
  `/`. Every component must:
  - match `^[A-Za-z0-9._+-]+$`, ASCII only (so no empty component from a leading, repeated or
    trailing `/`, no backslash, space, `:` or other character, and no non-ASCII letter);
  - not be `.` or `..`, and not end with a dot;
  - not be a Windows device name in any case, alone or followed by a dot and anything (an
    extension): `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0` to `COM9`, `LPT0` to
    `LPT9`. The part before the first dot is compared (so `nul.tar.gz` and `com0.dll` are
    refused, `CONSOLE.dll` and `com10.dll` are not); the superscript forms (`COM¹`) are
    already outside the allowlist.

  Also refuse:
  - two paths in the set, or two folder prefixes of paths, that differ only by ASCII case
    (`x.so` and `X.so`), even with identical bytes;
  - special tar members, including contiguous files (stored type `7`) and sparse files, and
    zip symlinks. Tar members can be regular files (stored type NUL or `0`), folders,
    symlinks or hardlinks. Folders and links must have size zero in both the stored header
    and any pax size override;
  - a tar symlink unless its target text is one component that passes the rules above (no
    `/`) and names exactly a member in the link's own folder of the same archive which is a
    regular file, or a symlink that by this same rule resolves, without a cycle, to a regular
    file; a symlink's position in the archive does not matter, since it is followed only after
    the set is unpacked;
  - a tar hardlink unless every component of its target text passes the rules above (so no
    leading, trailing or repeated `/` and no `./`) and the text equals exactly the path of a
    regular file member listed earlier in the same archive and in the link's own folder;
  - a path listed twice in one archive when either listing is a link;
  - a path that is a folder member in one place and a file or link member in another, and a
    member whose path passes through a file or link member of any archive in the set (that
    member's path is a proper prefix of this one's).

  Validation errors identify the archive and member. Write each member at its exact path; no
  folding is needed, because the rules above leave no two spellings of one path.
- Overlapping paths: if two archives hold the same path (exact text, after the checks
  above), accept identical contents and refuse different contents before unpacking. Report
  the path and both archives. For links at the same path, compare their kind and target.
  The pinned b12651 parts share no file paths with their servers.
- Starting the server, per OS (the manifest stays as it is):
  - Linux: whatever starts `llama-server` prepends each part's unpacked top folder (a member's
    first path component; the unpack folder itself for a member at the archive root) to
    `LD_LIBRARY_PATH`, parts in their listed order, ahead of any value already set, so the
    bundled CUDA runtime wins over a system CUDA. Needed because the server unpacks under
    `llama-b12651/` and its libraries look only beside themselves (`RUNPATH $ORIGIN`), while
    the runtime unpacks under `cudart-llama-b12651-bin-ubuntu-cuda-12.8-x64/`.
  - Windows: the parts are flat archives, so their DLLs land beside `llama-server.exe`; nothing
    is added to the environment.
  - macOS: the builds have no parts.
- Types: strings are non-empty; `normalize` is a boolean; `schema_version`, `dimension`,
  `context_length` and `size` are integers (never a boolean or a float such as `2.0`), the last
  three above 0; `sha256` is 64 lowercase hex characters; `threshold` is in
  (0, 1]; `default_model_file` names exactly one `model` file.
- Every fingerprint vector value is a finite number (never NaN, infinity or null), and there
  is one vector of `dimension` values per probe. The file is plain JSON (no `NaN` tokens).
- File location: file URL = base URL + `/` + file name, by string concatenation. Keep the base
  URL exactly as configured, including its percent-encoding (the GitLab base contains
  `ifce%2Febsim`; decoding `%2F` breaks the path) and without a trailing slash; do not use
  `URI.resolve(name)` on it, which drops the last path segment (`v2`). From a local folder the
  file is `<folder>/<name>`. Verify `size` and `sha256` before using any file.
- Fingerprint match: a server is this model when, for every probe, the cosine between the
  server's vector for the trimmed probe and the stored vector is finite and at least
  `threshold`. Any non-finite or null value in the server's vectors means no match
  (`fingerprint.matches`).
- Inputs: trimmed by the exact rule above and capped at 32767 tokens for `llama-server -c 32768`.
