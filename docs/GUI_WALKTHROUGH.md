# EBSim GUI walkthrough

This walkthrough follows a manual test of BSimEmbedding in Ghidra on macOS:
installation and activation, database creation, binary similarity search, reverse
search, binary-to-source search, hover suggestions, and rename/undo.

The examples use `/bin/ls`, `/bin/cp`, and the included
[demo source](../examples/search-demo/demo.c). The demo build also works on Linux
with a C compiler and make; the system-binary import instructions below target macOS.

## 1. Install the extension and open a program

Use the extension ZIP built for your Ghidra version. See
[Build And Install](../README.md#build-and-install) to build it yourself.

**macOS prerequisite:** stock Ghidra 12.x for macOS ships without decompiler
native binaries, so the Decompiler panel, and every EBSim feature that uses
pseudo-C, does not work until you build them. Run this once from the Ghidra
install directory:

```sh
support/gradle/gradlew buildNatives
```

It needs the Xcode Command Line Tools (`xcode-select --install`) and, in
`JAVA_HOME`, the JDK that Ghidra runs on: JDK 21 for Ghidra 12.0 and 12.1, JDK 25
for Ghidra 12.2.

1. In Ghidra's main project window, select **File → Install Extensions**,
   add the ZIP, complete installation, and fully restart Ghidra.
2. If no project is open, select **File → New Project...**. In the wizard,
   choose **Non-Shared Project**, then a project location and name, and finish.
3. Select **File → Import File...** and choose `/bin/ls`. Ghidra uses its own
   file chooser, where Cmd+Shift+G has no effect: type `/bin` in the path field
   at the top of the chooser and select `ls`, type the full path in
   **Filename**, or click through the folder list.
4. If Ghidra reports nested files and asks for an import mode, choose **Batch**
   and complete the import. macOS universal executables contain separate
   architecture slices, such as ARM and Intel executables.
5. In the project's file list, rename the executable you will use to something
   recognizable, such as `ls_arm64` or `ls_x86_64`. Rename the executable entry,
   not just its enclosing folder. This makes stored match labels easier to read.
6. Double-click that executable to open the **CodeBrowser**, the window with
   Listing and Decompiler panels.
7. Run **Analysis → Auto Analyze 'ls_arm64'...** (the item names the open
   program), accept the defaults, and wait for analysis to finish. If prompted to analyze on opening, choose **Yes** instead.
8. Open **Window → Functions** and confirm functions are listed.

Importing a file and analyzing it are separate steps. EBSim ingests functions
Ghidra has already identified; an unanalyzed program can produce an ingest count
of zero. `ls` is suitable for this test once analyzed.

## 2. Enable the plugin in the CodeBrowser

The first time the CodeBrowser opens after the install, Ghidra shows
**New Plugins Found!** ("New extension plugins detected. Would you like to
configure them?"). You can answer **No** and use the steps below.

In the **CodeBrowser**, select **File → Configure**. Open the individual plugin
list using **Configure** for **Ghidra Core**, then find the **Search** category.
Make sure **Embedding BSim Search** / `EmbeddingBSimSearchPlugin` is checked (it
may already be enabled) and save the tool configuration. Searching the plugin
list for `Embedding` can help.

The activation category is **Ghidra Core → Search**; the actions appear under
the **BSim** menu. Installing an extension makes its files available, while
enabling the plugin configures the tool that uses it.

## 3. Set up an embedding database

Open **BSim → Embedding → Set Up Embedding BSim...**. Closing the guide you
opened from the menu before **Finish** leaves your database settings and
eligibility for the automatic offer as they were.

The next action that needs a database checks for an active database. If there
is none, it offers the project default if available. If you still need a
database, the tool opens the guide automatically once during its lifetime. After that offer,
or if you chose **Don't show again**, the action offers **Configure Database**
instead. **Don't show again** saves the choice in the Ghidra tool options.
You can still open the guide from the menu.

1. Choose where the model will run. Ghidra can manage the built-in engine.
   For offline setup, use **Browse...** beside **Local engine files folder
   (optional)** on **Connect** to select the folder with the prepared model and
   server archives. **Check built-in engine** saves the folder in the shared
   **Built-in Engine** settings. A blank field keeps the current setting.

   For a server you start yourself, click **Copy** on **Connect**, then paste
   and run the command in a terminal (PowerShell on Windows). The command
   uses the installed wrapper and the Java runtime Ghidra is running, selects
   an available port, and generates an API key. Enter the printed server URL
   and use the key from the printed API key file.

   For a provided server, enter its URL and any model or credentials it
   requires. For an organization deployment, open the recipes and then
   connect to the server.
2. Run **Test server** or **Check built-in engine** on the **Check** step.
   Approve any required built-in downloads to continue, and confirm explicit
   use of a custom model if prompted.
3. Choose a database folder. A relative path starts in your home directory.
   In a saved project you can set the database as
   the project default. If the selected database's identity blocks adding
   functions, the guide explains why. You can continue and use it for search
   with the displayed warning.
4. Review the summary. If a program is open and the database allows adds,
   you can queue the program for ingest. Click **Finish** to save and activate
   the database. When you close the guide, the tool starts the queued ingest if
   the original program is still active and no embedding BSim task is running.
   If it can't start the ingest, the tool tells you why. When ingest completes,
   use **BSim → Search Functions With Embeddings...** on a function in the open
   program.

If an action opened the guide, run that action again after setup. Before
**Finish**, Cancel leaves the database and its settings as they were. Verified
downloads and a running shared built-in engine follow their usual lifecycle.

### Configure the database directly

1. Open **BSim → Embedding → Configure Database...**.
2. Choose an **Embedding database directory** and select **Run the model with
   Ghidra**.
3. Click **OK**. If the engine or model files are missing, EBSim lists them and
   shows the total download size. Approve the download to continue. EBSim
   verifies the files and checks the running model's fingerprint before
   saving the database configuration.

Windows verification runs in CI only.

For an offline setup, put the pinned model, server archive and any runtime
archives in one folder. Open **BSim → Embedding → Built-in Engine...**, enter
its absolute path in **Local folder**, and click **Save Settings** before
configuring the database.

Use **Built-in Engine...** to see the device, model, memory use and cache
size. Select an engine row and click **Open log** to inspect its launcher
log. **Delete unused files...** previews which cache files can be removed
and asks for confirmation. Settings apply to future starts. A running engine
can stay available to other sessions until it shuts down when idle.
Each engine keeps the **Idle minutes** value its Ghidra session read at startup.

To stop an engine now, select its row and click **Stop...**. The confirmation
lists known databases configured for the same model quant and context. Other
tools, projects, or headless sessions may also use the engine. Confirming Stop
can interrupt embedding work. The database and its stored vectors are preserved,
and a later embedding operation may start the engine again. If the launcher
predates this feature, Stop becomes available after it exits and a new engine starts.
Stop requires a Java filesystem provider with secure directory operations.
On Windows, the standard Java filesystem provider leaves Stop disabled. The
engine can still shut down automatically when idle.

The default **Context (tokens)** is 32768. Choose 8192 for a smaller
context. An existing database keeps its saved context when you change this
setting. To change that database's input cap, reconfigure it with the new
context, then run **Rebuild vectors...** from **Database Status...** before
adding functions.

### Use an external embedding server

The server must expose **GET `/v1/models`** and **POST `/v1/embeddings`** before
database configuration. It can run on the Mac or on a reachable remote machine.
The checkpoint stays on the serving machine; the database stores vectors and
function information, not model weights.

Use the [deployment recipes](deploy/README.md) to choose a platform, start the server, and
verify both endpoints.
The embedding request must return HTTP 200 and a numeric embedding vector.
A successful models request alone does not establish that embeddings work.
Keep the server running throughout ingestion and interactive query tests.

In **Configure Database...**, select **Server URL**, choose an **Embedding
database directory**, and enter the server address, such as
`http://127.0.0.1:8000/v1/models`. If the server requires authentication, see
[Shared Servers, Models, And API Keys](../README.md#shared-servers-models-and-api-keys).
Click **Test server** to check the served model and vector dimension. If the
server lists several models, select one in the **Model** picker. Click **OK**
to save the configuration.

### Qwen3Model checkpoint issue encountered with vLLM Metal 0.33.0

In the tested setup, a checkpoint whose `config.json` declared `Qwen3Model`
loaded but produced `Supported tasks: []`, leaving `/v1/embeddings` absent.
The installed Metal architecture check did not recognize that name as an
embedding architecture. Explicitly setting `--pooler-config '{"task":"embed"}'`
then failed with `Unsupported task: 'embed' Supported tasks: []`.

For that compatible Qwen3 checkpoint on Metal, keep pooling and embedding conversion
enabled and add this argument to `vllm serve`:

```sh
--hf-overrides '{"architectures":["Qwen3ForCausalLM"]}'
```

This is a workaround for that architecture-detection issue, not a required flag
for every model. It does not edit checkpoint files. See the upstream
[Metal pooling documentation](https://github.com/vllm-project/vllm-metal/blob/main/docs/text_embedding_pooling.md)
for current model and backend constraints.

## 4. Add ls to the database

1. With analyzed `ls` active, select **BSim → Embedding → Add Current Program
   to Database** and wait for the ingest count.
2. Use **BSim → Embedding → Database Status...** to inspect the database,
   model, dimension, current-program presence, and data sources.

Keep the same embedding checkpoint for a database. Changing models, even to
another checkpoint with the same vector dimension, requires a new database or
a full vector rebuild so the vectors remain comparable.

## 5. Search within ls

1. In **Window → Functions**, double-click a substantial function and confirm
   the Decompiler shows its body. A generated `FUN_…` name is fine.
2. Click inside the function and select **BSim → Search Functions With
   Embeddings...**.
3. In **Embedding BSim Results**, set **Matches → All records**,
   **Top N per query → 10**, and both minimum token counts to **0**.
4. Select result rows to inspect the side-by-side code. Toggle **Similar
   regions** to inspect the comparison hints.

The queried function itself is excluded. Short wrappers and repetitive code can
score highly. Similarity is a model score, not a probability of correctness or
proof that functions have identical behavior.

## 6. Search from cp into stored ls functions

1. Import `/bin/cp` using the same process as `ls`. For a universal binary,
   choose **Batch**, then use the **same architecture** as your `ls` program.
2. Give its executable entry a distinct name, such as `cp_arm64`, before ingestion.
3. Open it and run **Analysis → Auto Analyze 'cp_arm64'...** to completion.
4. For this first cross-binary test, leave `cp` out of the database.
5. Select a substantial `cp` function, run **BSim → Search Functions With
   Embeddings...**, and select **Matches → Other binary pseudo-C**.
6. Inspect the **Container** column and the matched-code metadata. With only
   `ls` stored, every returned database match comes from `ls`.

If both imported executable entries have the same architecture-based name,
their Container labels can look identical despite being in different project
folders. Rename executable entries before ingestion for clearer labels.
Existing stored records do not automatically follow project renames.

Record the query function and a promising matched function for the next test.

## 7. Reverse search and Mutual Top

Normal search starts from a function in the open program. Reverse search starts
from a function already stored in the database.

1. Keep `cp` active and select **BSim → Embedding → Add Current Program to
   Database**, so both binaries are now stored.
2. Select **BSim → Embedding → Reverse Search Stored Function...**.
3. Set **Rows → Other binary pseudo-C** to list stored `ls` functions.
4. Keep **Match against current program pseudo-C** checked to target `cp`.
   In this row mode, as in every mode except **Current binary pseudo-C**, the
   **Mutual Top** column stays blank unless this box is checked. With
   **Rows → Current binary pseudo-C** the box is hidden, because those rows are
   always matched against records outside the current program, and **Mutual
   Top** is still filled in.
5. Select a stored function, ideally the earlier `ls` match, and click **Search**.
6. Inspect its ranked `cp` matches.

In **Select Stored Query Function**, **Mutual Top** is Yes when the row's
function and its **Top Match** rank each other first across the
current-program/non-current split. **Mutual: Yes** shows only those rows. It
does not refer to a function chosen in an earlier search.

The picker's row position is not a match rank. A row appearing second in the
picker can still have a mutual top match. In the actual ranked results, a pair
that ranks first one way and second the other is not mutual top for that scope.

## 8. Build the included demo

From the EBSim repository root, run:

```sh
make -C examples/search-demo
make -C examples/search-demo run
```

This requires make and a C compiler; on macOS, install Apple's Command Line
Tools with `xcode-select --install` if they are missing. To select a compiler,
use `make -C examples/search-demo CC=clang`.

The build always uses `-std=c11 -O0 -fno-inline`, even if you set `CFLAGS`,
preserves function symbols, and creates `examples/search-demo/build/demo` for
the build machine's default architecture. The program accepts an optional text
argument. Its default output is:

```text
lines=2 hash=1034675705
```

To print the absolute paths you will need in Ghidra's file choosers:

```sh
printf '%s\n' "$PWD/examples/search-demo" "$PWD/examples/search-demo/build/demo"
```

Build output is ignored by Git. Remove the executable with
`make -C examples/search-demo clean`.

## 9. Match the demo binary to its C source

1. Select **BSim → Embedding → Ingest Local Source Directory...** and choose
   the repository's `examples/search-demo` directory. This chooser has no path
   field (Cmd+Shift+G has no effect), so click through the folders. It also
   hides folders whose names start with a dot, so keep the repository in a
   normal, non-hidden path. Wait for source ingestion to finish. The parser
   extracts function definitions from `demo.c`.
2. Import `examples/search-demo/build/demo` through **File → Import File...**.
   This locally built executable contains one architecture, so a universal-binary
   batch import is not needed.
3. Open `demo` and run **Analysis → Auto Analyze 'demo'...** to completion.
4. In **Window → Functions**, open `count_text_lines` (with a leading
   underscore on macOS).
5. Select **BSim → Search Functions With Embeddings...**, then set
   **Matches → Source repos**. This scope includes local source-directory records.
6. Look for `count_text_lines` from `demo.c` and inspect the decompiled body
   beside the original source. Repeat with `hash_text_fnv1a` if desired.

The demo executable does not need to be added to the database for this search:
its current function is embedded as a query against the stored source records.

Sections 10 and 11 use the demo rather than `ls` or `cp`: those system binaries
are stripped, so their stored matches offer only import stubs or `entry`, not
real function names to copy.

## 10. Hover suggestions

1. Keep `demo` active and enable **BSim → Embedding → Show Stored Matches on
   Decompiler Hover**.
2. Open `count_text_lines` (with a leading underscore on macOS) in the
   Decompiler.
3. Hover over **that function's own name in its declaration**, near the top of
   the decompiled body, and wait for the match computation.
4. Inspect the **Embedding matches** popup, similarity scores, and origins. The
   `count_text_lines` record from the ingested source should rank first.

Hover suggestions use eligible name-source records outside the current program.
Generic address-based names such as `FUN_…` do not provide useful names to copy,
so those records are excluded here. They still participate in normal and reverse
searches. An empty hover result can therefore coexist with normal search results.

## 11. Rename from a hover match, then undo

1. With the hover popup for `count_text_lines` (with a leading underscore on
   macOS) showing, click **Rename** under the `count_text_lines` candidate.
2. Review the proposed name, match, source, and similarity in the
   **Confirm Embedding BSim Rename** dialog, and click **OK**. A message reports
   **Renamed 1 function.** and names the undo command.
3. Confirm the function name changes in the Decompiler. Inspect the added
   plate comment at the function entry describing the stored match.
4. Select **BSim → Embedding → Undo Last Stored Match Names**. The
   **Confirm Stored Match Rename Undo** dialog lists the batch; click **Yes**.
   A message reports **Restored 1 function names.**, and the previous name and
   comment are back.

Undo keeps one rename batch per tool, for the current program: a new rename
replaces it, and it is discarded when that program closes. It runs only after the
Yes/No confirmation, and it skips functions renamed again after the plugin's
rename. A high similarity score by itself does not establish that a candidate
name describes the function correctly.
