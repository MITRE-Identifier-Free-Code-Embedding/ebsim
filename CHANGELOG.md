# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.5.1] - 2026-12-23

- fix(ci): keep release probe credentials out of logs
- fix(ci): validate the release dry-run response
- ci(release): run the read-only check on feature branches
- ci(release): install MITRE certificates for release jobs

## [1.5.0] - 2026-12-22

- docs: record stored match rename timing limitations
- fix: reserve interactive rename transactions without blocking Swing
- fix: keep the stored match write responsive during review
- fix: make reviewed renames atomic and margins exact
- fix: restore rename review cancellation and options readability
- fix: require review for bulk stored-match renames
- fix(engine): distinguish fingerprint timeouts from model mismatches

## [1.4.0] - 2026-12-17

EBSim v1.4.0 is approved for public release under PRS 26-2769. Extension builds for Ghidra
12.0, 12.1.4, and 12.2 and the built-in engine archives are available from the GitHub release.
The built-in engine downloads verified GGUF models from Hugging Face.

### Added

- Start the EBSim embedding model in a terminal with `serve-embedding-model` on macOS or Linux
  and `serve-embedding-model.ps1` on Windows. The extension ships a companion JAR that runs
  with Java 21 or later. The command prints connection details after the server passes health
  and embedding checks.
- [Deployment recipes](docs/deploy/README.md) cover external embedding servers and gateways,
  with dated fingerprint and long-input verification results for each platform.
- The [remote GPU kit](docs/deploy/remote-gpu-kit/README.md) serves the pinned embedding model
  on one NVIDIA GPU with native Linux or Compose and connects Ghidra through SSH.
- **Set Up Embedding BSim...** guides users through checking an embedding model and activating a
  database, with options to save a project default and ingest the open program.
- Stop a selected built-in engine from its status dialog. The confirmation lists known
  databases configured for the same model quant and context and warns about interrupted work.
  Stop is available on Java filesystem providers that support secure directory operations.
  Escape cancels the Stop and Delete Unused Engine Files confirmations.

- Built-in engine file acquisition verifies the model and server archives against the shipped
  manifest. It reads from a configured folder or the cache and can resume approved downloads.
- Built-in engine run folders have owner-only permissions. A start lock coordinates concurrent
  starts, and an OS file lock indicates whether the launcher that owns the port is still alive.
- The built-in engine launcher starts an authenticated loopback server, reports its device and
  memory use, and stops it after confirmed idle time. It reports persistent health failures
  and keeps an unresponsive server running.
- Built-in engine clients share a healthy server for each configuration across Ghidra processes.
  A confirmed CUDA startup failure falls back to CPU for the session and reports the reason.
  Startup timeouts and launcher errors preserve the selected accelerator.
- Built-in engine databases store their model quant and context in a portable address. EBSim
  verifies the running engine's model and reconnects once if the engine stops between requests.
- Headless `configure-db --engine builtin` uses the built-in model. Use `--engine-folder` for
  air-gapped files or `--allow-download` to approve downloads for that invocation.
- MCP embedding queries can start a locally cached built-in engine for the GUI database.
  MCP never downloads engine or model files.
- Choose **Run the model with Ghidra** in Configure Database to start and verify the built-in
  model. The dialog lists missing files and their download sizes before asking for approval.
- **BSim > Embedding > Built-in Engine** shows engine status, device, memory use, logs and cache
  size. It also saves settings for future starts and removes unused cached artifacts after
  confirmation. It flags unhealthy launchers and keeps artifacts used by a concurrent startup.
- The built-in engine defaults to a 32768-token context, with an optional 8192-token context.
  The database records its context and uses an input cap of context minus one. Automatic
  model selection uses F16 on CPU and Q8_0 on Metal or CUDA.
- Shared and authenticated embedding servers: Configure Database has a **Model** picker (filled by
  **Test server**) for servers that list several models, and an **API key** section (environment
  variable name, masked key, optional save in Ghidra preferences, **Forget key**). EBSim sends the key
  as `Authorization: Bearer` and never stores or prints it outside the optional saved key.
- Headless `--api-key-env NAME` (default variable `EBSIM_API_KEY`). The existing `--model` is now
  checked against the models the server lists. HTTP 401 and 403 from the server, at the server
  check or on any later request, get plain-language explanations that name the variable.
- The default variable `EBSIM_API_KEY` is sent only to `https://` servers and to `127.0.0.1`, `::1`
  or `localhost`. A plain-http server on another host gets a key only from a variable named for it
  (or `--api-key-env`) or its saved key.
- Headless `--api-key-env` applies to the script's thread only, so a run inside the Ghidra GUI does
  not change the keys the GUI or MCP use meanwhile.
- Model artifacts toolkit (`tools/model-artifacts/`, a uv project): builds `BUSTA-IFCE-Qwen3-0.6B`
  as GGUF files (F16 and Q8_0) with a pinned llama.cpp release, checks them against the reference
  model (parity and fingerprint), benchmarks both on the IFCE test split to choose the default
  (Q8_0), writes `manifest.json` (model files, pinned `llama-server` archives per OS and
  architecture, fingerprint at threshold 0.995) and `report.html`, and uploads every manifest
  file, llama.cpp's license and the manifest to one internal GitLab package, so all of them
  resolve against one base URL (dry run unless `--apply`).
- Model artifacts manifest schema 2: a `server` entry lists the extra archives its build needs as
  `parts` (`server-part` entries unpacked into the same folder). The CUDA builds now carry the
  CUDA runtime: linux/x64 `cuda-12.8` and the new windows/x64 `cuda-12.4`. Schema 1 manifests
  still load (no parts).
- The extension zip carries the model's fingerprint manifest (`data/fingerprint/manifest.json`):
  the build downloads it from a pinned location and checks its SHA-256 (`fetchFingerprintManifest`;
  `-PfingerprintManifestFile=<path>` for offline builds). Nothing model-derived is committed. The
  extension jar now records its release version (`Implementation-Version`).
- The extension now ships the v2 manifest. Its Java artifact reader supports schemas 1 and 2
  and resolves each server's runtime archives in the order listed by that server.
- Built-in engine build selection uses Metal on Apple Silicon, CUDA on Linux and Windows x64
  with an NVIDIA driver and a matching CUDA build, and CPU on the remaining supported setups.
  Forced CPU takes precedence over hardware detection.
- Built-in engine settings and cache locations are shared across Ghidra versions. The cache
  defaults to the operating system's per-user location and can be moved with a setting.
  Engine defaults use a 32768-token context with an 8192-token option, a 15-minute idle
  timeout, and F16 on CPU or Q8_0 on Metal and CUDA.
- EBSim checks a server's embedding fingerprint against the published BUSTA-IFCE-Qwen3-0.6B
  model and records the verified model and input rule in the database. A new database can use a
  different model with explicit consent. Adds are refused when the server cannot be verified
  against the database's identity. Database Status and headless command summaries report the
  database identity and the last server verdict from the current session.
- EBSim scans stored function bodies in databases from 1.3.x that lack an identity and caches
  the scan by the size and modification time of `functions.tsv`. A GUI or headless search or add
  with a matching server records the published identity for a clean database. When stored bodies differ under
  the new trim rule, adds are refused until those functions are re-embedded. Database Status
  offers the partial re-embed, also available as `rebuild-vectors --only-differing --apply`.
- **Rebuild vectors** in Database Status, or headless `rebuild-vectors --apply`, re-embeds all
  stored functions. The database stays searchable while the rebuild holds `ebsim-rebuild.lock`
  and blocks writes. A successful rebuild keeps `functions.tsv.before-rebuild` as a backup.
- Configure Database has a **Test server** button that checks the embedding server (model list and a
  probe embedding) before the database is saved.
- Embedding server failures now say which check failed, why, and give `curl` commands to verify by
  hand, in a copyable dialog and in headless `configure-db` errors (new `stage` and `verify` fields).
- Similar region navigation in the Embedding BSim Results comparison view: Previous and Next buttons
  with a position counter, plus rebindable local actions Next Similar Region (F3) and Previous
  Similar Region (Shift+F3). Stepping wraps, scrolls both panes to the current pair, and emphasizes
  it with a stronger tint and an outline.
- GUI walkthrough (`docs/GUI_WALKTHROUGH.md`) and a small C search demo (`examples/search-demo`),
  excluded from the extension zip.
- Standard Ghidra extension Gradle build (`build.gradle`, `settings.gradle`) driven by a pinned
  Gradle 8.5 wrapper, resolving Ghidra via `GHIDRA_INSTALL_DIR`.
- GitLab CI that builds and tests the extension for Ghidra 12.0 and 12.1 in parallel and publishes a
  release with one zip per Ghidra version on a version tag.
- Ghidra 12.2 support: CI also builds, tests and releases a zip for Ghidra 12.2.
- `LICENSE` (Apache-2.0) and `NOTICE` third-party attribution for the bundled Lucene and tree-sitter
  components.
- Project documentation: `CONTRIBUTING.md`, `SECURITY.md`, this changelog, and `docs/ARCHITECTURE.md`.

### Changed

- **Idle minutes** explains that an engine uses the timeout its Ghidra session reads at startup.
- The README's [Quick Start](README.md#quick-start) now enables the plugin and runs the setup
  guide in the CodeBrowser. It requires external-server checks before direct configuration and
  documents the vLLM Metal workaround on Apple Silicon.
- Built-in and foreground server launches strip inherited `LLAMA_ARG_*` variables. The
  command printed by `--print-only` strips them when you run it.
- Configure Database and headless `configure-db` refuse folders containing `functions.tsv`
  without database metadata. Restore the database metadata or choose another folder.
- Configure Database rejects a server check when a fingerprint probe returns a different
  vector dimension from server discovery.
- The fingerprint manifest must use valid UTF-8 and an integer `schema_version`.
- Every text sent to the embedding server (ingest, search, source repositories, headless, MCP and
  the server check's probe) is trimmed with `trim-v1`, the rule the model was trained with
  (Python's `str.strip()`). Stored and displayed bodies are unchanged. Earlier versions already
  removed leading and trailing ASCII spaces, line breaks and control characters (Java
  `String.trim()`, since 1.2.1). The legacy scan identifies stored bodies whose ends change
  under `trim-v1`.
- EBSim defaults to an input cap of 32767 tokens (context 32768 minus one).
  EBSim uses `/tokenize` to count inputs that may exceed the cap, then cuts overlong inputs and
  sends them as token IDs. If tokenization is unavailable, it cuts inputs at the cap minus two
  UTF-8 bytes. After a transient tokenizer failure, it sends long inputs as text and cuts them
  if the server rejects them as too long. EBSim counts and logs each cut and reports an error
  if an input still cannot fit. An overlong input alone does not lower the batch size.
- The Gradle wrapper moved from 8.5 to 9.9.1 (Ghidra 12.2 requires Gradle 9.1 or newer). CI builds
  and tests each Ghidra version on the JDK it requires (21 for 12.0 and 12.1.4, 25 for 12.2), and
  the build compiles with `--release` at that Ghidra version's Java level, so the 12.0 and 12.1 zips
  stay Java 21 compatible.
- The prebuilt Ghidra 12.1 zip now targets Ghidra 12.1.4 instead of 12.1.0. Ghidra checks an
  extension's version against its own, so users on Ghidra 12.1.0 through 12.1.3 get a version
  mismatch prompt for it; upgrade to 12.1.4 or build the extension against your Ghidra version.
- The development scripts build against `GHIDRA_INSTALL_DIR` (or the enclosing Ghidra tree) at that
  Ghidra's Java level. `run-headless-smoke-test.sh` no longer defaults to a Ghidra 12.1 path: set
  `GHIDRA_INSTALL_DIR` or `ANALYZE_HEADLESS`. It builds the Gradle zip against that Ghidra.
- Headless `error` records for a failed server check use the plain-language explanation as `message`.
- Build artifacts (`build/`, `dist/`, the self-built jar) are no longer tracked in version control;
  a `.gitignore` was added.
- `HEADLESS.md` moved to `docs/HEADLESS.md`.
- `extension.properties` now stamps its version from the Ghidra build (`@extversion@`) and lists
  The MITRE Corporation as author.

### Fixed

- Recognize timestamped CUDA startup errors for ordinary foreground CPU fallback and
  built-in launcher diagnostics.
- Server checks (Test server, Configure Database, headless `configure-db` discovery) wait up to 30
  seconds per request and make one attempt, instead of up to 300 seconds with retries.
- Embedding requests that get HTTP 501 or 505 fail at once instead of being retried.
- A malformed model list or embedding response is reported as a failed server check instead of an
  unexplained internal error.
- Configure Database no longer freezes Ghidra while OK checks the server, and OK reuses a passed
  Test server result for the same address, model and API key settings instead of checking again.
- A Test server result is no longer shown for an address that was edited while the check ran,
  and Test server failures are logged.
- The reverse-search picker (**Select Stored Query Function**) no longer hides any of its controls
  under the Database line. They wrap onto more rows as the window narrows, and the window cannot
  be made narrower than its widest control.
- Editing the server address no longer wipes a typed API key or resets the variable name and Save
  checkbox on every keystroke; edited key rows stay with the server they were typed for.
- Test server and OK no longer check one key and save another: a typed key that a set environment
  variable overrides is reported and not saved.
- A model list with one malformed entry no longer fails the check; such entries are skipped.

## [1.3.1] - 2026-08-18

- build: exclude the CI-unpacked Ghidra install (and scratch) from the extension zip
- ci: drop create_release job artifacts (413) — release zips live in the registry
- ci: publish release zips to the package registry for permanent download links

## [1.3.0] - 2026-08-18

- fix(mcp): serialize the discovery Endpoint without Gson record binding
- fix(mcp): stop double-counting a program active at plugin startup
- fix(mcp): reference-count active programs and dedupe config load
- fix(mcp): guard port-file deletion by identity and require non-null program supplier
- fix(mcp): wire the active Program into MCP tool calls
- fix(mcp): stop server-shutdown races that corrupt peer discovery/leak tools
- test(mcp): end-to-end read-only server integration + wire JUnit suite into CI
- docs: document the EBSim MCP endpoint and port-file discovery contract
- fix(mcp): make the config file the sole source of truth for MCP startup
- feat(mcp): start the MCP server from the plugin and add a Tool Options page
- fix(mcp): serialize tool errors via HeadlessResultWriter and strengthen reverse-search coverage
- feat(mcp): add read-only tools (status, search, reverse-search, plan-renames)
- feat(mcp): add singleton lifecycle manager with shutdown hook
- fix(mcp): exact-match Origin host check and safe start/stop teardown
- feat(mcp): embed Jetty + MCP SDK server with port file and Origin guard
- feat(mcp): add tool interface and backend with read-only-mode filtering
- feat(mcp): add EbsimMcpPortFile discovery contract with atomic write
- feat(mcp): add EbsimMcpConfig with global properties load/save
- build: vendor MCP SDK, Jetty, Jackson, slf4j for the MCP server
- chore: gitignore superpowers specs, plans, and SDD scratch
- ci: insert bumped release below [Unreleased] in the changelog
- ci: install X11/font libs for the non-headless AWT self-test
- fix: correct pluginVersion to 1.2.1 to match latest release tag
- ci: import MITRE CA into JDK truststore so Gradle wrapper download works
- ci: hardcode bump-version bot sentinel, drop RELEASE_BOT_USER
- ci: add label-driven version bump and dual-version artifact naming
- ci: drop docker runner tag so untagged group runners can pick up jobs
- refactor: consolidate stored-match formatting into StoredMatchNameService
- refactor: extract decompiler-hover subsystem into its own class
- refactor: de-duplicate storedMatchTextMatches into StoredMatchNameService
- refactor: extract Task layer out of EmbeddingBSimPlugin
- docs: correct native BSim boundary description to match as-built code
- refactor: move test-only embedding scaffolding into the test tree
- docs: add community files and reorganize documentation
- docs: add Apache-2.0 LICENSE and third-party NOTICE
- build: add Gradle build and multi-version Ghidra CI
- chore: stop tracking build artifacts and add .gitignore

