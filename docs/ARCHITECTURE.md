# BSimEmbedding Architecture

BSimEmbedding adds an embedding-backed function search workflow alongside Ghidra's native BSim.
Its actions and services adapt embedding results to the response shape native BSim uses.

## Data Flow

```
program/ (decompile -> pseudo-C)  ─┐
source/  (parse C/C++ via tree-sitter) ─┴─► model/ (EmbeddingProvider: POST to model server)
                                                  │  normalized embedding vector
                                                  ▼
                                            store/ (LocalEmbeddingBsimStore + Lucene HNSW index)
                                                  │  cosine KNN search by scope/filter
                                                  ├──► ui/       (Swing result providers, hover, rename)
                                                  └──► headless/ (CLI args + JSONL result writer)
   naming/  rename engine (plan / apply / undo), shared by GUI and headless
   core/    domain records, enums, and the EmbeddingProvider SPI
   config/  embedding-database configuration and project defaults
```

## Vector Search: Apache Lucene

The local vector index uses Apache Lucene:

- Lucene is a mature Java library (not a separate server) and stores its index locally alongside the
  rest of the embedding database artifacts.
- Ghidra 12.0 and 12.1 require Java 21 and 12.2 requires Java 25; Lucene 10.x targets Java 21 or newer.
- Lucene provides HNSW-backed KNN search over high-dimensional float vectors and can store metadata
  fields next to each vector, which lets results be reconstructed into BSim-style records.
- No GPU is required.

`KnnFloatVectorField` caps vector dimensionality at **1024**, so the configured embedding model must
expose a dimension at or below that cap (or a pre-index projection step is required). For cosine
search, embeddings are normalized consistently at both ingest and query time.

## Components

### Embedding provider boundary (`core`, `model`)

- `EmbeddingProvider` is the SPI. `ModelServerEmbeddingProvider` calls an OpenAI-compatible model
  server (`/v1/models`, `/v1/embeddings`); `FunctionHashEmbeddingProvider` is a deterministic
  test double.
- Functions are embedded during database construction (one call per ingested function) and again at
  query time (one call per selected query function).

### Configuration (`config`)

An embedding-backed database records:

- the external server URL or a symbolic built-in engine address,
- the discovered embedding model identifier and dimension,
- the distance metric (cosine),
- the local Lucene index directory and metadata store path.

Before a database is created with an external server, the server must be reachable, `/v1/models` must
return at least one model id, and `/v1/embeddings` must return a finite, non-zero vector whose
dimension is then persisted with the database. Existing H2 / PostgreSQL / Elasticsearch BSim
configuration is untouched.

### Built-in engine (`engine`, `engine.launcher`)

The shipped manifest pins the model, the server archive and any runtime archives. EBSim looks in
the configured folder, then the per-user cache, then downloads with approval. It verifies file
sizes and SHA-256 hashes before use. GUI, headless and MCP clients share the version-independent
cache. Databases and project defaults store `ebsim-builtin:<quant>/c<context>`. The local build
and accelerator are resolved at runtime. The saved context determines the input cap.

Each runnable configuration has its own run directory. The client holds a start marker
coordinated by `start.guard` while a separate JDK-only launcher takes the OS lock on
`alive.lock` and starts `llama-server`. The child binds to `127.0.0.1` on a local port and
receives a random API key through `LLAMA_API_KEY`. After readiness, the launcher atomically
publishes the port and key in owner-only `engine.properties`. Before reusing the endpoint,
clients check that another process holds `alive.lock` for the published generation, that the
record matches the pinned artifacts, and that the endpoint is healthy. The resolver verifies
the model fingerprint for each generation.

The launcher can outlive the Ghidra process that started it. It confirms idle time through
health and request metrics, withdraws the port record, stops its child and releases the lifetime
lock. Persistent lock files stay on their original inodes so concurrent processes coordinate on
the same locks. If the launcher is killed with `SIGKILL`, its `llama-server` keeps running.
Clients ignore the stale publication, and the user must stop that server.

### Local store and index (`store`)

One Lucene document is stored per indexed function, carrying the vector plus enough metadata
(function id, name, address, executable MD5, executable name, architecture, compiler,
repository/path, flags) to reconstruct BSim-compatible results without the native LSH vector tables.

### Ingest and query flow (`program`, `source`)

For each function: decompile and collect the pseudo-C (or parse C/C++ source), call
`EmbeddingProvider.embed(...)`, normalize and validate the vector, and add the metadata + vector to
Lucene (committed in batches). At query time the same payload is embedded, the index is searched for
the top-K neighbors, user filters are applied, and hits are adapted to native BSim result objects.

### Native BSim compatibility boundary (`core`)

The `BsimLike*` result records deliberately mirror the native BSim response shape so results carry
everything needed to reconstruct native-style records:

- a response with `totalfunc` / `totalmatch` / `uniquematch` / a list of results,
- each result carries the query function as its base,
- each note carries the matched function, a similarity in `[0.0, 1.0]`, and a significance proxy,
- function metadata is complete enough to recover names, addresses, executable information,
  architecture, compiler, MD5, and flags.

A `NativeBsimResponseAdapter` (currently exercised by the test suite) converts a `BsimLikeResponse`
into the native `ResponseNearest` / `SimilarityResult` / `SimilarityNote` structure. The interactive
GUI presents results through its own embedding results provider rather than the native provider, so
this adapter is the seam kept available for native-shape interoperability rather than the default
display path.

## Heterogeneous databases

A single database can hold pseudo-C from the current binary, pseudo-C from previously ingested
binaries, and C/C++ functions parsed from source repositories at the same time. Reverse search and
automated naming are heterogeneous by design: a binary function can match a source function or a
function from another ingested binary, subject to the active filters.
