# Security Policy

## Reporting a vulnerability

Please report suspected security vulnerabilities **privately** rather than in a public issue or
merge request. Open a *confidential* issue on this project, or contact the maintainers directly.

Please include:

- a description of the issue and its potential impact,
- steps to reproduce or a proof of concept,
- the affected version (Ghidra version and extension build), and
- any suggested remediation.

We will acknowledge the report, investigate, and coordinate a fix and disclosure timeline with you.

## Scope and operational notes

BSimEmbedding interacts with external systems; keep the following in mind when deploying it:

- **Embedding server traffic.** Function text (decompiled pseudo-C or parsed C/C++ source) is sent
  to the configured OpenAI-compatible embedding server. Only point the extension at a server you
  trust with that content, and prefer encrypted transport.
- **Source repository ingest.** The extension can fetch and parse remote repositories (e.g. public
  GitHub) and local sources. Treat ingested third-party source as untrusted input.
- **Local database files.** The embedding database and Lucene index are stored on the local
  filesystem and are only as protected as that location.

Reverse engineering inherently involves untrusted binaries; run Ghidra and this extension in an
appropriately isolated environment.
