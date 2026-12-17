# Contributing to BSimEmbedding

Thanks for your interest in improving BSimEmbedding. This document covers how to build, test, and
submit changes.

## Prerequisites

- A local Ghidra installation. The extension is tested against **Ghidra 12.0, 12.1.4 and 12.2**.
- To build: **JDK 21 or newer** for Ghidra 12.0 and 12.1, and **JDK 25** for Ghidra 12.2 (Ghidra 12.2
  itself requires JDK 25). The wrapper downloads Gradle 9.9.1.
- An OpenAI-compatible embedding server is required to exercise live search/ingest, but not to
  build or run the self-test suite.

## Building

The project uses the standard Ghidra extension Gradle build via the bundled wrapper. Point it at
your Ghidra installation and run from the repository root:

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew buildExtension
```

The installable zip is written to `dist/`, named for the Ghidra version it was built against.

## Testing

```sh
./gradlew test runTests
```

`runTests` runs the self-test suite and `test` runs the JUnit tests, including the Swing layout
tests for the stored-function picker and the Configure Database dialog. Both need a display: on a
Linux machine without one, run them under `xvfb-run -a`. Without a display the stored-function
picker layout tests are skipped, not passed, and the Configure Database layout tests fail with an
error.

CI builds and runs both suites against every supported Ghidra version on each merge request; see
[`.gitlab-ci.yml`](.gitlab-ci.yml). Please make sure `./gradlew buildExtension test runTests`
passes locally before opening a merge request.

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the package layout, data flow, and the native
BSim compatibility boundary. Headless usage is documented in [`docs/HEADLESS.md`](docs/HEADLESS.md).

## Submitting changes

- Work on a feature/fix branch; do not commit directly to `main`.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages
  (`feat:`, `fix:`, `docs:`, `refactor:`, `build:`, `ci:`, `chore:`, …).
- Keep changes focused and explain the "why" in the merge request description.
- Open a merge request for review; merges into protected branches happen after review.

## Development disclosure

This extension was designed, implemented, and revised with extensive AI-assisted generation.
Contributions are reviewed for correctness regardless of how they were produced.
