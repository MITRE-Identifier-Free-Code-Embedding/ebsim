#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT/dist"
ZIP_FILE="$DIST_DIR/BSimEmbedding.zip"

bash "$ROOT/scripts/build-extension.sh"
mkdir -p "$DIST_DIR"

jar --create --file "$ZIP_FILE" \
	-C "$ROOT/.." BSimEmbedding/extension.properties \
	-C "$ROOT/.." BSimEmbedding/Module.manifest \
	-C "$ROOT/.." BSimEmbedding/README.md \
	-C "$ROOT/.." BSimEmbedding/docs/HEADLESS.md \
	-C "$ROOT/.." BSimEmbedding/ghidra_scripts \
	-C "$ROOT/.." BSimEmbedding/lib

echo "Packaged $ZIP_FILE"
