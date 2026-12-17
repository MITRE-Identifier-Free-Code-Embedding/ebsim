#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/ghidra-props.sh
source "$ROOT/scripts/ghidra-props.sh"

# Compile and run against $GHIDRA_INSTALL_DIR (or the Ghidra tree this checkout sits in) at that
# Ghidra's own Java level.
GHIDRA_PROPS="$(ghidra_build_props "$ROOT")"
GHIDRA_ROOT="$(dirname "$GHIDRA_PROPS")"
JAVA_RELEASE="$(ghidra_java_release "$GHIDRA_PROPS")"
BUILD_DIR="$ROOT/build/unit-test-classes"
CLASSPATH_FILE="$ROOT/build/test-classpath.txt"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

{
	find "$GHIDRA_ROOT" -path '*/lib/*.jar' ! -path "$ROOT/lib/*"
	find "$ROOT/lib" -name '*.jar' ! -name 'BSimEmbedding.jar'
} | sort | tr '\n' ':' > "$CLASSPATH_FILE"

find "$ROOT/src/main/java" "$ROOT/src/test/java" "$ROOT/ghidra_scripts" -name '*.java' -print0 |
	xargs -0 javac --release "$JAVA_RELEASE" -cp "$(cat "$CLASSPATH_FILE")" -d "$BUILD_DIR"

java -cp "$BUILD_DIR:$(cat "$CLASSPATH_FILE")" ghidra.features.bsim.embedding.EmbeddingBsimDatabaseTest
