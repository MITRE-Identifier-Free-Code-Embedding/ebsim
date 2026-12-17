#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/ghidra-props.sh
source "$ROOT/scripts/ghidra-props.sh"

# Compile against $GHIDRA_INSTALL_DIR (or the Ghidra tree this checkout sits in) at that Ghidra's
# own Java level, so the jar matches the Ghidra it is installed into.
GHIDRA_PROPS="$(ghidra_build_props "$ROOT")"
GHIDRA_ROOT="$(dirname "$GHIDRA_PROPS")"
JAVA_RELEASE="$(ghidra_java_release "$GHIDRA_PROPS")"
BUILD_DIR="$ROOT/build/classes"
SCRIPT_BUILD_DIR="$ROOT/build/script-classes"
JAR_FILE="$ROOT/lib/BSimEmbedding.jar"
SOURCE_LIST="$ROOT/build/sources.txt"
SCRIPT_SOURCE_LIST="$ROOT/build/script-sources.txt"
CLASSPATH_FILE="$ROOT/build/classpath.txt"

rm -rf "$BUILD_DIR" "$SCRIPT_BUILD_DIR"
mkdir -p "$BUILD_DIR" "$SCRIPT_BUILD_DIR" "$ROOT/lib" "$ROOT/build"

find "$ROOT/src/main/java" -name '*.java' | sort > "$SOURCE_LIST"
{
	find "$GHIDRA_ROOT" -path '*/lib/*.jar' ! -path "$ROOT/lib/*"
	find "$ROOT/lib" -name '*.jar' ! -name 'BSimEmbedding.jar'
} | sort | tr '\n' ':' > "$CLASSPATH_FILE"

javac --release "$JAVA_RELEASE" -cp "$(cat "$CLASSPATH_FILE")" -d "$BUILD_DIR" @"$SOURCE_LIST"
if [[ -d "$ROOT/ghidra_scripts" ]]; then
	find "$ROOT/ghidra_scripts" -name '*.java' | sort > "$SCRIPT_SOURCE_LIST"
	if [[ -s "$SCRIPT_SOURCE_LIST" ]]; then
		javac --release "$JAVA_RELEASE" -cp "$BUILD_DIR:$(cat "$CLASSPATH_FILE")" \
			-d "$SCRIPT_BUILD_DIR" @"$SCRIPT_SOURCE_LIST"
	fi
fi
jar --create --file "$JAR_FILE" -C "$BUILD_DIR" ghidra

echo "Built $JAR_FILE"
