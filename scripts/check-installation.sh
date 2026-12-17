#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JAR_FILE="$ROOT/lib/BSimEmbedding.jar"
ZIP_FILE="$ROOT/dist/BSimEmbedding.zip"

for required in \
	"$ROOT/extension.properties" \
	"$ROOT/Module.manifest" \
	"$ROOT/docs/HEADLESS.md" \
	"$ROOT/ghidra_scripts/EmbeddingBsimHeadless.java" \
	"$JAR_FILE"; do
	if [[ ! -f "$required" ]]; then
		echo "Missing required file: $required" >&2
		exit 1
	fi
done

for required_jar in \
	"$ROOT/lib/lucene-core-10.3.1.jar" \
	"$ROOT/lib/tree-sitter-0.24.4.jar" \
	"$ROOT/lib/tree-sitter-c-0.23.2.jar" \
	"$ROOT/lib/tree-sitter-cpp-0.23.4.jar"; do
	if [[ ! -f "$required_jar" ]]; then
		echo "Missing dependency jar: $required_jar" >&2
		exit 1
	fi
done

if ! jar tf "$JAR_FILE" | grep -q 'ghidra/features/bsim/embedding/EmbeddingBSimPlugin.class'; then
	echo "Jar does not contain EmbeddingBSimPlugin.class: $JAR_FILE" >&2
	exit 1
fi

if [[ -f "$ZIP_FILE" ]]; then
	for entry in \
			'BSimEmbedding/extension.properties' \
			'BSimEmbedding/Module.manifest' \
			'BSimEmbedding/docs/HEADLESS.md' \
			'BSimEmbedding/ghidra_scripts/EmbeddingBsimHeadless.java' \
		'BSimEmbedding/lib/BSimEmbedding.jar' \
		'BSimEmbedding/lib/lucene-core-10.3.1.jar' \
		'BSimEmbedding/lib/tree-sitter-0.24.4.jar' \
		'BSimEmbedding/lib/tree-sitter-c-0.23.2.jar' \
		'BSimEmbedding/lib/tree-sitter-cpp-0.23.4.jar'; do
		if ! jar tf "$ZIP_FILE" | grep -q "$entry"; then
			echo "Zip missing required entry: $entry" >&2
			exit 1
		fi
	done
fi

echo "BSimEmbedding extension layout looks valid."
