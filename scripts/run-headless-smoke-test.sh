#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE_ROOT="$(cd "$ROOT/../../.." && pwd)"
# shellcheck source=scripts/ghidra-props.sh
source "$ROOT/scripts/ghidra-props.sh"

DEFAULT_TEST_BINARY="$WORKSPACE_ROOT/Minesweeper.exe"

GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-}"
ANALYZE_HEADLESS="${ANALYZE_HEADLESS:-}"
if [[ -z "$ANALYZE_HEADLESS" && -n "$GHIDRA_INSTALL_DIR" ]]; then
	ANALYZE_HEADLESS="$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
fi
BSIM_EMBEDDING_SERVER="${BSIM_EMBEDDING_SERVER:-}"
TEST_BINARY="${TEST_BINARY:-$DEFAULT_TEST_BINARY}"
TEST_FUNCTION_ADDRESS="${TEST_FUNCTION_ADDRESS:-}"
BUILD_EXTENSION="${BUILD_EXTENSION:-1}"
RUN_FULL_MATRIX="${RUN_FULL_MATRIX:-0}"
RUN_LOCAL_GIT="${RUN_LOCAL_GIT:-0}"
RUN_GITHUB_INGEST="${RUN_GITHUB_INGEST:-0}"
RUN_RENAME_APPLY="${RUN_RENAME_APPLY:-0}"
RUN_ALL_FUNCTION_SEARCH="${RUN_ALL_FUNCTION_SEARCH:-0}"
GITHUB_SOURCE="${GITHUB_SOURCE:-https://github.com/antirez/linenoise}"
GITHUB_REF="${GITHUB_REF:-master}"

if [[ "$RUN_FULL_MATRIX" == "1" ]]; then
	RUN_LOCAL_GIT=1
	RUN_GITHUB_INGEST=1
	RUN_RENAME_APPLY=1
	RUN_ALL_FUNCTION_SEARCH=1
fi

usage() {
	cat <<'EOF'
Usage:
  BSIM_EMBEDDING_SERVER=http://host:8000 \
  GHIDRA_INSTALL_DIR=/path/to/ghidra_<version>_PUBLIC \
  TEST_BINARY=/path/to/sample.exe \
  bash Ghidra/Extensions/BSimEmbedding/scripts/run-headless-smoke-test.sh

Required:
  BSIM_EMBEDDING_SERVER   OpenAI-compatible embedding server base URL.
  GHIDRA_INSTALL_DIR      Ghidra installation to test. Required unless ANALYZE_HEADLESS is set.

Optional:
  ANALYZE_HEADLESS        Defaults to $GHIDRA_INSTALL_DIR/support/analyzeHeadless. When set, the
                          Ghidra under test is the installation that owns this launcher (symlinks
                          resolved), falling back to GHIDRA_INSTALL_DIR for a launcher outside an
                          installation layout.
  TEST_BINARY             Defaults to ./Minesweeper.exe when present in the workspace root.
  TEST_FUNCTION_ADDRESS   If set, search only this function address; otherwise use a tiny all-function search.
  WORK_DIR                Temp work directory. Defaults to /private/tmp/bsim-headless-smoke.XXXXXX.
  BUILD_EXTENSION=0       Reuse the existing Gradle zip for the Ghidra under test
                          (dist/BSimEmbedding-<version>_ghidra-<ghidraVersion>.zip) instead of
                          running ./gradlew buildExtension against it.
  RUN_LOCAL_GIT=1         Also test explicit local-git ingest with a generated temp repo.
  RUN_GITHUB_INGEST=1     Also test public GitHub source ingest.
  RUN_RENAME_APPLY=1      Also test apply-names and undo-names against the temp project.
  RUN_ALL_FUNCTION_SEARCH=1
                          Also run a broader all-function search.
  RUN_FULL_MATRIX=1       Enables RUN_LOCAL_GIT, RUN_GITHUB_INGEST, RUN_RENAME_APPLY,
                          and RUN_ALL_FUNCTION_SEARCH.
EOF
}

die() {
	echo "error: $*" >&2
	exit 1
}

[[ "${1:-}" != "-h" && "${1:-}" != "--help" ]] || {
	usage
	exit 0
}

[[ -n "$BSIM_EMBEDDING_SERVER" ]] || {
	usage >&2
	die "BSIM_EMBEDDING_SERVER is required"
}
[[ -n "$ANALYZE_HEADLESS" ]] || {
	usage >&2
	die "set GHIDRA_INSTALL_DIR (or ANALYZE_HEADLESS) to the Ghidra installation to test"
}
[[ -x "$ANALYZE_HEADLESS" ]] || die "ANALYZE_HEADLESS is not executable: $ANALYZE_HEADLESS"

# The Ghidra under test is the installation that owns analyzeHeadless (<home>/support/), with
# symlinks resolved. A launcher outside an installation layout (for example a source-tree
# RuntimeScripts copy) falls back to GHIDRA_INSTALL_DIR.
GHIDRA_HOME="$(cd -P "$(dirname "$(ghidra_resolve_path "$ANALYZE_HEADLESS")")/.." && pwd)"
if ! GHIDRA_PROPS="$(ghidra_install_props "$GHIDRA_HOME")"; then
	[[ -n "$GHIDRA_INSTALL_DIR" ]] ||
		die "cannot find the Ghidra installation for $ANALYZE_HEADLESS; set GHIDRA_INSTALL_DIR"
	GHIDRA_PROPS="$(ghidra_install_props "$GHIDRA_INSTALL_DIR")" ||
		die "GHIDRA_INSTALL_DIR is not a Ghidra installation: $GHIDRA_INSTALL_DIR"
	GHIDRA_HOME="$(cd -P "$GHIDRA_INSTALL_DIR" && pwd)"
fi
GHIDRA_VERSION="$(props_get "$GHIDRA_PROPS" application.version)"
GHIDRA_DIR_NAME="$(ghidra_settings_dir_name "$GHIDRA_PROPS")"
EXTENSION_VERSION="$(props_get "$ROOT/extension.properties" pluginVersion)"
# The zip ./gradlew buildExtension names after the extension and Ghidra versions (build.gradle).
ZIP_FILE="$ROOT/dist/BSimEmbedding-${EXTENSION_VERSION:-dev}_ghidra-${GHIDRA_VERSION}.zip"
echo "Ghidra under test: $GHIDRA_HOME ($GHIDRA_DIR_NAME)"

[[ -f "$TEST_BINARY" ]] || die "TEST_BINARY does not exist: $TEST_BINARY"
command -v unzip >/dev/null || die "unzip is required"
command -v python3 >/dev/null || die "python3 is required for JSONL validation"
if [[ "$RUN_LOCAL_GIT" == "1" ]]; then
	command -v git >/dev/null || die "git is required when RUN_LOCAL_GIT=1"
fi

if [[ "$BUILD_EXTENSION" == "1" ]]; then
	# Build the zip users install, compiled against the Ghidra under test.
	(cd "$ROOT" && GHIDRA_INSTALL_DIR="$GHIDRA_HOME" ./gradlew --no-daemon --quiet buildExtension)
fi

[[ -f "$ZIP_FILE" ]] || die "missing extension zip: $ZIP_FILE (run with BUILD_EXTENSION=1)"

WORK_DIR="${WORK_DIR:-$(mktemp -d /private/tmp/bsim-headless-smoke.XXXXXX)}"
SETTINGS_DIR="$WORK_DIR/settings"
PROJECT_DIR="$WORK_DIR/project"
DB_DIR="$WORK_DIR/db"
OUT_DIR="$WORK_DIR/out"
HOME_DIR="$WORK_DIR/home"
SOURCE_DIR="$WORK_DIR/source-dir"
LOCAL_GIT_DIR="$WORK_DIR/source-git"
PROJECT_NAME="BSimEmbeddingHeadlessSmoke"
PROGRAM_NAME="$(basename "$TEST_BINARY")"
USER_PREFIX="${USER:-ghidra}-ghidra"
PRIMARY_EXTENSION_ROOT="$SETTINGS_DIR/$USER_PREFIX/$GHIDRA_DIR_NAME/Extensions"
SCRIPT_PATH="$PRIMARY_EXTENSION_ROOT/BSimEmbedding/ghidra_scripts"

mkdir -p "$OUT_DIR" "$PROJECT_DIR" "$HOME_DIR"
for extension_root in \
		"$PRIMARY_EXTENSION_ROOT" \
		"$SETTINGS_DIR/ghidra/$GHIDRA_DIR_NAME/Extensions" \
		"$SETTINGS_DIR/$GHIDRA_DIR_NAME/Extensions"; do
	mkdir -p "$extension_root"
	unzip -q "$ZIP_FILE" -d "$extension_root"
done

mkdir -p "$SOURCE_DIR/include" "$SOURCE_DIR/src"
cat > "$SOURCE_DIR/include/mathy.h" <<'EOF'
#pragma once
static inline int local_add(int a, int b) {
    int c = a + b;
    return c;
}
int only_a_prototype(int x);
EOF
cat > "$SOURCE_DIR/src/mathy.c" <<'EOF'
#include "../include/mathy.h"
int useful_branch(int x) {
    int total = 0;
    for (int i = 0; i < x; ++i) {
        if ((i & 1) == 0) {
            total += local_add(i, x);
        } else {
            total -= i;
        }
    }
    return total;
}
EOF
cat > "$SOURCE_DIR/src/thing.cpp" <<'EOF'
namespace demo {
class Accumulator {
public:
    int run(int n) {
        int total = 1;
        while (n > 0) {
            total = total * n;
            --n;
        }
        return total;
    }
};
}
EOF

if [[ "$RUN_LOCAL_GIT" == "1" ]]; then
	cp -R "$SOURCE_DIR" "$LOCAL_GIT_DIR"
	git -C "$LOCAL_GIT_DIR" init -q
	git -C "$LOCAL_GIT_DIR" add .
	git -C "$LOCAL_GIT_DIR" \
		-c user.name="BSim Headless Smoke" \
		-c user.email="bsim-headless-smoke@example.invalid" \
		commit -q -m "fixture"
fi

reject_script_error() {
	local label="$1"
	if grep -q "SCRIPT ERROR\\|REPORT SCRIPT ERROR" "$OUT_DIR/$label.stdout" \
			"$OUT_DIR/$label.stderr"; then
		echo "Ghidra script error in $label" >&2
		tail -120 "$OUT_DIR/$label.stdout" >&2 || true
		tail -120 "$OUT_DIR/$label.stderr" >&2 || true
		return 1
	fi
}

run_pre() {
	local label="$1"
	shift
	env HOME="$HOME_DIR" GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$SETTINGS_DIR" \
		"$ANALYZE_HEADLESS" "$PROJECT_DIR" "$PROJECT_NAME" -scriptPath "$SCRIPT_PATH" \
		-preScript EmbeddingBsimHeadless.java "$@" \
		> "$OUT_DIR/$label.stdout" 2> "$OUT_DIR/$label.stderr"
	reject_script_error "$label"
}

run_post() {
	local label="$1"
	shift
	env HOME="$HOME_DIR" GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$SETTINGS_DIR" \
		"$ANALYZE_HEADLESS" "$PROJECT_DIR" "$PROJECT_NAME" -scriptPath "$SCRIPT_PATH" \
		-process "$PROGRAM_NAME" -noanalysis \
		-postScript EmbeddingBsimHeadless.java "$@" \
		> "$OUT_DIR/$label.stdout" 2> "$OUT_DIR/$label.stderr"
	reject_script_error "$label"
}

run_import_post() {
	local label="$1"
	shift
	env HOME="$HOME_DIR" GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$SETTINGS_DIR" \
		"$ANALYZE_HEADLESS" "$PROJECT_DIR" "$PROJECT_NAME" -scriptPath "$SCRIPT_PATH" \
		-import "$TEST_BINARY" \
		-postScript EmbeddingBsimHeadless.java "$@" \
		> "$OUT_DIR/$label.stdout" 2> "$OUT_DIR/$label.stderr"
	reject_script_error "$label"
}

validate_jsonl() {
	local file="$1"
	python3 - "$file" <<'PY'
import json
import sys
path = sys.argv[1]
count = 0
with open(path, "r", encoding="utf-8") as stream:
    for line in stream:
        if line.strip():
            json.loads(line)
            count += 1
if count == 0:
    raise SystemExit(f"no JSON records in {path}")
print(count)
PY
}

summary_field() {
	local file="$1"
	local key="$2"
	python3 - "$file" "$key" <<'PY'
import json
import sys
path, key = sys.argv[1:3]
value = None
with open(path, "r", encoding="utf-8") as stream:
    for line in stream:
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("recordType") == "summary":
            value = record.get(key)
if value is None:
    raise SystemExit(f"missing summary field {key} in {path}")
print(value)
PY
}

first_search_stable_id() {
	local file="$1"
	python3 - "$file" <<'PY'
import json
import sys
with open(sys.argv[1], "r", encoding="utf-8") as stream:
    for line in stream:
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("recordType") == "searchResult":
            print(record["matchStableId"])
            break
    else:
        raise SystemExit("no searchResult record")
PY
}

first_data_source_id_matching() {
	local file="$1"
	local needle="$2"
	python3 - "$file" "$needle" <<'PY'
import json
import sys
path, needle = sys.argv[1:3]
with open(path, "r", encoding="utf-8") as stream:
    for line in stream:
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("recordType") == "dataSource" and needle in json.dumps(record):
            print(record["dataSourceId"])
            break
    else:
        raise SystemExit(f"no dataSource containing {needle}")
PY
}

echo "Work directory: $WORK_DIR"
echo "Project: $PROJECT_DIR/$PROJECT_NAME"
echo "Database: $DB_DIR"

run_pre 01-configure \
	--command configure-db \
	--db "$DB_DIR" \
	--server "$BSIM_EMBEDDING_SERVER" \
	--output "$OUT_DIR/configure.jsonl"

run_import_post 02-ingest-program \
	--command ingest-program \
	--db "$DB_DIR" \
	--min-tokens 12 \
	--output "$OUT_DIR/ingest-program.jsonl"

run_pre 03-ingest-local-dir \
	--command ingest-source \
	--db "$DB_DIR" \
	--source-kind local-dir \
	--source "$SOURCE_DIR" \
	--label local-fixture \
	--output "$OUT_DIR/ingest-local-dir.jsonl"

if [[ "$RUN_LOCAL_GIT" == "1" ]]; then
	run_pre 04-ingest-local-git \
		--command ingest-source \
		--db "$DB_DIR" \
		--source-kind local-git \
		--source "$LOCAL_GIT_DIR" \
		--ref HEAD \
		--label local-git-fixture \
		--output "$OUT_DIR/ingest-local-git.jsonl"
fi

if [[ "$RUN_GITHUB_INGEST" == "1" ]]; then
	run_pre 05-ingest-github \
		--command ingest-source \
		--db "$DB_DIR" \
		--source-kind github \
		--source "$GITHUB_SOURCE" \
		--ref "$GITHUB_REF" \
		--output "$OUT_DIR/ingest-github.jsonl"
fi

run_post 06-status \
	--command status \
	--db "$DB_DIR" \
	--output "$OUT_DIR/status.jsonl"

if [[ -n "$TEST_FUNCTION_ADDRESS" ]]; then
	run_post 07-search \
		--command search-program \
		--db "$DB_DIR" \
		--scope address \
		--address "$TEST_FUNCTION_ADDRESS" \
		--top-n 5 \
		--match-scope all \
		--output "$OUT_DIR/search.jsonl"
else
	run_post 07-search \
		--command search-program \
		--db "$DB_DIR" \
		--scope all \
		--top-n 1 \
		--match-scope all \
		--output "$OUT_DIR/search.jsonl"
fi

STABLE_ID="$(first_search_stable_id "$OUT_DIR/search.jsonl")"
run_post 08-reverse \
	--command reverse-search \
	--db "$DB_DIR" \
	--stable-id "$STABLE_ID" \
	--top-n 5 \
	--match-scope all \
	--output "$OUT_DIR/reverse.jsonl"

if [[ "$RUN_ALL_FUNCTION_SEARCH" == "1" ]]; then
	run_post 09-search-all-filtered \
		--command search-program \
		--db "$DB_DIR" \
		--scope all \
		--top-n 2 \
		--match-scope source \
		--min-match-tokens 12 \
		--output "$OUT_DIR/search-all-filtered.jsonl"
fi

run_post 10-suggest-names \
	--command suggest-names \
	--db "$DB_DIR" \
	--min-binary-tokens 12 \
	--min-source-tokens 12 \
	--min-similarity 0.1 \
	--mutual-top all \
	--source-mode all \
	--output "$OUT_DIR/suggest-names.jsonl"

if [[ "$RUN_RENAME_APPLY" == "1" ]]; then
	run_post 11-apply-names \
		--command apply-names \
		--db "$DB_DIR" \
		--apply \
		--undo-log "$OUT_DIR/undo.jsonl" \
		--min-binary-tokens 12 \
		--min-source-tokens 12 \
		--min-similarity 0.1 \
		--mutual-top all \
		--source-mode all \
		--output "$OUT_DIR/apply-names.jsonl"
	run_post 12-undo-names \
		--command undo-names \
		--db "$DB_DIR" \
		--undo-log "$OUT_DIR/undo.jsonl" \
		--output "$OUT_DIR/undo-names.jsonl"
fi

run_post 13-status-before-remove \
	--command status \
	--db "$DB_DIR" \
	--output "$OUT_DIR/status-before-remove.jsonl"

REMOVE_ID="$(first_data_source_id_matching "$OUT_DIR/status-before-remove.jsonl" "local-fixture")"
run_pre 14-remove-data-source \
	--command remove-data-source \
	--db "$DB_DIR" \
	--data-source-id "$REMOVE_ID" \
	--apply \
	--output "$OUT_DIR/remove-data-source.jsonl"

run_pre 15-status-after-remove \
	--command status \
	--db "$DB_DIR" \
	--output "$OUT_DIR/status-after-remove.jsonl"

for file in "$OUT_DIR"/*.jsonl; do
	records="$(validate_jsonl "$file")"
	echo "JSONL $(basename "$file") records=$records"
done

{
	echo "work=$WORK_DIR"
	echo "db=$DB_DIR"
	echo "project=$PROJECT_DIR"
	echo "model=$(summary_field "$OUT_DIR/configure.jsonl" modelId)"
	echo "dimension=$(summary_field "$OUT_DIR/configure.jsonl" dimension)"
	echo "program_ingested=$(summary_field "$OUT_DIR/ingest-program.jsonl" ingestedFunctions)"
	echo "local_dir_ingested=$(summary_field "$OUT_DIR/ingest-local-dir.jsonl" ingestedFunctions)"
	if [[ -f "$OUT_DIR/ingest-local-git.jsonl" ]]; then
		echo "local_git_ingested=$(summary_field "$OUT_DIR/ingest-local-git.jsonl" ingestedFunctions)"
	fi
	if [[ -f "$OUT_DIR/ingest-github.jsonl" ]]; then
		echo "github_ingested=$(summary_field "$OUT_DIR/ingest-github.jsonl" ingestedFunctions)"
	fi
	echo "status_function_count=$(summary_field "$OUT_DIR/status.jsonl" functionCount)"
	echo "search_results=$(summary_field "$OUT_DIR/search.jsonl" resultCount)"
	echo "reverse_results=$(summary_field "$OUT_DIR/reverse.jsonl" resultCount)"
	if [[ -f "$OUT_DIR/search-all-filtered.jsonl" ]]; then
		echo "search_all_filtered_results=$(summary_field "$OUT_DIR/search-all-filtered.jsonl" resultCount)"
	fi
	echo "suggest_candidates=$(summary_field "$OUT_DIR/suggest-names.jsonl" candidateCount)"
	if [[ -f "$OUT_DIR/apply-names.jsonl" ]]; then
		echo "apply_renamed=$(summary_field "$OUT_DIR/apply-names.jsonl" renamed)"
		echo "undo_restored=$(summary_field "$OUT_DIR/undo-names.jsonl" restored)"
	fi
	echo "removed_count=$(summary_field "$OUT_DIR/remove-data-source.jsonl" removedFunctions)"
	echo "after_remove_function_count=$(summary_field "$OUT_DIR/status-after-remove.jsonl" functionCount)"
} | tee "$OUT_DIR/final-summary.txt"
