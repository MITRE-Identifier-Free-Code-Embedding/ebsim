#!/usr/bin/env bash
case ${BASH_VERSION:-} in
  ''|[012].*|3.[01]|3.[01].*)
    printf '%s\n' 'Bash 3.2 or newer is required.' >&2
    exit 2
    ;;
esac

set -euo pipefail
set +x
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

refuse() {
    printf '%s\n' "$1" >&2
    exit 2
}

: "${SCRATCH:?Set SCRATCH to a fresh owner-only scratch directory}"
[[ "$SCRATCH" = /* && -d "$SCRATCH" && -O "$SCRATCH" &&
    "$SCRATCH" = "$(cd -- "$SCRATCH" && pwd -P)" ]] ||
    refuse 'SCRATCH must be an absolute, physical directory you own'
[[ $(find "$SCRATCH" -prune -perm 0700 -print) = "$SCRATCH" ]] ||
    refuse 'SCRATCH must have mode 0700'
[[ ! -L "$SCRATCH/retained" ]] || refuse 'SCRATCH/retained must not be a symlink'
mkdir -p "$SCRATCH/retained"

assert() {
    local filter=$1
    shift
    jq -e -L "$here" "include \"acceptance\"; $filter" "$@" >/dev/null
}

request() {
    local key=$1
    shift
    if [[ "$BASE" =~ $loopback ]]; then
        set -- --noproxy '127.0.0.1,localhost,::1' "$@"
    fi
    if [[ -n "$key" ]]; then
        printf 'header = "Authorization: Bearer %s"\n' "$key" |
            curl --disable --config - --silent --show-error --max-time "$timeout" "$@"
    else
        curl --disable --silent --show-error --max-time "$timeout" "$@"
    fi
}

post() {
    local key=$1 payload=$2
    shift 2
    request "$key" "$@" -H 'Content-Type: application/json' \
        --data-binary "@$payload" "$BASE/embeddings"
}

body() {
    # The probes set truncate_prompt_tokens only to keep the control requests comparable.
    jq -n --arg model "$MODEL" --arg input "$1" \
        '{model: $model, input: $input, truncate_prompt_tokens: -1}'
}

denial() {
    local key=$1 output=$2 status rc=0
    : > "$output"
    status=$(post "$key" "$SCRATCH/short-request.json" --fail-with-body --no-show-error \
        --output "$output" --write-out '%{http_code}') || rc=$?
    [[ "$rc" = 22 && "$status" =~ ^(${AUTH_DENIED_STATUS:-401|403})$ ]]
}

smoke() {
    local key=${EBSIM_API_KEY:-} rc=0
    body 'unsigned int sum(unsigned int a, unsigned int b) { return a + b; }' \
        > "$SCRATCH/short-request.json"
    body 'int is_zero(int value) { return value == 0; }' > "$SCRATCH/second-request.json"
    jq -s '.[0] + {input: [.[].input]}' "$SCRATCH/"{short,second}-request.json \
        > "$SCRATCH/batch-request.json"

    if [[ -n "$key" ]]; then
        local wrong
        wrong=$(openssl rand -hex 24)
        printf '%s\n' "$key" "$wrong" > "$SCRATCH/key-patterns"
        denial "$wrong" "$SCRATCH/wrong-key-response.json" || rc=1
        denial '' "$SCRATCH/missing-key-response.json" || rc=1
        local key_scan=0
        grep -q -F -f "$SCRATCH/key-patterns" -- \
            "$SCRATCH/"{wrong,missing}-key-response.json || key_scan=$?
        [[ "$key_scan" = 1 ]] || rc=1
        if [[ "$rc" != 0 ]]; then
            printf '%s\n' 'Authorization gate failed (expected HTTP 401 or 403 and no key disclosure)' >&2
            return 1
        fi
    else
        # Record that this run used no key, so a later scan may skip only this case.
        printf '%s\n' 'keyless' > "$SCRATCH/keyless-run"
    fi

    request "$key" --fail-with-body --output "$SCRATCH/models.json" "$BASE/models"
    # shellcheck disable=SC2016
    assert 'advertised($model)' --arg model "$MODEL" "$SCRATCH/models.json" ||
        { printf '%s\n' 'Selected model is absent from discovery' >&2; return 1; }

    post "$key" "$SCRATCH/short-request.json" --fail-with-body --output "$SCRATCH/short.json"
    assert 'embeddings(1)' "$SCRATCH/short.json" ||
        { printf '%s\n' 'Short embedding failed shape, index, or normalization' >&2; return 1; }

    post "$key" "$SCRATCH/second-request.json" --fail-with-body --output "$SCRATCH/second.json"
    post "$key" "$SCRATCH/batch-request.json" --fail-with-body --output "$SCRATCH/batch.json"
    # shellcheck disable=SC2016
    assert 'matches_order($first[0]; $second[0]; $noise)' \
        --slurpfile first "$SCRATCH/short.json" --slurpfile second "$SCRATCH/second.json" \
        --argjson noise "${BATCH_NOISE:-0.000001}" "$SCRATCH/batch.json" ||
        { printf '%s\n' 'Batch embeddings do not match singleton inputs in order' >&2; return 1; }
    printf '%s\n' 'Discovery and embedding smoke checks passed'
}

direct() {
    local input=$1 output=$2
    jq -n --arg model "$MODEL" --rawfile input "$input" \
        '{model: $model, input: $input, truncate_prompt_tokens: -1}' > "$SCRATCH/direct-request.json"
    post "${EBSIM_API_KEY:-}" "$SCRATCH/direct-request.json" --fail-with-body --output "$output"
    assert 'embeddings(1)' "$output" ||
        { printf '%s\n' 'Direct embedding failed shape, index, or normalization' >&2; return 1; }
}

reject_over() {
    local input=$1 status rc=0
    jq -n --arg model "$MODEL" --rawfile input "$input" \
        '{model: $model, input: $input, truncate_prompt_tokens: -1}' > "$SCRATCH/over-request.json"
    status=$(post "${EBSIM_API_KEY:-}" "$SCRATCH/over-request.json" --fail-with-body --no-show-error \
        --output "$SCRATCH/over-response.json" --write-out '%{http_code}') || rc=$?
    [[ "$rc" = 22 && ( "$status" = 400 || "$status" = 413 || "$status" = 422 ) ]] ||
        { printf '%s\n' 'Expected HTTP 400, 413, or 422 for the over-limit input' >&2; return 1; }
    # Confirm the body names a context/token limit, not a proxy body-size or schema error.
    jq -e '.. | strings | test("context.{0,40}(long|limit|length|size)|exceed.{0,40}(token|context)|too many tokens|must have less than [0-9]+ tokens"; "i") | select(.)' \
        "$SCRATCH/over-response.json" >/dev/null ||
        { printf '%s\n' 'The response did not identify a context or token limit' >&2; return 1; }
}

fixture() {
    local count=$1 case_dir=$2 suffix=$3
    [[ "$count" =~ ^[1-9][0-9]*$ && ( "$suffix" = a || "$suffix" = b ) ]] ||
        refuse 'fixture requires a positive line count and suffix a or b'
    mkdir -p "$case_dir/source"
    awk -v count="$count" -v suffix="$suffix" 'BEGIN {
        print "unsigned long verify_embedding(unsigned long value)"
        print "{"
        for (i = 1; i <= count; i++) printf "    value += %dUL;\n", i
        if (suffix == "a") print "    return (value << 5) ^ 0x55555555UL;"
        else print "    return (value < 1024UL) ? 1024UL - value : 0UL;"
        print "}"
    }' > "$case_dir/source/fixture.c"
    # SourceRepoScanner joins the normalized signature and normalized body with one LF.
    awk 'NR == 1 { print; next } { for (i = 1; i <= NF; i++) {
        printf "%s%s", separator, $i; separator = " "
    } }' "$case_dir/source/fixture.c" > "$case_dir/payload.txt"
}

headless() {
    local case_dir=$1 cuts=$2
    : "${GHIDRA_INSTALL_DIR:?Set GHIDRA_INSTALL_DIR to the isolated Ghidra installation}"
    [[ "$case_dir" = "$SCRATCH/"* && -f "$case_dir/source/fixture.c" ]] ||
        refuse 'headless requires a case under SCRATCH containing source/fixture.c'
    case_dir=$(cd -- "$case_dir" && pwd -P)
    [[ "$case_dir" = "$SCRATCH/"* && ! -e "$case_dir/db" && ! -L "$case_dir/db" ]] ||
        refuse 'headless requires a physical case under SCRATCH and an unused database path'
    mkdir -p "$case_dir/project"
    local -a auth=()
    if [[ -n "${EBSIM_API_KEY:-}" ]]; then
        export EBSIM_API_KEY
        auth=(--api-key-env EBSIM_API_KEY)
    fi
    export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }\
-Debsim.engine.settingsFile=\"$case_dir/engine.properties\" \
-Debsim.engine.cacheDir=\"$case_dir/engine-cache\" \
-Dapplication.settingsdir=\"$case_dir/ghidra-settings\" \
-Dapplication.cachedir=\"$case_dir/ghidra-cache\" \
-Dapplication.tempdir=\"$case_dir/ghidra-temp\""
    local analyze="$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
    "$analyze" "$case_dir/project" verify \
        -preScript EmbeddingBsimHeadless.java --command configure-db \
        --db "$case_dir/db" --server "$BASE" --model "$MODEL" ${auth[@]+"${auth[@]}"} \
        --output "$case_dir/configure.jsonl" > "$case_dir/configure.log" 2>&1 ||
        { printf '%s\n' 'Headless configuration failed. Check the private configure.log.' >&2; return 1; }
    assert 'published' -s "$case_dir/configure.jsonl" ||
        { printf '%s\n' 'Headless configuration did not verify the published fingerprint' >&2; return 1; }
    "$analyze" "$case_dir/project" verify \
        -preScript EmbeddingBsimHeadless.java --command ingest-source \
        --db "$case_dir/db" --source-kind local-dir --source "$case_dir/source" \
        ${auth[@]+"${auth[@]}"} --output "$case_dir/ingest.jsonl" > "$case_dir/ingest.log" 2>&1 ||
        { printf '%s\n' 'Headless ingest failed. Check the private ingest.log.' >&2; return 1; }
    # shellcheck disable=SC2016
    assert 'ingested($cuts)' -s --argjson cuts "$cuts" "$case_dir/ingest.jsonl" ||
        { printf '%s\n' 'Headless ingest did not store a row with the expected cut count' >&2; return 1; }
}

case ${1:-} in
    fixture) fixture "$2" "$3" "$4" ;;
    assert)
        shift
        rc=0
        assert "$@" || rc=$?
        if (( rc != 0 )); then
            printf '%s\n' 'Assertion failed. Check the acceptance evidence.' >&2
            exit "$rc"
        fi
        ;;
    cleanup)
        temp_root=$(cd -- "${TMPDIR:-/tmp}" && pwd -P) ||
            refuse 'cleanup could not locate the physical temporary directory'
        [[ "${SCRATCH%/*}" = "$temp_root" &&
            "${SCRATCH##*/}" =~ ^ebsim-acceptance\.[a-zA-Z0-9]{10}$ ]] ||
            refuse 'cleanup requires a SCRATCH directory created with the ebsim-acceptance template'
        rm -rf -- "$SCRATCH"
        ;;
    scan)
        if [[ ! -e "$SCRATCH/key-patterns" && ! -L "$SCRATCH/key-patterns" &&
            -z "${EBSIM_API_KEY:-}" && -f "$SCRATCH/keyless-run" && ! -L "$SCRATCH/keyless-run" ]]; then
            printf '%s\n' 'Key scan skipped. The smoke check recorded a keyless run.'
            exit 0
        fi
        [[ -f "$SCRATCH/key-patterns" && ! -L "$SCRATCH/key-patterns" &&
            -s "$SCRATCH/key-patterns" ]] || refuse 'scan requires a nonempty SCRATCH/key-patterns file'
        rc=0
        grep -r -q -F -f "$SCRATCH/key-patterns" -- "$SCRATCH/retained" || rc=$?
        case $rc in
            0) printf '%s\n' 'A key was found in retained diagnostics' >&2; exit 1 ;;
            1) printf '%s\n' 'No keys found in retained diagnostics' ;;
            *) refuse 'Could not scan retained diagnostics for keys' ;;
        esac
        ;;
    smoke|direct|reject_over|headless)
        : "${BASE:?Set BASE to the documented URL ending in /v1}"
        : "${MODEL:?Set MODEL to the ID advertised by /v1/models}"
        loopback='^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/v1$'
        remote_https='^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]+)?/v1$'
        if [[ ! "$BASE" =~ $loopback ]]; then
            [[ "${EBSIM_ALLOW_REMOTE_HTTPS:-}" = 1 && "$BASE" =~ $remote_https ]] ||
                refuse 'BASE must be a loopback HTTP(S) URL ending in /v1 or an explicitly allowed remote HTTPS URL (EBSIM_ALLOW_REMOTE_HTTPS=1)'
        fi
        [[ -z "${EBSIM_API_KEY:-}" || "$EBSIM_API_KEY" =~ ^[a-zA-Z0-9._~+/-]+=*$ ]] ||
            refuse 'EBSIM_API_KEY contains characters outside the bearer token format'
        if [[ "$1" != headless ]]; then
            timeout=${EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS:-600}
            [[ "$timeout" =~ ^[1-9][0-9]*$ ]] ||
                refuse 'EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS must be a positive integer'
        fi
        "$@"
        ;;
    *) refuse 'Usage: bash acceptance.sh smoke|direct|reject_over|fixture|headless|assert|scan|cleanup ...' ;;
esac
