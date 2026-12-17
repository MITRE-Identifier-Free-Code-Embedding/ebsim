#!/bin/sh
set -eu
umask 077

entry=$(cd "$(dirname "$0")/../docs/deploy" && pwd -P)/remote-gpu-kit/run-remote-gpu
scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd -P)
pid=

cleanup() {
    if [ -n "$pid" ]; then
        if [ -s "$scratch/wrapper-pid" ]; then
            wrapper_pid=$(cat "$scratch/wrapper-pid")
            if [ "$wrapper_pid" != "$pid" ] && kill -0 "$wrapper_pid" 2>/dev/null; then
                kill -TERM "$wrapper_pid" 2>/dev/null || :
            fi
        fi
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

fail() {
    printf 'Remote GPU kit fixture: %s\n' "$*" >&2
    exit 1
}

[ -f "$entry" ] || fail 'entry point is missing'

module="$scratch/unpacked module"
artifacts="$scratch/staged artifacts"
cache="$scratch/writable cache"
key="$scratch/service key"
wrapper="$module/scripts/serve-embedding-model"
jar="$module/scripts/ebsim-serve.jar"
manifest="$module/data/fingerprint/manifest.json"
gpu=GPU-01234567-89ab-CDEF-0123-456789abcdef
mkdir -p "$module/scripts" "$module/data/fingerprint" "$artifacts" "$cache"
: > "$jar"
printf '{}\n' > "$manifest"
printf '%s' '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > "$scratch/expected-key"
{ cat "$scratch/expected-key"; printf '\n'; } > "$key"
chmod 400 "$key"
ln -s "$module" "$scratch/module-link"
ln -s "$artifacts" "$scratch/artifact-link"
ln -s "$cache" "$scratch/cache-link"

cat > "$wrapper" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$@" > "$FIXTURE/argv"
printf '%s\n' "$EBSIM_HOME" "$CUDA_VISIBLE_DEVICES" "$JAVA_TOOL_OPTIONS" > "$FIXTURE/options"
[ "${_JAVA_OPTIONS+x}${JDK_JAVA_OPTIONS+x}" = '' ] || { printf 'Inherited Java options\n' >&2; exit 44; }
[ "${LLAMA_API_KEY+x}${LLAMA_API_KEY_FILE+x}" = '' ] || { printf 'Inherited child keys\n' >&2; exit 45; }
IFS= read -r expected_key < "$FIXTURE/expected-key" || [ -n "$expected_key" ]
[ "$EBSIM_API_KEY" = "$expected_key" ] || { printf 'Key handoff failed\n' >&2; exit 46; }
unset EBSIM_API_KEY expected_key

case "$FIXTURE_RESULT" in
    artifact) printf 'Pinned artifact verification failed\n' >&2; exit 41 ;;
    cuda) printf 'CUDA required but unavailable\n' >&2; exit 42 ;;
    rejected) exit 43 ;;
esac

[ "$1" = --host ] && [ "$3" = --port ]
"$FIXTURE/stand-in-child" 60 &
child=$!
stop() {
    kill -TERM "$child" 2>/dev/null || :
    wait "$child" 2>/dev/null || :
    printf 'stopped\n' > "$FIXTURE/stopped"
    exit 0
}
trap stop TERM
printf '%s\n' "$$" > "$FIXTURE/wrapper-pid"
printf '%s\n' "$child" > "$FIXTURE/child-pid"
printf 'EBSIM_READY http://%s:%s\n' "$2" "$4"
wait "$child"
EOF
chmod 700 "$wrapper"
mkdir "$scratch/fixture-bin"
cat > "$scratch/fixture-bin/cat" <<'EOF'
#!/bin/sh
if [ -n "${EBSIM_API_KEY-}" ]; then
    printf 'Unexpected key in cat environment\n' >&2
    exit 1
fi
if [ "$#" -eq 1 ] && [ "$1" = /proc/self/mountinfo ] && [ -n "${FIXTURE_MOUNTINFO-}" ]; then
    if [ "${FIXTURE_SWAP_AFTER_OPEN-}" = yes ]; then
        mv "$FIXTURE/replacement" "$EBSIM_KEY_FILE"
        : > "$FIXTURE/swapped"
    fi
    exec /bin/cat "$FIXTURE_MOUNTINFO"
fi
exec /bin/cat "$@"
EOF
cat > "$scratch/fixture-bin/uname" <<'EOF'
#!/bin/sh
if [ -n "${FIXTURE_MOUNTINFO-}" ]; then
    printf 'Linux\n'
else
    exec /usr/bin/uname "$@"
fi
EOF
cat > "$scratch/fixture-bin/stat" <<'EOF'
#!/bin/sh
if [ "${FIXTURE_SWAP_AFTER_STAT-}" = yes ] && [ "$3" = "$EBSIM_KEY_FILE" ]; then
    mode=$(/usr/bin/stat "$@") || exit
    mv "$FIXTURE/replacement" "$EBSIM_KEY_FILE"
    printf '%s\n' "$mode"
else
    exec /usr/bin/stat "$@"
fi
EOF
export FIXTURE_PERL
FIXTURE_PERL=$(command -v perl)
cat > "$scratch/fixture-bin/perl" <<'EOF'
#!/bin/sh
if [ -n "${FIXTURE_FOREIGN_ANCESTOR-}" ]; then
    exec "$FIXTURE_PERL" -I "$FIXTURE" -MForeignAncestor "$@"
fi
exec "$FIXTURE_PERL" "$@"
EOF
cat > "$scratch/ForeignAncestor.pm" <<'EOF'
package ForeignAncestor;
BEGIN {
    *CORE::GLOBAL::lstat = sub ($) {
        my ($path) = @_;
        my @entry = CORE::lstat($path);
        if (@entry && $path eq $ENV{FIXTURE_FOREIGN_ANCESTOR}) {
            $entry[4] = $> == 12345 ? 12346 : 12345;
        }
        return @entry;
    };
}
1;
EOF
cat > "$scratch/stand-in-child" <<'EOF'
#!/bin/sh
if [ -n "${EBSIM_API_KEY-}" ]; then
    printf 'Unexpected key in child environment\n' >&2
    exit 1
fi
exec sleep "$@"
EOF
chmod 700 "$scratch/fixture-bin/"* "$scratch/stand-in-child"

export FIXTURE="$scratch" FIXTURE_RESULT=ready
export EBSIM_HOME="$scratch/module-link" EBSIM_ARTIFACT_DIR="$scratch/artifact-link"
export EBSIM_CACHE_DIR="$scratch/cache-link" EBSIM_KEY_FILE="$key" EBSIM_GPU_UUID="$gpu"
unset EBSIM_API_KEY
export LLAMA_API_KEY=stale-child-key LLAMA_API_KEY_FILE=/stale/key
export CUDA_VISIBLE_DEVICES=0,1
export JAVA_TOOL_OPTIONS=-Dghidra.bsim.embedding.fingerprintManifest=/stale/manifest
export JDK_JAVA_OPTIONS=-Debsim.engine.settingsFile=/stale/settings
export _JAVA_OPTIONS=-Debsim.engine.cacheDir=/stale/cache
unset EBSIM_PORT EBSIM_CONTEXT

scan_output() {
    for output in argv stdout stderr; do
        if [ -f "$scratch/$output" ] && grep -Fq -f "$scratch/expected-key" "$scratch/$output"; then
            fail "key leaked in $output"
        fi
    done
}

assert_rejected() {
    label=$1
    shift
    rm -f "$scratch/argv"
    if FIXTURE_RESULT=rejected "$@" > "$scratch/stdout" 2> "$scratch/stderr"; then
        fail "$label was accepted"
    fi
    [ ! -e "$scratch/argv" ] || fail "$label reached the wrapper"
    [ -s "$scratch/stderr" ] || fail "$label produced no diagnostic"
    scan_output
}

assert_ready() {
    host=$1 port=$2 context=$3
    shift 3
    rm -f "$scratch/stopped" "$scratch/wrapper-pid" "$scratch/child-pid"
    EBSIM_API_KEY=stale-key sh -x "$entry" "$@" > "$scratch/stdout" 2> "$scratch/stderr" &
    pid=$!
    attempts=0
    while ! grep -q '^EBSIM_READY ' "$scratch/stdout"; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$attempts" -ge 10 ]; then
            scan_output
            cat "$scratch/stderr" >&2
            fail "wrapper did not report readiness for $host:$port"
        fi
        attempts=$((attempts + 1))
        sleep 1
    done
    [ "$(cat "$scratch/wrapper-pid")" = "$pid" ] || fail 'wrapper did not inherit the entry point PID'
    child_pid=$(cat "$scratch/child-pid")
    [ "$(cat "$scratch/stdout")" = "EBSIM_READY http://$host:$port" ] || fail 'unexpected ready line'
    printf '%s\n' --host "$host" --port "$port" --folder "$artifacts" --quant Q8_0 \
        --context "$context" --require-cuda --api-key env:EBSIM_API_KEY > "$scratch/expected-argv"
    cmp -s "$scratch/expected-argv" "$scratch/argv" || fail 'unexpected wrapper arguments'
    printf '%s\n' "$module" "$gpu" \
        "\"-Debsim.engine.settingsFile=$cache/settings.properties\" \"-Debsim.engine.cacheDir=$cache/cache\"" \
        > "$scratch/expected-options"
    cmp -s "$scratch/expected-options" "$scratch/options" || fail 'unexpected isolation or GPU options'
    scan_output
    kill -TERM "$pid"
    stop_status=0
    wait "$pid" || stop_status=$?
    finished_pid=$pid
    pid=
    rm -f "$scratch/wrapper-pid" "$scratch/child-pid"
    [ "$stop_status" -eq 0 ] || fail 'wrapper exited unsuccessfully after TERM'
    ! kill -0 "$finished_pid" 2>/dev/null || fail 'wrapper remained after TERM'
    [ "$(cat "$scratch/stopped")" = stopped ] || fail 'wrapper TERM trap did not complete'
    ! kill -0 "$child_pid" 2>/dev/null || fail 'wrapper child remained after TERM'
    scan_output
}

export PATH="$scratch/fixture-bin:$PATH"
assert_ready 127.0.0.1 8080 32768
chmod 600 "$key"
cat "$scratch/expected-key" > "$key"
export EBSIM_PORT=auto EBSIM_CONTEXT=2048
assert_ready 127.0.0.1 auto 2048
unset EBSIM_PORT
if [ "$(id -u)" -eq 0 ]; then
    assert_rejected 'root container' sh "$entry" --container
else
    assert_ready 0.0.0.0 8080 2048 --container
    assert_rejected 'container port override' env EBSIM_PORT=auto sh "$entry" --container
fi

assert_rejected 'unknown argument' sh "$entry" --unknown
assert_rejected 'extra argument' sh "$entry" --container extra
newline_module="$module
"
cp -R "$module" "$newline_module"
ln -s "$newline_module" "$scratch/newline-module-link"
assert_rejected 'newline in module path' env EBSIM_HOME="$newline_module" sh "$entry"
assert_rejected 'newline in physical module path' env EBSIM_HOME="$scratch/newline-module-link" sh "$entry"
assert_rejected 'missing module' env EBSIM_HOME="$scratch/missing" sh "$entry"
assert_rejected 'missing artifact directory' env EBSIM_ARTIFACT_DIR="$scratch/missing" sh "$entry"
assert_rejected 'missing cache directory' env EBSIM_CACHE_DIR="$scratch/missing" sh "$entry"
assert_rejected 'cache aliases artifacts' env EBSIM_CACHE_DIR="$scratch/artifact-link" sh "$entry"
mkdir "$artifacts/nested cache" "$scratch/\"cache"
assert_rejected 'cache inside artifacts' env EBSIM_CACHE_DIR="$artifacts/nested cache" sh "$entry"
assert_rejected 'quote in cache path' env EBSIM_CACHE_DIR="$scratch/\"cache" sh "$entry"
control_cache="$scratch/cache$(printf '\t')"
newline_cache="$scratch/cache
"
mkdir "$control_cache" "$newline_cache"
assert_rejected 'control in cache path' env EBSIM_CACHE_DIR="$control_cache" sh "$entry"
assert_rejected 'trailing newline in physical cache path' env EBSIM_CACHE_DIR="$newline_cache" sh "$entry"
for separator in ':' ';'; do
    split_cache="$scratch/cache${separator}suffix"
    mkdir "$split_cache"
    assert_rejected "library path separator $separator" env EBSIM_CACHE_DIR="$split_cache" sh "$entry"
done
cache_parent="$scratch/cache parent"
mkdir -p "$cache_parent/intermediate/cache"
chmod 755 "$cache_parent"
assert_rejected 'foreign-owned private cache ancestor' env FIXTURE_FOREIGN_ANCESTOR="$cache_parent" \
    EBSIM_CACHE_DIR="$cache_parent/intermediate/cache" sh "$entry"
grep -q 'cache ancestor.*owned by root or the service UID' "$scratch/stderr" ||
    fail 'missing cache ancestor ownership diagnostic'
chmod 777 "$cache_parent"
assert_rejected 'non-sticky writable cache ancestor' env EBSIM_CACHE_DIR="$cache_parent/intermediate/cache" sh "$entry"
grep -q 'cache ancestor' "$scratch/stderr" || fail 'missing cache ancestor diagnostic'
original_cache_dir=$EBSIM_CACHE_DIR
original_cache=$cache
cache="$cache_parent/intermediate/cache"
EBSIM_CACHE_DIR=$cache
for mode in 1777 700; do
    chmod "$mode" "$cache_parent"
    assert_ready 127.0.0.1 8080 2048
done
cache=$original_cache
EBSIM_CACHE_DIR=$original_cache_dir
chmod 770 "$cache"
assert_rejected 'group-writable cache root' sh "$entry"
chmod 700 "$cache"
mkdir -p "$cache/cache/engine/stub/cuda-test/runtime"
chmod 707 "$cache/cache/engine/stub/cuda-test/runtime"
assert_rejected 'other-writable runtime directory' sh "$entry"
chmod 700 "$cache/cache/engine/stub/cuda-test/runtime"
touch "$cache/cache/engine/stub/cuda-test/runtime/libcuda.so"
chmod 660 "$cache/cache/engine/stub/cuda-test/runtime/libcuda.so"
assert_rejected 'group-writable runtime library' sh "$entry"
chmod 600 "$cache/cache/engine/stub/cuda-test/runtime/libcuda.so"
assert_ready 127.0.0.1 8080 2048
chmod 500 "$cache"
if [ ! -w "$cache" ]; then
    assert_rejected 'unwritable cache' sh "$entry"
fi
chmod 700 "$cache"

for input in "$module" "$artifacts" "$cache"; do
    cp "$key" "$input/key"
    assert_rejected 'key inside another input' env EBSIM_KEY_FILE="$input/key" sh "$entry"
    rm "$input/key"
done
assert_rejected 'module nested in artifact directory' env EBSIM_ARTIFACT_DIR="$scratch" sh "$entry"

mount_line() {
    mount_target=$(printf '%s\n' "$4" | sed 's/ /\\040/g')
    printf '%s 1 %s %s %s rw - ext4 /dev/test rw\n' "$1" "$2" "$3" "$mount_target"
}

mountinfo="$scratch/mountinfo"
mount_line 1 1:1 / / > "$mountinfo"
mount_line 2 2:1 '/staged\040inputs' "$artifacts" >> "$mountinfo"
for backing_cache in '/staged\040inputs' '/staged\040inputs/cache' '/'; do
    mount_line 3 2:1 "$backing_cache" "$cache" >> "$mountinfo"
    assert_rejected 'overlapping backing mounts' env FIXTURE_MOUNTINFO="$mountinfo" sh "$entry"
    sed '$d' "$mountinfo" > "$mountinfo.tmp"
    mv "$mountinfo.tmp" "$mountinfo"
done
mkdir "$cache/mount"
mount_line 3 2:1 '/staged\040inputs/subfolder' "$cache/mount" >> "$mountinfo"
assert_rejected 'nested mount aliases staged files' env FIXTURE_MOUNTINFO="$mountinfo" sh "$entry"
sed '$d' "$mountinfo" > "$mountinfo.tmp"
mv "$mountinfo.tmp" "$mountinfo"
mount_line 3 2:1 '/staged\040inputs/key' "$key" >> "$mountinfo"
assert_rejected 'key mount aliases a staged file' env FIXTURE_MOUNTINFO="$mountinfo" sh "$entry"
sed '$d' "$mountinfo" > "$mountinfo.tmp"
mv "$mountinfo.tmp" "$mountinfo"

for file in "$wrapper" "$jar" "$manifest"; do
    mv "$file" "$file.hidden"
    assert_rejected "missing ${file##*/}" sh "$entry"
    mv "$file.hidden" "$file"
done
chmod 000 "$manifest"
if [ ! -r "$manifest" ]; then
    assert_rejected 'unreadable manifest' sh "$entry"
fi
chmod 600 "$manifest"

assert_rejected 'missing key' env EBSIM_KEY_FILE="$scratch/missing" sh "$entry"
ln -s "$key" "$scratch/key-link"
assert_rejected 'symlink key' env EBSIM_KEY_FILE="$scratch/key-link" sh "$entry"
for mode in 000 440 644; do
    chmod "$mode" "$key"
    assert_rejected "key mode $mode" sh "$entry"
done
chmod 600 "$key"
for invalid in ',' ',,' 'a,b' '123456789012345' '1234567890123456,abcd' '1234567890123456"'; do
    printf '%s\n' "$invalid" > "$key"
    assert_rejected 'invalid bearer key' sh -x "$entry"
    grep -q 'at least 16' "$scratch/stderr" || fail 'missing bearer key guidance'
done
for bytes in '' '\n' 'key\nother\n' 'key\n\n' 'key\r\n' 'key\000other\n' 'key\303\251\n' 'key rest'; do
    printf '%b' "$bytes" > "$key"
    assert_rejected 'invalid key bytes' sh -x "$entry"
done
cat "$scratch/expected-key" > "$key"
mkfifo "$scratch/key-fifo"
assert_rejected 'non-regular key' env EBSIM_KEY_FILE="$scratch/key-fifo" sh "$entry"
assert_rejected 'GPU UUID list' env EBSIM_GPU_UUID="$gpu,$gpu" sh "$entry"
assert_rejected 'malformed GPU UUID' env EBSIM_GPU_UUID=GPU-01234567-89ab-ZDEF-0123-456789abcdef sh "$entry"
assert_rejected 'GPU UUID on separate line' env EBSIM_GPU_UUID="bad
$gpu" sh "$entry"

assert_serve_failure() {
    expected=$1
    shift
    status=0
    rm -f "$scratch/argv"
    "$@" > "$scratch/stdout" 2> "$scratch/stderr" || status=$?
    [ "$status" -eq "$expected" ] || fail 'serve exit status was lost'
    [ -s "$scratch/argv" ] || fail 'serve failure did not reach the wrapper'
    ! grep -q EBSIM_READY "$scratch/stdout" "$scratch/stderr" || fail 'failed serve reported readiness'
    scan_output
}

assert_serve_failure 41 env FIXTURE_RESULT=artifact sh "$entry"
assert_serve_failure 42 env FIXTURE_RESULT=cuda sh "$entry"

printf 'replacement-key\n' > "$scratch/replacement"
chmod 644 "$scratch/replacement"
assert_serve_failure 41 env FIXTURE_SWAP_AFTER_STAT=yes FIXTURE_RESULT=artifact sh "$entry"
assert_serve_failure 41 env FIXTURE_SWAP_AFTER_OPEN=yes FIXTURE_MOUNTINFO="$mountinfo" \
    FIXTURE_RESULT=artifact sh "$entry"
[ -f "$scratch/swapped" ] || fail 'opened-key snapshot test did not replace the key path'
printf 'Remote GPU kit shell fixture passed\n'
