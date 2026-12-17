#!/bin/sh
set -eu

source_wrapper=$(cd "$(dirname "$0")" && pwd -P)/serve-embedding-model
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
fixture=$(cd "$fixture" && pwd -P)
module="$fixture/extension with spaces"
home="$fixture/java home"
old_home="$fixture/old home"
ghidra_jdk="$fixture/ghidra jdk"
ghidra="$fixture/ghidra"
path="$fixture/path"
old_path="$fixture/old path"
empty_path="$fixture/empty"
mkdir -p "$module/scripts" "$home/bin" "$old_home/bin" "$ghidra_jdk/bin" "$ghidra/support" \
    "$path" "$old_path" "$empty_path"
cp "$source_wrapper" "$module/scripts/"
cp "$source_wrapper" "$fixture/detached"
touch "$module/scripts/ebsim-serve.jar"
printf '# JAVA_HOME_OVERRIDE=ignored\r\n  JAVA_HOME_OVERRIDE = %s\r\n' "$ghidra_jdk" \
    > "$ghidra/support/launch.properties"

# Keep each test PATH independent of the Java installation on the test host.
for directory in "$path" "$old_path" "$empty_path"; do
    for utility in awk dirname readlink; do
        ln -s "$(command -v "$utility")" "$directory/$utility"
    done
done

fake_java() {
    cat > "$1" <<EOF
#!/bin/sh
if [ "\$1" = "-XshowSettings:properties" ]; then
    [ -z "\${EBSIM_API_KEY+x}" ] || exit 8
    printf '    java.specification.version = %s\\n' "$2" >&2
    exit 0
fi
[ "\${EBSIM_API_KEY-}" = 'test-serve-key' ] || exit 9
printf '%s\\n' "\$0" "\$@" > "\$JAVA_INVOCATION"
exit 7
EOF
    chmod +x "$1"
}
fake_java "$home/bin/java" 21
fake_java "$old_home/bin/java" 17
fake_java "$path/java" 25
fake_java "$old_path/java" 17
fake_java "$ghidra_jdk/bin/java" 21

assert_run() (
    selected=$1 java_home=$2 test_path=$3 wrapper=$4 ebsim_home=$5
    status=0
    model="$fixture/path with spaces/model.gguf"
    JAVA_HOME="$java_home" PATH="$test_path" GHIDRA_INSTALL_DIR="$ghidra" EBSIM_HOME="$ebsim_home" \
        EBSIM_API_KEY=test-serve-key JAVA_INVOCATION="$fixture/invocation" \
        /bin/sh "$wrapper" --model "$model" || status=$?
    [ "$status" -eq 7 ] || { printf 'Expected Java exit 7, got %s\n' "$status" >&2; exit 1; }
    printf '%s\n' "$selected" "-Debsim.serve.home=$module" -jar \
        "$module/scripts/ebsim-serve.jar" serve --model "$model" > "$fixture/expected"
    diff -u "$fixture/expected" "$fixture/invocation"
)

wrapper="$module/scripts/serve-embedding-model"
assert_run "$home/bin/java" "$home" "$path" "$wrapper" ""
assert_run "$path/java" "$old_home" "$path" "$wrapper" ""
assert_run "$ghidra_jdk/bin/java" "$old_home" "$old_path" "$wrapper" ""
assert_run "$home/bin/java" "$home" "$path" "$fixture/detached" "$module"
mkdir "$fixture/links"
ln -s "$wrapper" "$fixture/links/inner"
ln -s links/inner "$fixture/linked-serve"
assert_run "$home/bin/java" "$home" "$path" "$fixture/linked-serve" ""

newline_module="$module
"
cp -R "$module" "$newline_module"
ln -s "$newline_module" "$fixture/newline-module-link"
ln -s "$newline_module/scripts/serve-embedding-model" "$fixture/newline-wrapper-link"
assert_rejected_module() (
    status=0
    rm -f "$fixture/invocation"
    JAVA_HOME="$home" PATH="$path" EBSIM_HOME="$2" EBSIM_API_KEY=test-serve-key \
        JAVA_INVOCATION="$fixture/invocation" /bin/sh "$1" --help \
        > "$fixture/out" 2> "$fixture/err" || status=$?
    if [ "$status" -eq 0 ] || [ -e "$fixture/invocation" ]; then
        printf 'A newline in the module path reached Java
' >&2
        exit 1
    fi
    grep -q 'newline' "$fixture/err"
)
assert_rejected_module "$wrapper" "$newline_module"
assert_rejected_module "$wrapper" "$fixture/newline-module-link"
assert_rejected_module "$fixture/newline-wrapper-link" ""

status=0
JAVA_HOME="$old_home" PATH="$empty_path" GHIDRA_INSTALL_DIR='' EBSIM_HOME='' \
    /bin/sh "$wrapper" --help > "$fixture/out" 2> "$fixture/err" || status=$?
[ "$status" -ne 0 ]
grep -q 'Java 21 or later' "$fixture/err"
grep -q 'JAVA_HOME' "$fixture/err"

status=0
JAVA_HOME="$home" PATH="$path" GHIDRA_INSTALL_DIR='' EBSIM_HOME='' \
    /bin/sh "$fixture/detached" --help > "$fixture/out" 2> "$fixture/err" || status=$?
[ "$status" -ne 0 ]
grep -q 'EBSIM_HOME' "$fixture/err"
printf 'POSIX serve wrapper tests passed\n'
