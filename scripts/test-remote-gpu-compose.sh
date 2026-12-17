#!/bin/sh
set -eu
umask 077

kit=$(cd "$(dirname "$0")/../docs/deploy/remote-gpu-kit" && pwd -P)
scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd -P)
trap 'rm -rf "$scratch"' EXIT

fail() {
    printf 'Remote GPU Compose fixture: %s\n' "$*" >&2
    exit 1
}

compose() {
    if [ -n "${EBSIM_COMPOSE_BIN:-}" ]; then
        set -- "$EBSIM_COMPOSE_BIN" "$@"
    else
        set -- docker compose "$@"
    fi
    # Render with only fixture inputs so mismatch diagnostics cannot expose CI variables.
    env -i PATH="$PATH" HOME="${HOME:-$scratch}" DOCKER_HOST="$DOCKER_HOST" \
        ${DOCKER_CONFIG+"DOCKER_CONFIG=$DOCKER_CONFIG"} \
        ${EBSIM_HOME+"EBSIM_HOME=$EBSIM_HOME"} ${EBSIM_ARTIFACT_DIR+"EBSIM_ARTIFACT_DIR=$EBSIM_ARTIFACT_DIR"} \
        ${EBSIM_CACHE_DIR+"EBSIM_CACHE_DIR=$EBSIM_CACHE_DIR"} ${EBSIM_KEY_FILE+"EBSIM_KEY_FILE=$EBSIM_KEY_FILE"} \
        ${EBSIM_GPU_UUID+"EBSIM_GPU_UUID=$EBSIM_GPU_UUID"} ${EBSIM_HOST_PORT+"EBSIM_HOST_PORT=$EBSIM_HOST_PORT"} \
        ${EBSIM_CONTEXT+"EBSIM_CONTEXT=$EBSIM_CONTEXT"} "$@"
}

render() {
    compose --env-file /dev/null --project-directory "$kit" -f "${1:-$kit/compose.yaml}" config --format json
}

command -v jq >/dev/null || fail 'jq is required'
[ -f "$kit/compose.yaml" ] || fail 'compose.yaml is missing'

export EBSIM_HOME="$scratch/unpacked module" EBSIM_ARTIFACT_DIR="$scratch/staged artifacts"
export EBSIM_CACHE_DIR="$scratch/writable cache" EBSIM_KEY_FILE="$scratch/service key"
export EBSIM_HOST_PORT=18081 EBSIM_GPU_UUID=GPU-00000000-0000-0000-0000-000000000001
unset EBSIM_CONTEXT DOCKER_CONTEXT
export DOCKER_HOST="unix://$scratch/no-daemon.sock"
mkdir "$EBSIM_HOME" "$EBSIM_ARTIFACT_DIR" "$EBSIM_CACHE_DIR"
printf 'compose-fixture-key-%s\n' "$$" > "$EBSIM_KEY_FILE"
compose version >/dev/null || fail 'the Docker Compose CLI is required'

render > "$scratch/render.json"
assert_service_contract() {
    if grep -Fq -f "$EBSIM_KEY_FILE" "$1"; then
        printf '%s\n' 'Remote GPU Compose fixture: key contents appeared in the rendered configuration' >&2
        return 1
    fi
    drift=$(jq -c --arg kit "$kit" --arg scratch "$scratch" '
    def build:
        if .context == "." or .context == "./" or .context == ($kit + "/")
        then .context = $kit else . end
        | .dockerfile //= "Dockerfile"
        | with_entries(select(
            ([.key, .value] | IN(
                ["additional_contexts", {}], ["args", {}], ["secrets", []],
                ["ssh", []], ["privileged", false])) | not));
    def network_names:
        if type == "object" then keys elif type == "array" then sort else . end;
    # Compose v2 omits false create_host_path on long-form bind mounts.
    def mount:
        {type, source, target, read_only: (.read_only // false),
         bind: {create_host_path: (.bind.create_host_path // false)}};
    def service:
        {
            platform, build: (.build | build), user, read_only, command, entrypoint,
            gpus: (if .gpus == [] then null else .gpus end),
            networks: (.networks | network_names),
            ports: ((.ports // []) | map({host_ip, target: (.target | tostring),
                published: (.published | tostring), protocol: (.protocol // "tcp")})),
            deploy: {resources: {reservations: {
                devices: ((.deploy.resources.reservations.devices // []) | map(
                    {driver, capabilities, device_ids} + if has("count") then {count} else {} end))
            }}},
            volumes: ((.volumes // []) | map(mount)),
            secrets: ((.secrets // []) | map(if type == "string" then {source: ., target: .}
                else .target //= .source end)),
            tmpfs: (if (.tmpfs | type) == "string" then [.tmpfs] else .tmpfs end),
            environment, stop_signal, stop_grace_period,
            healthcheck: (.healthcheck | {test, interval, timeout, retries: (.retries | tostring),
                start_period: (if .start_period == "2m0s" or .start_period == "2m"
                    then "120s" else .start_period end)})
        };
    def expected_mount($source; $target; $ro):
        {type: "bind", source: $source, target: $target, read_only: $ro,
         bind: {create_host_path: false}};
    def expected_mounts($actual):
        [
            expected_mount(env.EBSIM_HOME; "/opt/ebsim/module"; true),
            expected_mount(env.EBSIM_ARTIFACT_DIR; "/opt/ebsim/artifacts"; true),
            expected_mount(env.EBSIM_CACHE_DIR; "/var/cache/ebsim"; false)
        ] as $wanted
        | if ($wanted | map(.target) | sort) == ($actual | map(.target) | sort)
          then [$actual[].target as $target | $wanted[] | select(.target == $target)]
          else $wanted end;
    def expected_service($actual):
        {
            platform: "linux/amd64", build: {context: $kit, dockerfile: "Dockerfile"},
            user: "10001:10001", read_only: true, command: null, entrypoint: null, gpus: null,
            networks: ["ebsim"],
            ports: [{host_ip: "127.0.0.1", target: "8080", published: env.EBSIM_HOST_PORT, protocol: "tcp"}],
            deploy: {resources: {reservations: {
                devices: [{driver: "nvidia", capabilities: ["gpu"], device_ids: [env.EBSIM_GPU_UUID]}]
            }}},
            volumes: expected_mounts($actual.volumes),
            secrets: [{source: "ebsim_api_key", target: "ebsim_api_key"}],
            tmpfs: ["/tmp:rw,mode=1777"],
            environment: {
                EBSIM_HOME: "/opt/ebsim/module", EBSIM_ARTIFACT_DIR: "/opt/ebsim/artifacts",
                EBSIM_CACHE_DIR: "/var/cache/ebsim", EBSIM_KEY_FILE: "/run/secrets/ebsim_api_key",
                EBSIM_GPU_UUID: env.EBSIM_GPU_UUID, EBSIM_PORT: "8080", EBSIM_CONTEXT: "32768",
                NVIDIA_DRIVER_CAPABILITIES: "compute,utility"
            },
            stop_signal: "SIGTERM", stop_grace_period: "15s",
            healthcheck: {
                test: ["CMD", "curl", "--fail", "--silent", "--max-time", "2", "--noproxy", "*",
                    "http://127.0.0.1:8080/health"],
                interval: "5s", timeout: "3s", retries: "12", start_period: "120s"
            }
        };
    def differences($path; $expected; $actual):
        if $expected == $actual then empty
        elif ($expected | type) == "object" and ($actual | type) == "object" then
            ($expected + $actual | keys[]) as $key
            | if ($expected | has($key)) and ($actual | has($key))
              then differences($path + [$key]; $expected[$key]; $actual[$key])
              else {path: ($path + [$key]), expected: $expected[$key], actual: $actual[$key]} end
        elif ($expected | type) == "array" and ($actual | type) == "array"
             and ($expected | length) == ($actual | length) then
            range(0; $expected | length) as $i
            | differences($path + [$i]; $expected[$i]; $actual[$i])
        else {path: $path, expected: $expected, actual: $actual} end;

    . as $rendered
    | {
        services: ((.services // {}) | map_values(service)),
        networks: ((.networks // {}) | map_values({driver})),
        secrets: ((.secrets // {}) | map_values({file}))
    } as $actual
    | differences([]; {
        services: {ebsim: expected_service($actual.services.ebsim)},
        networks: {ebsim: {driver: "bridge"}},
        secrets: {ebsim_api_key: {file: env.EBSIM_KEY_FILE}}
    }; $actual)
    | .path as $path | .rendered = (try ($rendered | getpath($path)) catch null)
    | walk(if type == "string" then split($kit) | join("<kit>") | split($scratch) | join("<scratch>") else . end)
' "$1") || return 1
    [ -z "$drift" ] || {
        printf '%s\n' "$drift" >&2
        return 1
    }
}

assert_service_contract "$scratch/render.json" || fail 'rendered service does not match the kit contract'

# Compose v2 marshals false create_host_path with omitempty. Also exercise
# equivalent scalar and collection forms that clients can render.
jq '
    (.services.ebsim.volumes[].bind) |= del(.create_host_path)
    | .services.ebsim.ports[0].target |= tostring
    | .services.ebsim.ports[0].published |= tonumber
    | .services.ebsim.networks |= keys
    | .services.ebsim.build.context = "./"
    | .services.ebsim.build.additional_contexts = {}
    | .services.ebsim.build.secrets = []
    | del(.services.ebsim.command, .services.ebsim.entrypoint, .services.ebsim.secrets[0].target)
    | .services.ebsim.healthcheck.start_period = "120s"
' "$scratch/render.json" > "$scratch/alternate.json"
assert_service_contract "$scratch/alternate.json" || fail 'equivalent Compose rendering failed the contract'

jq '.services.ebsim.volumes[0].bind.create_host_path = true' "$scratch/alternate.json" > "$scratch/bad-bind.json"
if assert_service_contract "$scratch/bad-bind.json" 2> "$scratch/contract.log"; then
    fail 'contract accepted a bind that creates a host path'
fi
jq -es 'any(.[]; .path == ["services", "ebsim", "volumes", 0, "bind", "create_host_path"]
    and .actual == true and .rendered == true)' "$scratch/contract.log" >/dev/null ||
    fail 'contract omitted the differing bind path and value'


for setting in EBSIM_HOME EBSIM_ARTIFACT_DIR EBSIM_CACHE_DIR EBSIM_KEY_FILE EBSIM_GPU_UUID EBSIM_HOST_PORT; do
    if (unset "$setting"; render) > "$scratch/invalid.json" 2> "$scratch/invalid.log"; then
        fail "render accepted missing $setting"
    fi
    grep -Fq "$setting" "$scratch/invalid.log" || fail "render did not identify missing $setting"
done

(export EBSIM_CONTEXT=2048; render) > "$scratch/render.json"
jq -e '.services.ebsim.environment.EBSIM_CONTEXT == "2048"' "$scratch/render.json" >/dev/null ||
    fail 'render did not preserve the context override'

dockerfile="$kit/Dockerfile"
if [ "$(grep -Ec '^FROM ' "$dockerfile")" != 1 ] ||
    ! grep -Eq '^FROM eclipse-temurin:21-jre-noble@sha256:[0-9a-f]{64}$' "$dockerfile"; then
    fail 'Dockerfile must pin one Temurin Java 21 Noble image digest'
fi
[ "$(awk '/apt-get install/ && /(^|[[:space:]])perl-base([[:space:]]|$)/ { print "found" }' "$dockerfile")" = found ] ||
    fail 'Dockerfile must install the Perl base runtime'
grep -Fq 'perl -MFcntl=O_RDONLY,O_NOFOLLOW,O_NONBLOCK,S_ISREG -e 1' "$dockerfile" ||
    fail 'Dockerfile must verify the key reader can import Fcntl'
assert_entry_point_copy() {
    [ "$(awk 'toupper($1) == "COPY" || toupper($1) == "ADD"' "$1")" = \
        'COPY --chmod=0755 run-remote-gpu /usr/local/bin/run-remote-gpu' ]
}
assert_entry_point_copy "$dockerfile" || fail 'Dockerfile must copy only the entry point and set its mode to 0755'
sed 's/ --chmod=0755 / /' "$dockerfile" > "$scratch/no-copy-mode.Dockerfile"
if assert_entry_point_copy "$scratch/no-copy-mode.Dockerfile"; then
    fail 'Dockerfile check accepted an inherited entry point mode'
fi
assert_image_user() {
    [ "$(awk 'toupper($1) == "USER" { user = $2 } END { print user }' "$1")" = '10001:10001' ]
}
assert_image_user "$dockerfile" || fail 'Dockerfile must end with the non-root user'
grep -Fqx 'ENTRYPOINT ["/bin/sh", "/usr/local/bin/run-remote-gpu", "--container"]' "$dockerfile" ||
    fail 'Dockerfile must exec the shared entry point in container mode'
[ "$(cat "$kit/Dockerfile.dockerignore")" = "$(printf '%s\n' '**' '!Dockerfile' '!run-remote-gpu')" ] ||
    fail 'Dockerfile.dockerignore must allow only the Dockerfile and entry point'

regressions=0
check_mutation() {
    label=$1 insert_before=$2 extra=$3
    awk -v before="$insert_before" -v extra="$extra" '
        index($0, before) == 1 { print extra }
        { print }
    ' "$kit/compose.yaml" > "$scratch/mutated.yaml"
    render "$scratch/mutated.yaml" > "$scratch/mutated.json"
    if assert_service_contract "$scratch/mutated.json" 2>"$scratch/contract.log"; then
        printf 'Remote GPU Compose fixture: accepted %s\n' "$label" >&2
        regressions=1
    fi
}

cp "$kit/compose.yaml" "$scratch/mutated.yaml"
render "$scratch/mutated.yaml" > "$scratch/mutated.json"
assert_service_contract "$scratch/mutated.json" || fail 'unmodified scratch configuration failed'
check_mutation 'an extra build context' '    user:' "      additional_contexts: {staged: \"\${EBSIM_ARTIFACT_DIR}\"}"
check_mutation 'a build secret grant' '    user:' '      secrets: [ebsim_api_key]'
check_mutation 'a second GPU request' '    deploy:' '    gpus: all'
sed '/^      NVIDIA_DRIVER_CAPABILITIES:/d' "$kit/compose.yaml" > "$scratch/mutated.yaml"
render "$scratch/mutated.yaml" > "$scratch/mutated.json"
if assert_service_contract "$scratch/mutated.json" 2>"$scratch/contract.log"; then
    printf 'Remote GPU Compose fixture: accepted missing NVIDIA driver capabilities\n' >&2
    regressions=1
fi
{ cat "$dockerfile"; printf '\nuser root\n'; } > "$scratch/mutated.Dockerfile"
if assert_image_user "$scratch/mutated.Dockerfile"; then
    printf 'Remote GPU Compose fixture: accepted a final USER root\n' >&2
    regressions=1
fi

launcher="$kit/compose-up"
if [ ! -f "$launcher" ]; then
    printf 'Remote GPU Compose fixture: compose-up is missing\n' >&2
    regressions=1
fi
[ "$regressions" -eq 0 ] || fail 'launch guard or configuration checks are incomplete'

mkdir "$scratch/bin"
cat > "$scratch/bin/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$COMPOSE_FIXTURE_CALL"
printf '%s\n' "$EBSIM_KEY_FILE" "$EBSIM_GPU_UUID" > "$COMPOSE_FIXTURE_INPUTS"
printf '%s\n' "${DOCKER_BUILDKIT-}" "${COMPOSE_DOCKER_CLI_BUILD-}" > "$COMPOSE_FIXTURE_BUILDER"
printf 'invoked\n' >> "$COMPOSE_FIXTURE_RUNS"
exit 27
EOF
chmod 700 "$scratch/bin/docker"
export PATH="$scratch/bin:$PATH"
export COMPOSE_FIXTURE_CALL="$scratch/docker-call" COMPOSE_FIXTURE_INPUTS="$scratch/docker-inputs"
export COMPOSE_FIXTURE_BUILDER="$scratch/docker-builder" COMPOSE_FIXTURE_RUNS="$scratch/docker-runs"

assert_no_launch() {
    label=$1
    shift
    if "$@" > "$scratch/launcher-out" 2> "$scratch/launcher-err"; then
        fail "launcher accepted $label"
    fi
    [ ! -e "$COMPOSE_FIXTURE_CALL" ] || fail "launcher invoked Docker with $label"
    [ -s "$scratch/launcher-err" ] || fail "launcher omitted the diagnostic for $label"
}

uuid=$EBSIM_GPU_UUID
for invalid in '' all "$uuid,$uuid" "$uuid $uuid" "MIG-$uuid" "$(printf '%s\n%s' all "$uuid")"; do
    assert_no_launch 'an invalid GPU selector' env EBSIM_GPU_UUID="$invalid" sh "$launcher"
done
newline_parent="$scratch/key parent
"
mkdir "$newline_parent" "${newline_parent%?}"
cp "$EBSIM_KEY_FILE" "$newline_parent/key"
cp "$EBSIM_KEY_FILE" "${newline_parent%?}/key"
ln -s "$newline_parent" "$scratch/newline-key-parent"
assert_no_launch 'a newline in the key parent' env EBSIM_KEY_FILE="$newline_parent/key" sh "$launcher"
assert_no_launch 'a newline in the physical key parent' env EBSIM_KEY_FILE="$scratch/newline-key-parent/key" sh "$launcher"
newline_kit="$scratch/kit folder
"
mkdir "$newline_kit" "${newline_kit%?}"
cp "$launcher" "$kit/compose.yaml" "$newline_kit/"
cp "$kit/compose.yaml" "${newline_kit%?}/"
ln -s "$newline_kit" "$scratch/newline-kit-alias"
assert_no_launch 'a newline in the kit directory' sh "$newline_kit/compose-up"
assert_no_launch 'a newline in the physical kit directory' sh "$scratch/newline-kit-alias/compose-up"
assert_no_launch 'a missing key' env EBSIM_KEY_FILE="$scratch/missing-key" sh "$launcher"
assert_no_launch 'a key directory' env EBSIM_KEY_FILE="$scratch" sh "$launcher"
ln -s "$EBSIM_KEY_FILE" "$scratch/key-link"
assert_no_launch 'a key symlink' env EBSIM_KEY_FILE="$scratch/key-link" sh "$launcher"
chmod 000 "$EBSIM_KEY_FILE"
if [ ! -r "$EBSIM_KEY_FILE" ]; then
    assert_no_launch 'an unreadable key' sh "$launcher"
fi
chmod 600 "$EBSIM_KEY_FILE"
assert_no_launch 'an unsupported option' sh "$launcher" --scale

launch_status=0
(cd "$scratch" && EBSIM_KEY_FILE='./service key' sh "$launcher" --no-build) || launch_status=$?
[ "$launch_status" -eq 27 ] || fail 'launcher lost Docker exit status'
printf '%s\n' compose --env-file /dev/null --project-directory "$kit" -f "$kit/compose.yaml" \
    up -d --no-build ebsim > "$scratch/expected-call"
cmp -s "$COMPOSE_FIXTURE_CALL" "$scratch/expected-call" || fail 'launcher passed unexpected Compose arguments'
printf '%s\n' "$EBSIM_KEY_FILE" "$uuid" > "$scratch/expected-inputs"
cmp -s "$COMPOSE_FIXTURE_INPUTS" "$scratch/expected-inputs" || fail 'launcher passed unexpected key path or GPU UUID'

printf '1\n1\n' > "$scratch/expected-builder"
for build_option in '' --build; do
    : > "$COMPOSE_FIXTURE_RUNS"
    launch_status=0
    DOCKER_BUILDKIT=0 COMPOSE_DOCKER_CLI_BUILD=0 sh "$launcher" ${build_option:+"$build_option"} || launch_status=$?
    [ "$launch_status" -eq 27 ] || fail 'launcher did not propagate a builder failure'
    cmp -s "$COMPOSE_FIXTURE_BUILDER" "$scratch/expected-builder" || fail 'launcher allowed an inherited classic builder override'
    [ "$(cat "$COMPOSE_FIXTURE_RUNS")" = invoked ] || fail 'launcher retried after a builder failure'
done

printf 'Remote GPU Compose fixture passed\n'
