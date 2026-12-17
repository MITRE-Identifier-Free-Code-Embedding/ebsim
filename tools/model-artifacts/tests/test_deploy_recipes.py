import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parents[3] / "docs/deploy"
NODE_ID = f"{1:064d}"


def shell_blocks(recipe):
    return re.findall(r"^```(?:sh|bash)\n(.*?)^```$", (DEPLOY / recipe).read_text(), re.M | re.S)


@pytest.mark.parametrize("recipe", ["kubernetes.md", "lm-studio.md", "acceptance.sh"])
@pytest.mark.parametrize("version", ["unset BASH_VERSION", "BASH_VERSION=3.1.17"])
def test_deploy_entry_points_explain_unsupported_shell(recipe, version):
    block = (DEPLOY / recipe).read_text() if recipe.endswith(".sh") else shell_blocks(recipe)[0]
    result = subprocess.run(
        ["bash", "-c", f'{version}\nlms() {{ printf "LM Studio reached\\n"; }}\n{block}'],
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 2
    assert result.stderr.strip() == "Bash 3.2 or newer is required."
    assert not result.stdout


@pytest.fixture
def kube_recipe(tmp_path):
    bins = tmp_path / "bin"
    bins.mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    model = tmp_path / "model.gguf"
    model.touch()
    key = tmp_path / "legacy-key"
    key.write_text("test-token")
    key.chmod(0o600)
    calls = tmp_path / "calls"
    calls.touch()
    env = {
        "PATH": f"{bins}:{os.environ['PATH']}",
        "TMPDIR": str(scratch),
        "DOCKER_CONTEXT": "test-context",
        "CALLS": str(calls),
        "NODE_STATE": str(tmp_path / "node"),
        "GGUF": str(model),
        "KEY_FILE": str(key),
    }
    scripts = {
        "openssl": """case "$3" in
    8) echo 1234567890abcdef ;;
    32) if [ "${EMPTY_KEY:-}" != yes ]; then printf '%064d\n' 1; fi ;;
esac
""",
        "docker": """case "$1" in
    ps)
        [ "$DOCKER_CONTEXT" = test-context ] &&
            [ "$6" = label=io.x-k8s.kind.cluster=ebsim-recipes-1234567890abcdef ] || exit 98
        if [ -f "$NODE_STATE" ]; then cat "$NODE_STATE"; fi ;;
    inspect) echo "/${NODE_NAME:-ebsim-recipes-1234567890abcdef-control-plane}" ;;
    container) printf '%s\n' "$*" >> "$CALLS"; rm -- "$NODE_STATE" ;;
    manifest) cat "$REGISTRY_INDEX" ;;
    pull) ;;
    image) cp "$SAVED_ARCHIVE" "$6" ;;
    exec) printf 'import-fixture unused %s\n' "$ARCHIVE_DIGEST" ;;
    *) exit 99 ;;
esac
""",
        "kind": """printf 'kind %s\n' "$*" >> "$CALLS"
if [ "$1" = create ]; then
    printf '%064d\n' 1 > "$NODE_STATE"
    exit "${CREATE_STATUS:-0}"
fi
""",
        "kubectl": """case "$2" in "$TMPDIR"/ebsim-kind.*/kubeconfig) ;; *) exit 98 ;; esac
[ "$4" = kind-ebsim-recipes-1234567890abcdef ] || exit 98
if [ "$5" = -n ]; then
    printf 'kubectl secret\n' >> "$CALLS"
    case "${11}" in
        --from-file=api-key=/dev/stdin) cat > "$SECRET_BYTES" ;;
        --from-file=api-key=*) cat "${11#--from-file=api-key=}" > "$SECRET_BYTES" ;;
        *) exit 99 ;;
    esac
fi
""",
    }
    for name, script in scripts.items():
        stub = bins / name
        stub.write_text(f"#!/bin/sh\n{script}")
        stub.chmod(0o700)

    blocks = shell_blocks("kubernetes.md")
    setup = blocks[0]
    create = next(block for block in blocks if "kind create cluster " in block)
    primary = next(block for block in blocks if "extraMounts:" in block)
    preload = next(block for block in blocks if "kind load image-archive " in block)

    def run(*parts):
        return subprocess.run(
            ["bash", "-c", "\n".join((setup, *parts))],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    return run, env, calls, scratch, create, primary, preload


def test_setup_failure_removes_only_the_owned_kind_node(kube_recipe):
    run, _, calls, scratch, create, _, _ = kube_recipe
    result = run(create, "exit 19")
    assert result.returncode == 19
    assert f"container rm --force --volumes {NODE_ID}" in calls.read_text().splitlines()
    assert not list(scratch.iterdir())


def test_partial_create_removes_only_the_owned_kind_node(kube_recipe):
    run, env, calls, scratch, create, _, _ = kube_recipe
    env["CREATE_STATUS"] = "57"
    result = run(create)
    assert result.returncode == 57
    assert f"container rm --force --volumes {NODE_ID}" in calls.read_text().splitlines()
    assert not list(scratch.iterdir())


def test_partial_create_refuses_an_unexpected_node_name(kube_recipe):
    run, env, calls, scratch, create, _, _ = kube_recipe
    env.update(CREATE_STATUS="57", NODE_NAME="unrelated-control-plane")
    result = run(create)
    assert result.returncode == 1
    assert "container rm" not in calls.read_text()
    assert list(scratch.iterdir())


def test_cleanup_refuses_a_replaced_node(kube_recipe):
    run, _, calls, scratch, create, _, _ = kube_recipe
    result = run(create, """printf '%064d\n' 2 > "$NODE_STATE" """)
    assert result.returncode != 0
    assert "container rm" not in calls.read_text()
    assert list(scratch.iterdir())


def test_existing_cluster_name_stops_setup_before_kind(kube_recipe):
    run, env, calls, _, create, _, _ = kube_recipe
    Path(env["NODE_STATE"]).write_text(f"{NODE_ID}\n")
    result = run(create)
    assert result.returncode != 0
    assert not calls.read_text()


def test_empty_key_stops_setup_before_kind(kube_recipe):
    run, env, calls, _, create, _, _ = kube_recipe
    env["EMPTY_KEY"] = "yes"
    result = run(create)
    assert result.returncode != 0
    assert not calls.read_text()


@pytest.mark.parametrize("suffix", [":bad", '"bad', "\\bad", "\nbad"])
def test_primary_mount_refuses_paths_that_cannot_round_trip(kube_recipe, suffix):
    run, env, calls, _, create, primary, _ = kube_recipe
    env["GGUF"] += suffix
    Path(env["GGUF"]).touch()
    result = run(primary, create)
    assert result.returncode != 0
    assert not calls.read_text()


@pytest.mark.parametrize("contents", ["empty", "newline", "comma", "nul", "valid"])
def test_secret_uses_only_validated_key_bytes(kube_recipe, tmp_path, contents):
    run, env, calls, _, _, _, _ = kube_recipe
    submitted = tmp_path / "submitted-key"
    env["SECRET_BYTES"] = str(submitted)
    secret = next(block for block in shell_blocks("kubernetes.md") if "create secret" in block)
    damage = {
        "empty": ': > "$KEY_FILE"',
        "newline": r"""printf '\n' >> "$KEY_FILE" """,
        "comma": """printf ',token' >> "$KEY_FILE" """,
        "nul": r"""printf '\000' >> "$KEY_FILE" """,
        "valid": "",
    }
    result = run(damage[contents], secret)
    if contents == "valid":
        assert result.returncode == 0, result.stderr
        assert submitted.read_bytes() == NODE_ID.encode()
    else:
        assert result.returncode != 0
        assert "kubectl secret" not in calls.read_text()
        assert not submitted.exists()
    assert NODE_ID not in result.stdout + result.stderr


@pytest.fixture
def arm64_preload(kube_recipe, tmp_path):
    run, env, calls, _, create, _, preload = kube_recipe
    manifest = b'{"schemaVersion":2}'
    digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    registry_index = tmp_path / "registry.json"
    archive = tmp_path / "arm64.tar"
    env.update(
        REGISTRY_INDEX=str(registry_index), SAVED_ARCHIVE=str(archive), ARCHIVE_DIGEST=digest
    )
    preload = re.sub(
        r"^ARM64_DIGEST=sha256:[a-f0-9]{64}$", f"ARM64_DIGEST={digest}", preload, flags=re.M
    )

    def execute(defect=None, gate=None):
        platform = {"os": "linux", "architecture": "arm64"}
        other_digest = "sha256:" + "0" * 64
        if defect == "architecture":
            platform["architecture"] = "amd64"
        if defect == "os":
            platform["os"] = "windows"
        registry_index.write_text(
            json.dumps(
                {
                    "manifests": [
                        {
                            "digest": other_digest if defect == "registry-digest" else digest,
                            "platform": platform,
                        }
                    ]
                }
            )
        )
        descriptors = [{"digest": other_digest if defect == "archive-descriptor" else digest}]
        if defect == "archive-count":
            descriptors.append({"digest": other_digest})
        with tarfile.open(archive, "w") as tar:
            members = {
                "index.json": json.dumps({"manifests": descriptors}).encode(),
                "blobs/sha256/" + digest.removeprefix("sha256:"): (
                    b"altered" if defect == "manifest-bytes" else manifest
                ),
            }
            for name, content in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(content)
                tar.addfile(member, io.BytesIO(content))
        code = preload
        if gate:
            start, begin, region = code.partition(f"# BEGIN {gate}\n")
            _, end, finish = region.partition(f"# END {gate}\n")
            assert begin and end, f"Missing markers for {gate}"
            code = start + finish
        calls.write_text("")
        result = run(create, code)
        return result, "kind load image-archive" in calls.read_text()

    return execute


def test_arm64_preload_imports_a_verified_archive(arm64_preload):
    result, imported = arm64_preload()
    assert result.returncode == 0, result.stderr
    assert imported


@pytest.mark.parametrize(
    ("defect", "gate"),
    [
        ("architecture", "verify-arm64-registry"),
        ("os", "verify-arm64-registry"),
        ("registry-digest", "verify-arm64-registry"),
        ("archive-descriptor", "verify-arm64-archive-index"),
        ("archive-count", "verify-arm64-archive-index"),
        ("manifest-bytes", "verify-arm64-manifest-bytes"),
    ],
)
def test_arm64_preload_each_provenance_gate_blocks_import(arm64_preload, defect, gate):
    result, imported = arm64_preload(defect)
    assert result.returncode != 0
    assert not imported
    mutated_result, mutated_imported = arm64_preload(defect, gate)
    assert mutated_result.returncode == 0, mutated_result.stderr
    assert mutated_imported


@pytest.mark.parametrize("allocation", ["failure", "cwd", "wrong-mode", "valid"])
def test_lm_studio_smoke_requires_fresh_private_scratch(tmp_path, allocation):
    root = tmp_path / "tmp"
    root.mkdir()
    cwd = root / "ebsim-acceptance.aaaaaaaaaa"
    cwd.mkdir(mode=0o700)
    acceptance = cwd / "docs/deploy/acceptance.sh"
    acceptance.parent.mkdir(parents=True)
    acceptance.write_text('printf "%s\\n" "$SCRATCH" > "$SMOKE_RAN"\nexit 22\n')
    marker = tmp_path / "smoke-ran"
    block = next(
        block for block in shell_blocks("lm-studio.md") if 'if bash "$VERIFY" smoke' in block
    )
    stub = {
        "failure": "mktemp() { return 1; }",
        "cwd": "mktemp() { pwd -P; }",
        "wrong-mode": 'mktemp() { mkdir -m 0755 -- "$2"; printf "%s\\n" "$2"; }',
        "valid": "",
    }
    result = subprocess.run(
        ["bash", "-c", f'{stub[allocation]}\n{block}\nprintf "teardown reachable\\n"'],
        cwd=cwd,
        env=dict(os.environ, TMPDIR=str(root), SMOKE_RAN=str(marker)),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "teardown reachable" in result.stdout
    if allocation == "valid":
        scratch = Path(marker.read_text().strip())
        assert scratch != cwd.resolve()
        assert scratch.parent == root.resolve()
        assert scratch.stat().st_mode & 0o777 == 0o700
    else:
        assert not marker.exists()
