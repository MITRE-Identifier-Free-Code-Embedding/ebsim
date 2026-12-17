import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from model_artifacts.build import (
    PROJECT_DIR,
    BuildError,
    HfCheckpointPin,
    Pins,
    PinsError,
    Runner,
    check_gguf_metadata,
    host_platform,
    load_pins,
    measure,
    parse_args,
    sha256_file,
    validate_args,
    verify_file,
    write_partial_manifest,
)
from model_artifacts.common import ArtifactError
from model_artifacts.manifest import FileEntry

SHA_A = "a" * 64


def make_checkpoint(root: Path, name: str = "Some-Model") -> Path:
    ckpt = root / name
    ckpt.mkdir()
    for f in ("config.json", "modules.json", "model.safetensors"):
        (ckpt / f).write_text("{}", encoding="utf-8")
    return ckpt


def write_pins(path: Path, **overrides: str) -> Path:
    values = {
        "tag": "b1",
        "source_sha256": SHA_A,
        "server_sha256": SHA_A,
        "server_size": "10",
    }
    values.update(overrides)
    path.write_text(
        f"""
[llama_cpp]
tag = "{values["tag"]}"
commit = "abc"
release_url = "https://example.invalid/releases/{values["tag"]}"
source_url = "https://example.invalid/{values["tag"]}.tar.gz"
source_sha256 = "{values["source_sha256"]}"
gguf_version = "0.19.0"

[[server]]
os = "macos"
arch = "arm64"
variant = "cpu"
asset = "llama-b1-bin-macos-arm64.tar.gz"
size = {values["server_size"]}
sha256 = "{values["server_sha256"]}"

[[server]]
os = "linux"
arch = "x64"
variant = "cuda-12.8"
asset = "llama-b1-bin-ubuntu-cuda-12.8-x64.tar.gz"
size = 20
sha256 = "{SHA_A}"
""",
        encoding="utf-8",
    )
    return path


# ---- checksum and size step on a tiny fake file ----


def test_sha256_file_matches_hashlib(tmp_path):
    data = b"not really a gguf file\n" * 1000
    f = tmp_path / "tiny.gguf"
    f.write_bytes(data)
    assert sha256_file(f) == hashlib.sha256(data).hexdigest()


def test_measure_returns_model_file_entry(tmp_path):
    data = b"GGUF" + bytes(range(256))
    f = tmp_path / "M-Q8_0.gguf"
    f.write_bytes(data)
    entry = measure(f, quant="Q8_0")
    assert entry == FileEntry(
        name="M-Q8_0.gguf",
        kind="model",
        format="gguf",
        quant="Q8_0",
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def test_measure_rejects_empty_file(tmp_path):
    f = tmp_path / "empty.gguf"
    f.write_bytes(b"")
    with pytest.raises(BuildError, match="empty"):
        measure(f, quant="F16")


def test_verify_file_accepts_matching_bytes(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    verify_file(f, hashlib.sha256(b"abc").hexdigest(), size=3)


def test_verify_file_rejects_wrong_checksum(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    with pytest.raises(BuildError, match="SHA-256 mismatch"):
        verify_file(f, SHA_A)


def test_verify_file_rejects_wrong_size(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    with pytest.raises(BuildError, match="size mismatch"):
        verify_file(f, hashlib.sha256(b"abc").hexdigest(), size=4)


def test_write_partial_manifest(tmp_path):
    entry = FileEntry("M-F16.gguf", "model", "gguf", "F16", 5, SHA_A)
    out = tmp_path / "build-manifest.json"
    write_partial_manifest(
        out,
        model_id="M",
        llama_cpp_tag="b1",
        gguf_version="0.19.0",
        files=[entry],
        extra={"checkpoint": {"name": "M"}},
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["partial"] is True
    assert data["schema_version"] == 2  # the layout of the final manifest it feeds (no parts key)
    assert data["model"] == {
        "id": "M",
        "dimension": 1024,
        "pooling": "last",
        "normalize": True,
        "context_length": 32768,
    }
    assert data["llama_cpp_tag"] == "b1"
    assert data["gguf_version"] == "0.19.0"
    assert data["files"] == [
        {
            "name": "M-F16.gguf",
            "kind": "model",
            "format": "gguf",
            "quant": "F16",
            "size": 5,
            "sha256": SHA_A,
            "os": None,
            "arch": None,
            "variant": None,
        }
    ]
    assert data["checkpoint"] == {"name": "M"}


def test_write_partial_manifest_rejects_bad_checksum(tmp_path):
    entry = FileEntry("M-F16.gguf", "model", "gguf", "F16", 5, "XYZ")
    out = tmp_path / "build-manifest.json"
    with pytest.raises(BuildError, match="sha256"):
        write_partial_manifest(
            out, model_id="M", llama_cpp_tag="b1", gguf_version="0", files=[entry]
        )
    assert not out.exists()


# ---- pins ----


def test_load_pins_reads_the_committed_file():
    pins = load_pins(PROJECT_DIR / "pins.toml")
    assert isinstance(pins, Pins)
    assert pins.llama_cpp.tag.startswith("b")
    assert pins.llama_cpp.gguf_version
    platforms = {(s.os, s.arch) for s in pins.servers if s.variant == "cpu"}
    assert platforms == {
        ("macos", "arm64"),
        ("macos", "x64"),
        ("linux", "x64"),
        ("linux", "arm64"),
        ("windows", "x64"),
        ("windows", "arm64"),
    }
    for s in pins.servers:
        assert pins.llama_cpp.tag in s.asset


def append_checkpoint_pin(path, **overrides):
    values = {
        "asset": '"BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz"',
        "size": "123",
        "sha256": f'"{SHA_A}"',
        "weights_sha256": f'"{"c" * 64}"',
    }
    values.update(overrides)
    with path.open("a", encoding="utf-8") as fh:
        fh.write("\n[hf_checkpoint]\n")
        for key, value in values.items():
            fh.write(f"{key} = {value}\n")


def test_checkpoint_pin_is_optional_and_loads(tmp_path):
    path = write_pins(tmp_path / "pins.toml")
    assert load_pins(path).hf_checkpoint is None
    append_checkpoint_pin(path)
    assert load_pins(path).hf_checkpoint == HfCheckpointPin(
        "BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz", 123, SHA_A, "c" * 64
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("asset", '"../model.tar.gz"'),
        ("asset", '"model.zip"'),
        ("size", "true"),
        ("sha256", f'"{"a" * 63}"'),
        ("weights_sha256", f'"{"C" * 64}"'),
    ],
)
def test_checkpoint_pin_refuses_invalid_metadata(tmp_path, key, value):
    path = write_pins(tmp_path / "pins.toml")
    append_checkpoint_pin(path, **{key: value})
    with pytest.raises(PinsError, match=key):
        load_pins(path)


def test_committed_pins_carry_the_cuda_builds_and_their_runtime_parts():
    pins = load_pins(PROJECT_DIR / "pins.toml")

    win = pins.server_for("windows", "x64", variant="cuda-12.4")
    linux = pins.server_for("linux", "x64", variant="cuda-12.8")

    assert (win.asset, win.size) == ("llama-b12651-bin-win-cuda-12.4-x64.zip", 358031654)
    assert [(p.asset, p.size) for p in win.parts] == [
        ("cudart-llama-bin-win-cuda-12.4-x64.zip", 391443627)
    ]
    assert linux.asset == "llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz"
    assert [(p.asset, p.size) for p in linux.parts] == [
        ("cudart-llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz", 594371475)
    ]
    assert all(s.parts == () for s in pins.servers if s.variant == "cpu")
    assert len(pins.servers) == 8


PARTS_TOML = """
[[server]]
os = "windows"
arch = "x64"
variant = "cuda-12.4"
asset = "llama-b1-bin-win-cuda-12.4-x64.zip"
size = 30
sha256 = "{sha}"
parts = [{parts}]
"""


def write_pins_with_parts(path: Path, parts: str) -> Path:
    write_pins(path)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(PARTS_TOML.format(sha=SHA_A, parts=parts))
    return path


def test_load_pins_reads_parts(tmp_path):
    part = f'{{ asset = "cudart-win.zip", size = 40, sha256 = "{"b" * 64}" }}'
    pins = load_pins(write_pins_with_parts(tmp_path / "pins.toml", part))

    win = pins.server_for("windows", "x64", variant="cuda-12.4")

    assert [(p.asset, p.size, p.sha256) for p in win.parts] == [("cudart-win.zip", 40, "b" * 64)]
    assert pins.server_for("macos", "arm64").parts == ()  # no parts key: none


@pytest.mark.parametrize(
    ("part", "match"),
    [
        (f'{{ asset = "c.zip", size = 40, sha256 = "{"B" * 64}" }}', "sha256"),
        (f'{{ asset = "c.zip", size = 0, sha256 = "{SHA_A}" }}', "size"),
        (f'{{ asset = "c.zip", size = true, sha256 = "{SHA_A}" }}', "size"),
        (f'{{ asset = "c.zip", sha256 = "{SHA_A}" }}', "missing"),
        (f'{{ asset = "", size = 40, sha256 = "{SHA_A}" }}', "asset"),
        (f'{{ asset = "llama-b1-bin-macos-arm64.tar.gz", size = 4, sha256 = "{SHA_A}" }}', "twice"),
        ('"c.zip"', "table"),
    ],
)
def test_load_pins_refuses_a_bad_part(tmp_path, part, match):
    with pytest.raises(PinsError, match=match):
        load_pins(write_pins_with_parts(tmp_path / "pins.toml", part))


def test_load_pins_refuses_parts_that_are_not_a_list(tmp_path):
    p = write_pins(tmp_path / "pins.toml")
    p.write_text(p.read_text("utf-8") + 'parts = "c.zip"\n', encoding="utf-8")

    with pytest.raises(PinsError, match="parts"):
        load_pins(p)


def test_server_for_selects_variant(tmp_path):
    pins = load_pins(write_pins(tmp_path / "pins.toml"))
    assert pins.server_for("macos", "arm64").asset == "llama-b1-bin-macos-arm64.tar.gz"
    cuda = pins.server_for("linux", "x64", variant="cuda-12.8")
    assert cuda.asset == "llama-b1-bin-ubuntu-cuda-12.8-x64.tar.gz"
    with pytest.raises(PinsError, match="no pinned server"):
        pins.server_for("linux", "x64")


def test_load_pins_rejects_bad_sha(tmp_path):
    with pytest.raises(PinsError, match="sha256"):
        load_pins(write_pins(tmp_path / "pins.toml", server_sha256="ABC"))


def test_load_pins_rejects_bad_source_sha(tmp_path):
    with pytest.raises(PinsError, match="source_sha256"):
        load_pins(write_pins(tmp_path / "pins.toml", source_sha256="nothex"))


def test_load_pins_rejects_bad_size(tmp_path):
    with pytest.raises(PinsError, match="size"):
        load_pins(write_pins(tmp_path / "pins.toml", server_size="0"))


def test_load_pins_rejects_missing_key(tmp_path):
    p = tmp_path / "pins.toml"
    p.write_text('[llama_cpp]\ntag = "b1"\n', encoding="utf-8")
    with pytest.raises(PinsError, match="missing"):
        load_pins(p)


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Darwin", "arm64", ("macos", "arm64")),
        ("Darwin", "x86_64", ("macos", "x64")),
        ("Linux", "x86_64", ("linux", "x64")),
        ("Linux", "aarch64", ("linux", "arm64")),
        ("Windows", "AMD64", ("windows", "x64")),
        ("Windows", "ARM64", ("windows", "arm64")),
    ],
)
def test_host_platform(system, machine, expected):
    assert host_platform(system, machine) == expected


def test_host_platform_rejects_unknown():
    with pytest.raises(BuildError, match="unsupported platform"):
        host_platform("SunOS", "sparc")


# ---- argument handling ----


def test_parse_args_requires_checkpoint(capsys):
    with pytest.raises(SystemExit):
        parse_args([])
    assert "--checkpoint" in capsys.readouterr().err


def test_parse_args_defaults(tmp_path):
    ns = parse_args(["--checkpoint", str(tmp_path)])
    assert ns.checkpoint == tmp_path
    assert ns.out == PROJECT_DIR / "out"
    assert ns.pins == PROJECT_DIR / "pins.toml"
    assert ns.cache == Path.home() / ".cache" / "ebsim-model-artifacts"
    assert ns.model_id is None
    assert ns.force is False


def test_validate_args_defaults_model_id_to_checkpoint_name(tmp_path):
    ckpt = make_checkpoint(tmp_path, "BUSTA-X")
    cfg = validate_args(parse_args(["--checkpoint", str(ckpt), "--out", str(tmp_path / "o")]))
    assert cfg.model_id == "BUSTA-X"
    assert cfg.f16_path == (tmp_path / "o" / "BUSTA-X-F16.gguf").resolve()
    assert cfg.q8_path == (tmp_path / "o" / "BUSTA-X-Q8_0.gguf").resolve()


def test_validate_args_rejects_missing_checkpoint(tmp_path):
    ns = parse_args(["--checkpoint", str(tmp_path / "nope"), "--out", str(tmp_path / "o")])
    with pytest.raises(BuildError, match="not a directory"):
        validate_args(ns)


@pytest.mark.parametrize("missing", ["config.json", "modules.json", "model.safetensors"])
def test_validate_args_rejects_incomplete_checkpoint(tmp_path, missing):
    ckpt = make_checkpoint(tmp_path)
    (ckpt / missing).unlink()
    ns = parse_args(["--checkpoint", str(ckpt), "--out", str(tmp_path / "o")])
    with pytest.raises(BuildError, match=missing):
        validate_args(ns)


def test_validate_args_refuses_to_overwrite_without_force(tmp_path):
    ckpt = make_checkpoint(tmp_path, "M")
    out = tmp_path / "o"
    out.mkdir()
    (out / "M-F16.gguf").write_bytes(b"old")
    ns = parse_args(["--checkpoint", str(ckpt), "--out", str(out)])
    with pytest.raises(BuildError, match="--force"):
        validate_args(ns)
    validate_args(parse_args(["--checkpoint", str(ckpt), "--out", str(out), "--force"]))


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_validate_args_refuses_tracked_out_dir_inside_git(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    ckpt = make_checkpoint(tmp_path)
    ns = parse_args(["--checkpoint", str(ckpt), "--out", str(repo / "out")])
    with pytest.raises(ArtifactError, match="not ignored by git"):
        validate_args(ns)


def test_validate_args_accepts_ignored_out_dir_inside_git(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("out/\n", encoding="utf-8")
    ckpt = make_checkpoint(tmp_path)
    cfg = validate_args(parse_args(["--checkpoint", str(ckpt), "--out", str(repo / "out")]))
    assert cfg.out == (repo / "out").resolve()


def test_default_out_dir_is_ignored_by_git():
    # The committed default must never put GGUF files into git.
    subprocess.run(
        [
            "git",
            "-C",
            str(PROJECT_DIR),
            "check-ignore",
            "-q",
            str(PROJECT_DIR / "out" / "build-manifest.json"),
        ],
        check=True,
    )


# ---- GGUF metadata check ----


def good_meta() -> dict:
    return {
        "general.architecture": "qwen3",
        "qwen3.pooling_type": 3,
        "qwen3.embedding_length": 1024,
        "qwen3.context_length": 32768,
    }


def test_check_gguf_metadata_accepts_last_token_pooling():
    check_gguf_metadata(good_meta())


def test_check_gguf_metadata_rejects_other_pooling():
    meta = good_meta() | {"qwen3.pooling_type": 1}
    with pytest.raises(BuildError, match="pooling"):
        check_gguf_metadata(meta)


def test_check_gguf_metadata_rejects_missing_pooling():
    meta = good_meta()
    del meta["qwen3.pooling_type"]
    with pytest.raises(BuildError, match="pooling"):
        check_gguf_metadata(meta)


def test_check_gguf_metadata_rejects_wrong_dimension():
    meta = good_meta() | {"qwen3.embedding_length": 896}
    with pytest.raises(BuildError, match="embedding_length"):
        check_gguf_metadata(meta)


def test_check_gguf_metadata_rejects_short_context():
    meta = good_meta() | {"qwen3.context_length": 8192}
    with pytest.raises(BuildError, match="context_length"):
        check_gguf_metadata(meta)


# ---- command runner ----


def test_runner_records_commands_and_captures_stdout():
    runner = Runner()
    out = runner.run([sys.executable, "-c", "print('hello')"], capture=True)
    assert out == "hello\n"
    assert len(runner.commands) == 1
    assert runner.commands[0].endswith("-c 'print('\"'\"'hello'\"'\"')'")


def test_runner_can_capture_stderr_for_version_output():
    # llama-server prints --version to stderr.
    runner = Runner()
    code = "import sys; sys.stderr.write('version: 1\\n')"
    out = runner.run([sys.executable, "-c", code], capture=True, include_stderr=True)
    assert out == "version: 1\n"


def test_runner_raises_on_failure():
    with pytest.raises(BuildError, match="command failed"):
        Runner().run([sys.executable, "-c", "raise SystemExit(3)"])


def test_validate_args_needs_git_to_check_out_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    ckpt = make_checkpoint(tmp_path)
    ns = parse_args(["--checkpoint", str(ckpt), "--out", str(tmp_path / "o")])
    with pytest.raises(ArtifactError, match="git"):
        validate_args(ns)
