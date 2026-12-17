"""Tests for the build's steps: staged outputs, source commit, cache reuse, converter lock."""

import gzip
import hashlib
import io
import json
import re
import tarfile
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from model_artifacts.build import (
    CONVERTER_LOCK,
    PROJECT_DIR,
    BuildConfig,
    BuildError,
    Runner,
    check_converter_lock,
    check_safe_members,
    check_source_commit,
    extract,
    fetch,
    load_pins,
    produce,
    sha256_file,
)

GOOD_META = {
    "general.architecture": "qwen3",
    "qwen3.pooling_type": 3,
    "qwen3.embedding_length": 1024,
    "qwen3.context_length": 32768,
}


def make_cfg(tmp_path: Path) -> BuildConfig:
    ckpt = tmp_path / "M"
    ckpt.mkdir()
    return BuildConfig(
        checkpoint=ckpt,
        out=tmp_path / "out",
        cache=tmp_path / "cache",
        pins=PROJECT_DIR / "pins.toml",
        model_id="M",
        force=True,
    )


class FakeToolchain:
    """Writes tiny stand-in GGUF files; ``fail_at`` names the step that raises."""

    def __init__(self, fail_at: str | None = None, meta: dict[str, Any] | None = None):
        self.fail_at = fail_at
        self.meta = meta or GOOD_META
        self.commands: list[str] = []

    def describe(self) -> dict[str, Any]:
        return {"converter_env": {"python": "test"}}

    def convert(self, checkpoint: Path, f16: Path) -> None:
        self.commands.append(f"convert {checkpoint} {f16}")
        f16.write_bytes(b"new F16 bytes")
        if self.fail_at == "convert":
            raise BuildError("injected convert failure")

    def quantize(self, f16: Path, q8: Path) -> None:
        self.commands.append(f"quantize {f16} {q8}")
        if self.fail_at == "quantize":
            raise BuildError("injected quantize failure")
        q8.write_bytes(b"new Q8_0 bytes")

    def metadata(self, gguf: Path) -> dict[str, Any]:
        return dict(self.meta)


def run_produce(cfg: BuildConfig, toolchain: FakeToolchain) -> None:
    produce(cfg, toolchain, llama_cpp_tag="b1", gguf_version="0.19.0", extra={"x": 1})


def write_old_build(cfg: BuildConfig) -> None:
    """A previous good build: two GGUF files and a manifest describing them."""
    toolchain = FakeToolchain()
    toolchain.convert = lambda c, f: f.write_bytes(b"old F16")  # type: ignore[method-assign]
    toolchain.quantize = lambda f, q: q.write_bytes(b"old Q8_0")  # type: ignore[method-assign]
    run_produce(cfg, toolchain)


def assert_manifest_matches_disk(out: Path) -> None:
    """Every manifest entry exists with the recorded bytes, and no GGUF is undescribed."""
    manifest = out / "build-manifest.json"
    described: set[str] = set()
    if manifest.exists():
        for f in json.loads(manifest.read_text(encoding="utf-8"))["files"]:
            path = out / f["name"]
            assert path.is_file(), f"manifest lists missing {f['name']}"
            assert path.stat().st_size == f["size"]
            assert sha256_file(path) == f["sha256"]
            described.add(f["name"])
    on_disk = {p.name for p in out.glob("*.gguf")}
    assert on_disk <= described, f"GGUF files without a manifest entry: {on_disk - described}"


# ---- staged outputs ----


def test_produce_publishes_files_and_matching_manifest(tmp_path):
    cfg = make_cfg(tmp_path)
    run_produce(cfg, FakeToolchain())
    assert sorted(p.name for p in cfg.out.iterdir()) == [
        "M-F16.gguf",
        "M-Q8_0.gguf",
        "build-log.txt",
        "build-manifest.json",
    ]
    assert_manifest_matches_disk(cfg.out)
    data = json.loads(cfg.manifest_path.read_text(encoding="utf-8"))
    assert data["x"] == 1
    assert data["converter_env"] == {"python": "test"}
    assert data["gguf_metadata"]["Q8_0"]["qwen3.pooling_type"] == 3
    assert "quantize" in cfg.log_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("fail_at", ["convert", "quantize"])
def test_failure_after_conversion_leaves_no_stale_manifest(tmp_path, fail_at):
    cfg = make_cfg(tmp_path)
    write_old_build(cfg)
    old_manifest = cfg.manifest_path.read_bytes()
    with pytest.raises(BuildError, match="injected"):
        run_produce(cfg, FakeToolchain(fail_at=fail_at))
    assert_manifest_matches_disk(cfg.out)
    # The previous build is left whole; nothing from the failed run reached the folder.
    assert cfg.manifest_path.read_bytes() == old_manifest
    assert cfg.f16_path.read_bytes() == b"old F16"
    assert [p.name for p in cfg.out.iterdir() if p.name.startswith(".")] == []


def test_metadata_rejection_after_conversion_leaves_no_stale_manifest(tmp_path):
    cfg = make_cfg(tmp_path)
    write_old_build(cfg)
    bad = GOOD_META | {"qwen3.pooling_type": 1}
    with pytest.raises(BuildError, match="pooling"):
        run_produce(cfg, FakeToolchain(meta=bad))
    assert_manifest_matches_disk(cfg.out)
    assert cfg.q8_path.read_bytes() == b"old Q8_0"
    assert [p.name for p in cfg.out.iterdir() if p.name.startswith(".")] == []


def test_failed_first_build_leaves_empty_out(tmp_path):
    cfg = make_cfg(tmp_path)
    with pytest.raises(BuildError):
        run_produce(cfg, FakeToolchain(fail_at="quantize"))
    assert list(cfg.out.iterdir()) == []


# ---- source archive commit ----


def make_tar(path: Path, comment: str | None, files: dict[str, bytes] | None = None) -> Path:
    headers = {"comment": comment} if comment is not None else {}
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT, pax_headers=headers) as t:
        for name, data in (files or {"llama.cpp-b1/README.md": b"hi\n"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return path


def test_check_source_commit_accepts_matching_commit(tmp_path):
    archive = make_tar(tmp_path / "src.tar.gz", "f5e6915c")
    check_source_commit(archive, "f5e6915c")


def test_check_source_commit_rejects_other_commit(tmp_path):
    archive = make_tar(tmp_path / "src.tar.gz", "0000000")
    with pytest.raises(BuildError, match="commit"):
        check_source_commit(archive, "f5e6915c")


def test_check_source_commit_rejects_archive_without_commit(tmp_path):
    archive = make_tar(tmp_path / "src.tar.gz", None)
    with pytest.raises(BuildError, match="commit"):
        check_source_commit(archive, "f5e6915c")


def test_build_extracts_the_pinned_source_layout(tmp_path, monkeypatch):
    from model_artifacts import build as build_mod

    cfg = make_cfg(tmp_path)
    pin = load_pins(cfg.pins).llama_cpp
    prefix = f"llama.cpp-{pin.tag}"
    route = f"{prefix}/ui/apps/chat/src/routes/(chat)/+layout.svelte"
    pyproject = f'[project]\nversion = "{pin.gguf_version}"'.encode()
    archive = make_tar(
        tmp_path / "source.tar.gz",
        pin.commit,
        {
            route: b"chat layout",
            f"{prefix}/convert_hf_to_gguf.py": b"",
            f"{prefix}/gguf-py/pyproject.toml": pyproject,
        },
    )
    local_pins = tmp_path / "pins.toml"
    local_pins.write_text(cfg.pins.read_text().replace(pin.source_sha256, sha256_file(archive)))

    class SourceExtracted(Exception):
        pass

    def fetch_fixture(runner, url, dest, sha256, size=None):
        if url == pin.source_url:
            return archive
        trees = list((cfg.cache / pin.tag).glob("src*"))
        assert len(trees) == 1
        assert (trees[0] / route).read_bytes() == b"chat layout"
        raise SourceExtracted

    monkeypatch.setattr(build_mod, "fetch", fetch_fixture)
    with pytest.raises(SourceExtracted):
        build_mod.build(replace(cfg, pins=local_pins))


# ---- cache reuse is re-verified ----


def test_fetch_reuses_verified_cache_without_downloading(tmp_path):
    dest = tmp_path / "cache" / "a.bin"
    dest.parent.mkdir()
    dest.write_bytes(b"good")
    runner = Runner()
    fetch(runner, "file:///nonexistent", dest, hashlib.sha256(b"good").hexdigest())
    assert runner.commands == []


def test_fetch_replaces_corrupt_cached_download(tmp_path):
    source = tmp_path / "upstream.bin"
    source.write_bytes(b"good")
    dest = tmp_path / "cache" / "a.bin"
    dest.parent.mkdir()
    dest.write_bytes(b"tampered")
    runner = Runner()
    fetch(runner, source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())
    assert dest.read_bytes() == b"good"
    assert len(runner.commands) == 1


def test_extract_gives_each_call_a_fresh_tree(tmp_path):
    archive = make_tar(tmp_path / "a.tar.gz", "c", {"pkg/tool": b"original"})
    sha = sha256_file(archive)
    first = extract(archive, tmp_path / "x", sha)
    (first / "pkg" / "tool").write_bytes(b"tampered")
    (first / "pkg" / "planted.py").write_bytes(b"import os")

    second = extract(archive, tmp_path / "x", sha)

    assert second != first
    assert (second / "pkg" / "tool").read_bytes() == b"original"
    assert not (second / "pkg" / "planted.py").exists()


def test_extract_never_deletes_a_tree_another_command_may_be_using(tmp_path):
    archive = make_tar(tmp_path / "a.tar.gz", "c", {"pkg/llama-server": b"bin"})
    sha = sha256_file(archive)
    in_use = extract(archive, tmp_path / "bin", sha)
    (in_use / "server.log").write_text("running")  # the first command is using its tree

    extract(archive, tmp_path / "bin", sha)  # a second command, same cache

    assert (in_use / "server.log").read_text() == "running"
    assert (in_use / "pkg" / "llama-server").read_bytes() == b"bin"


def test_extractions_of_this_run_are_removed_on_cleanup(tmp_path):
    from model_artifacts.build import remove_run_folders

    archive = make_tar(tmp_path / "a.tar.gz", "c", {"pkg/tool": b"x"})
    tree = extract(archive, tmp_path / "x", sha256_file(archive))

    remove_run_folders()

    assert not tree.exists()


def test_extract_unpacks_parts_after_the_server_into_one_tree(tmp_path):
    import zipfile

    server = make_tar(tmp_path / "server.tar.gz", None, {"b/llama-server": b"s", "b/x.so": b"s"})
    runtime = make_tar(tmp_path / "rt.tar.gz", None, {"b/libcudart.so": b"rt", "b/x.so": b"s"})
    later = tmp_path / "later.zip"
    with zipfile.ZipFile(later, "w") as z:
        z.writestr("b/cublas.so", b"blas")

    tree = extract(
        server,
        tmp_path / "bin",
        sha256_file(server),
        parts=[(runtime, sha256_file(runtime)), (later, sha256_file(later))],
    )

    assert (tree / "b" / "llama-server").read_bytes() == b"s"
    assert (tree / "b" / "libcudart.so").read_bytes() == b"rt"  # one folder for all
    assert (tree / "b" / "cublas.so").read_bytes() == b"blas"
    assert (tree / "b" / "x.so").read_bytes() == b"s"  # in two archives, identical bytes: fine


def _refused(tmp_path, archives):
    paths = []
    for name, files in archives:
        if name.endswith(".zip"):
            import zipfile

            path = tmp_path / name
            with zipfile.ZipFile(path, "w") as z:
                for member, data in files.items():
                    z.writestr(member, data)
        else:
            path = make_tar(tmp_path / name, None, files)
        paths.append((path, sha256_file(path)))
    (server, sha), *parts = paths
    with pytest.raises(BuildError) as err:
        extract(server, tmp_path / "bin", sha, parts=parts)
    assert not list(tmp_path.glob("bin-*"))  # refused before anything was unpacked
    return str(err.value)


def test_a_part_never_replaces_a_server_file_with_other_bytes(tmp_path):
    message = _refused(
        tmp_path,
        [
            ("server.tar.gz", {"b/llama-server": b"s", "b/x.so": b"server"}),
            ("rt.tar.gz", {"b/x.so": b"runtime"}),
        ],
    )

    assert "b/x.so" in message
    assert "server.tar.gz" in message and "rt.tar.gz" in message


def test_a_later_part_never_replaces_an_earlier_parts_file(tmp_path):
    message = _refused(
        tmp_path,
        [
            ("server.zip", {"llama-server.exe": b"s"}),
            ("rt.zip", {"cudart64_12.dll": b"one"}),
            ("blas.zip", {"cudart64_12.dll": b"two"}),
        ],
    )

    assert "cudart64_12.dll" in message
    assert "rt.zip" in message and "blas.zip" in message
    assert "server.zip" not in message


@pytest.mark.parametrize("other", ["./b/x.so", "b//x.so", "B/X.so"])
def test_another_spelling_of_one_path_is_refused(tmp_path, other):
    # Windows and macOS file systems ignore case, so B/X.so would overwrite b/x.so there;
    # ./ and // spellings are not allowed names at all.
    message = _refused(
        tmp_path,
        [("server.tar.gz", {"b/x.so": b"server"}), ("rt.tar.gz", {other: b"runtime"})],
    )

    assert "x.so" in message.lower()


def test_part_folders_are_each_parts_unpacked_top_folders(tmp_path):
    import zipfile

    from model_artifacts.build import part_folders

    nested = make_tar(
        tmp_path / "rt.tar.gz",
        None,
        {"cudart-x/libcudart.so.12": b"rt", "cudart-x/libcublas.so.12": b"b", "./lib2/a.so": b"a"},
    )
    flat = tmp_path / "flat.zip"
    with zipfile.ZipFile(flat, "w") as z:
        z.writestr("cudart64_12.dll", b"rt")
    tree = tmp_path / "tree"

    assert part_folders(tree, [nested, flat]) == [tree / "cudart-x", tree / "lib2", tree]


def test_extract_rechecks_every_part(tmp_path):
    server = make_tar(tmp_path / "server.tar.gz", None, {"b/llama-server": b"s"})
    runtime = make_tar(tmp_path / "rt.tar.gz", None, {"b/libcudart.so": b"rt"})

    with pytest.raises(BuildError, match=r"rt\.tar\.gz: SHA-256 mismatch"):
        extract(server, tmp_path / "bin", sha256_file(server), parts=[(runtime, "b" * 64)])


def test_extract_rechecks_the_archive(tmp_path):
    archive = make_tar(tmp_path / "a.tar.gz", "c", {"pkg/tool": b"original"})
    with pytest.raises(BuildError, match="SHA-256 mismatch"):
        extract(archive, tmp_path / "x", "b" * 64)


# ---- converter lock ----


def test_committed_converter_lock_matches_pins_and_is_fully_pinned():
    pins = load_pins(PROJECT_DIR / "pins.toml")
    check_converter_lock(PROJECT_DIR / CONVERTER_LOCK, pins.llama_cpp.tag)


def write_lock(path: Path, tag: str, body: str) -> Path:
    path.write_text(f"# llama.cpp tag: {tag}\n{body}", encoding="utf-8")
    return path


def test_check_converter_lock_rejects_other_tag(tmp_path):
    lock = write_lock(tmp_path / "l.txt", "b0", "numpy==2.2.6 \\\n    --hash=sha256:" + "a" * 64)
    with pytest.raises(BuildError, match="tag"):
        check_converter_lock(lock, "b1")


def test_check_converter_lock_rejects_unpinned_requirement(tmp_path):
    lock = write_lock(tmp_path / "l.txt", "b1", "numpy>=2.0 \\\n    --hash=sha256:" + "a" * 64)
    with pytest.raises(BuildError, match="numpy"):
        check_converter_lock(lock, "b1")


def test_check_converter_lock_rejects_requirement_without_hash(tmp_path):
    lock = write_lock(tmp_path / "l.txt", "b1", "numpy==2.2.6\n")
    with pytest.raises(BuildError, match="hash"):
        check_converter_lock(lock, "b1")


# ---- concurrent and killed runs share one cache safely ----


def test_run_folder_is_unique_and_removed_at_cleanup(tmp_path):
    from model_artifacts.build import remove_run_folders, run_folder

    a = run_folder(tmp_path / "bin")
    b = run_folder(tmp_path / "bin")

    assert a != b and a.name.startswith("bin-") and b.name.startswith("bin-")
    assert list(a.iterdir()) == []  # no marker files: nothing reads them
    remove_run_folders()
    assert not a.exists() and not b.exists()


def test_run_folder_never_touches_other_folders(tmp_path):
    """No automatic sweep: another run's folder or a leftover is never removed by a new run."""
    import os
    import time

    from model_artifacts.build import remove_run_folders, run_folder

    other = tmp_path / "bin-other1"
    other.mkdir()
    legacy = tmp_path / "bin"
    legacy.mkdir()
    os.utime(legacy, (time.time() - 9 * 86400,) * 2)

    run_folder(tmp_path / "bin")
    remove_run_folders()

    assert other.exists() and legacy.exists()


# ---- locks ----


def test_out_lock_lets_one_build_in_and_names_the_lock_file(tmp_path):
    from model_artifacts.build import OUT_LOCK, out_lock

    with out_lock(tmp_path / "out"):
        with pytest.raises(BuildError) as err, out_lock(tmp_path / "out"):
            pass
        message = str(err.value)
        assert str(tmp_path / "out" / OUT_LOCK) in message
        assert "remove" in message
    assert not (tmp_path / "out" / OUT_LOCK).exists()
    with out_lock(tmp_path / "out"):  # free again
        pass


def test_out_lock_is_released_when_the_build_fails(tmp_path):
    from model_artifacts.build import OUT_LOCK, out_lock

    with pytest.raises(RuntimeError), out_lock(tmp_path):
        raise RuntimeError("build failed")
    assert not (tmp_path / OUT_LOCK).exists()


def test_run_folders_removed_cleans_up_this_runs_folders(tmp_path):
    from model_artifacts.build import run_folder, run_folders_removed

    with run_folders_removed():
        tree = run_folder(tmp_path / "b1" / "bin-x")
        assert tree.exists()
    assert not tree.exists()


def test_ma_build_without_checkpoint_is_a_usage_error(capsys):
    from model_artifacts.build import main

    with pytest.raises(SystemExit) as err:
        main([])
    assert err.value.code == 2
    assert "--checkpoint" in capsys.readouterr().err


# ---- stale staging and signals ----


def test_remove_stale_staging_clears_killed_builds_but_not_symlinks(tmp_path):
    from model_artifacts.build import remove_stale_staging

    out = tmp_path / "out"
    (out / ".staging-old1").mkdir(parents=True)
    (out / ".staging-old1" / "M-F16.gguf").write_bytes(b"x" * 10)
    (out / ".staging").mkdir()  # the fixed folder older versions used
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("mine")
    (out / ".staging-link").symlink_to(outside)
    (out / "M-F16.gguf").write_bytes(b"published")

    removed, failed = remove_stale_staging(out)
    assert failed == []

    assert sorted(p.name for p in removed) == [".staging", ".staging-old1"]
    assert (outside / "keep").read_text() == "mine"
    assert (out / ".staging-link").is_symlink()
    assert (out / "M-F16.gguf").read_bytes() == b"published"


def test_sigterm_runs_finally_and_releases_the_locks(tmp_path):
    import signal
    import subprocess
    import sys

    from model_artifacts.build import OUT_LOCK

    if not hasattr(signal, "SIGTERM"):
        pytest.skip("no SIGTERM")
    script = f"""
import os, signal, time
from pathlib import Path
from model_artifacts.build import out_lock, run_folder, run_folders_removed
from model_artifacts.common import exit_on_terminate
exit_on_terminate()
cache, out = Path({str(tmp_path / "cache")!r}), Path({str(tmp_path / "out")!r})
with run_folders_removed(), out_lock(out):
    run_folder(cache / "b1" / "src")
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(10)
"""
    r = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)

    assert r.returncode == 128 + signal.SIGTERM, r.stderr
    assert not (tmp_path / "out" / OUT_LOCK).exists()
    assert list((tmp_path / "cache" / "b1").iterdir()) == []  # the run folder went too


# ---- part files without touching the umask ----


def test_fetch_never_changes_the_process_umask(tmp_path, monkeypatch):
    import os

    source = tmp_path / "upstream.bin"
    source.write_bytes(b"good")
    dest = tmp_path / "cache" / "a.bin"

    def no_umask(*args):
        raise AssertionError("os.umask flips the mask for every thread")

    monkeypatch.setattr(os, "umask", no_umask)

    fetch(Runner(), source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())

    assert dest.read_bytes() == b"good"


# ---- fetch and runner details ----


def test_cached_archives_keep_normal_permissions(tmp_path):
    import os
    import stat

    source = tmp_path / "upstream.bin"
    source.write_bytes(b"good")
    dest = tmp_path / "cache" / "a.bin"
    umask = os.umask(0o022)
    os.umask(umask)

    fetch(Runner(), source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())

    assert stat.S_IMODE(dest.stat().st_mode) == 0o666 & ~umask


def test_fetch_replaces_a_bad_cached_copy_without_deleting_it_first(tmp_path, monkeypatch):
    source = tmp_path / "upstream.bin"
    source.write_bytes(b"good")
    dest = tmp_path / "cache" / "a.bin"
    dest.parent.mkdir()
    dest.write_bytes(b"tampered")

    def no_unlink(self, *args, **kwargs):
        if self == dest:
            raise AssertionError("dest is replaced atomically, never unlinked")
        return original(self, *args, **kwargs)

    original = Path.unlink
    monkeypatch.setattr(Path, "unlink", no_unlink)

    fetch(Runner(), source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())

    assert dest.read_bytes() == b"good"


def test_runner_error_names_the_real_command(tmp_path):
    runner = Runner()
    real = tmp_path / "venv-x8k2"
    runner.alias(real, tmp_path / "converter-venv")

    with pytest.raises(BuildError) as err:
        runner.run(["false", str(real / "bin" / "python")])
    assert str(real) in str(err.value)


def test_fetch_downloads_to_a_unique_part_file_and_records_a_stable_path(tmp_path):
    source = tmp_path / "upstream.bin"
    source.write_bytes(b"good")
    dest = tmp_path / "cache" / "a.bin"
    runner = Runner()
    seen = []
    real_run = runner.run

    def spy(cmd, **kw):
        seen.append(cmd[cmd.index("-o") + 1])
        return real_run(cmd, **kw)

    runner.run = spy

    fetch(runner, source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())

    assert dest.read_bytes() == b"good"
    assert seen[0] != str(dest) + ".part" and Path(seen[0]).parent == dest.parent
    assert f"-o {dest}.part" in runner.commands[0]
    assert list(dest.parent.iterdir()) == [dest]


def test_fetch_removes_its_part_file_when_the_download_does_not_verify(tmp_path):
    source = tmp_path / "upstream.bin"
    source.write_bytes(b"bad")
    dest = tmp_path / "cache" / "a.bin"

    with pytest.raises(BuildError, match="SHA-256"):
        fetch(Runner(), source.as_uri(), dest, hashlib.sha256(b"good").hexdigest())
    assert list(dest.parent.iterdir()) == []


def test_runner_records_logical_paths_for_per_run_folders(tmp_path, capsys):
    runner = Runner()
    real = tmp_path / "src-x8k2"
    runner.alias(real, tmp_path / "src")

    runner.run(["true", str(real / "convert_hf_to_gguf.py")])

    assert runner.commands == [f"true {tmp_path / 'src' / 'convert_hf_to_gguf.py'}"]
    assert "src-x8k2" not in capsys.readouterr().out
    assert runner.display(str(real / "gguf-py")) == str(tmp_path / "src" / "gguf-py")


def test_produce_stages_in_a_run_folder_but_records_the_stable_staging_path(tmp_path):
    cfg = make_cfg(tmp_path)
    toolchain = FakeToolchain()
    seen = []
    convert = toolchain.convert

    def spy(checkpoint, f16):
        seen.append(f16.parent)
        convert(checkpoint, f16)

    toolchain.convert = spy  # type: ignore[method-assign]

    run_produce(cfg, toolchain)

    assert seen[0].name.startswith(".staging-")  # a folder of this run's own
    log = (cfg.out / "build-log.txt").read_text("utf-8")
    manifest = json.loads((cfg.out / "build-manifest.json").read_text("utf-8"))
    assert f"{cfg.out / '.staging' / 'M-F16.gguf'}" in log
    assert seen[0].name not in log and seen[0].name not in json.dumps(manifest["commands"])
    assert not seen[0].exists()


def test_remove_stale_staging_reports_failures_separately(tmp_path, monkeypatch):
    import shutil as shutil_mod

    from model_artifacts import build as build_mod

    (tmp_path / ".staging-a").mkdir()
    (tmp_path / ".staging-b").mkdir()
    real = shutil_mod.rmtree

    def flaky(path, *args, **kwargs):
        if Path(path).name == ".staging-b":
            raise PermissionError(13, "denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(build_mod.shutil, "rmtree", flaky)

    removed, failed = build_mod.remove_stale_staging(tmp_path)

    assert [p.name for p in removed] == [".staging-a"]
    assert [p.name for p, _ in failed] == [".staging-b"]


def test_main_called_in_process_leaves_the_sigterm_handler_alone(tmp_path):
    import signal

    from model_artifacts.build import main

    previous = signal.signal(signal.SIGTERM, signal.SIG_DFL)
    try:
        main(["--checkpoint", str(tmp_path / "missing")])  # fails fast, in-process

        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_console_scripts_install_the_signal_handler_through_cli():
    import tomllib

    from model_artifacts.build import PROJECT_DIR

    scripts = tomllib.loads((PROJECT_DIR / "pyproject.toml").read_text())["project"]["scripts"]

    assert all(target.endswith(":cli") for target in scripts.values()), scripts


# ---- stale staging failures ----


def test_stale_staging_removal_continues_past_an_undeletable_file(tmp_path, monkeypatch):
    import os

    from model_artifacts import build as build_mod

    stage = tmp_path / ".staging-old"
    stage.mkdir()
    (stage / "a-locked.bin").write_bytes(b"x")
    (stage / "z-big.gguf").write_bytes(b"y" * 1000)  # after the locked one
    real_unlink = os.unlink

    def flaky(path, *args, **kwargs):
        if str(path).endswith("a-locked.bin"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", flaky)

    removed, failed = build_mod.remove_stale_staging(tmp_path)

    assert removed == []
    assert not (stage / "z-big.gguf").exists()  # removal went on past the failure
    assert [(p, "a-locked.bin" in why) for p, why in failed] == [(stage, True)]


def test_one_warning_per_undeletable_staging_folder(tmp_path, monkeypatch):
    import os

    from model_artifacts import build as build_mod

    stage = tmp_path / ".staging-old"
    (stage / "sub" / "deeper").mkdir(parents=True)
    (stage / "sub" / "deeper" / "locked.bin").write_bytes(b"x")
    real_unlink = os.unlink

    def flaky(path, *args, **kwargs):
        if str(path).endswith("locked.bin"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", flaky)

    removed, failed = build_mod.remove_stale_staging(tmp_path)

    assert removed == []
    assert [p for p, _ in failed] == [stage]


# ---- the cache: one path rule, nothing else (controller decision H) ----


def test_there_is_no_clean_cache_option(tmp_path):
    from model_artifacts.build import main

    for option in ("--clean-cache", "--mark-cache", "--yes"):
        with pytest.raises(SystemExit) as err:
            main([option, "--cache", str(tmp_path)])
        assert err.value.code == 2


def test_cache_path_expands_home_and_never_makes_a_literal_tilde(tmp_path, monkeypatch):
    from model_artifacts.build import run_folder
    from model_artifacts.common import cache_path

    home = tmp_path / "home"
    home.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)

    cache = cache_path(Path("~/x"))
    run_folder(cache / "b1" / "src")

    assert cache == home / "x"
    assert (home / "x" / "b1").is_dir()
    assert not (work / "~").exists()


@pytest.mark.parametrize(
    ("module", "argv"),
    [
        ("build", ["--checkpoint", "/c"]),
        ("parity", ["--checkpoint", "/c"]),
        ("fingerprint_ref", ["--checkpoint", "/c"]),
        ("benchmark", ["run", "--engine", "F16", "--test-set", "/t", "--checkpoint", "/c"]),
        ("corpus", ["--checkpoint", "/c"]),
        ("release", []),
    ],
)
def test_every_command_normalizes_cache_in_parse_args(tmp_path, monkeypatch, module, argv):
    import importlib

    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    mod = importlib.import_module(f"model_artifacts.{module}")

    ns = mod.parse_args([*argv, "--cache", "~/x"])

    assert ns.cache == home / "x"


def test_staging_failure_is_one_clear_line_counting_files_only(tmp_path, monkeypatch):
    import os

    from model_artifacts import build as build_mod

    stage = tmp_path / ".staging-old"
    (stage / "a" / "deep").mkdir(parents=True)
    (stage / "a" / "deep" / "one.bin").write_bytes(b"x")
    (stage / "two.bin").write_bytes(b"x")
    real_unlink = os.unlink

    def flaky(path, *args, **kwargs):
        if str(path).endswith(".bin"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", flaky)

    removed, failed = build_mod.remove_stale_staging(tmp_path)

    assert removed == [] and len(failed) == 1
    folder, why = failed[0]
    assert folder == stage
    assert "could not remove" not in why  # the caller says that once
    assert "(and 1 more)" in why  # two files; the parents' "not empty" errors are not counted


@pytest.mark.parametrize(
    ("module", "argv"),
    [
        ("build", ["--checkpoint", "/c"]),
        ("parity", ["--checkpoint", "/c"]),
        ("fingerprint_ref", ["--checkpoint", "/c"]),
        ("benchmark", ["run", "--engine", "F16", "--test-set", "/t", "--checkpoint", "/c"]),
        ("corpus", ["--checkpoint", "/c"]),
        ("release", []),
    ],
)
def test_an_unexpandable_cache_is_a_clean_usage_error(module, argv, capsys):
    import importlib

    mod = importlib.import_module(f"model_artifacts.{module}")

    with pytest.raises(SystemExit) as err:
        mod.parse_args([*argv, "--cache", "~nosuchuser-ebsim/c"])
    assert err.value.code == 2
    assert "--cache" in capsys.readouterr().err


def test_a_staging_folder_that_still_exists_is_not_reported_removed(tmp_path, monkeypatch):
    from model_artifacts import build as build_mod

    (tmp_path / ".staging-old").mkdir()
    monkeypatch.setattr(
        build_mod.shutil, "rmtree", lambda *a, **k: None
    )  # "succeeds", removes nothing

    removed, failed = build_mod.remove_stale_staging(tmp_path)

    assert removed == []
    assert [p.name for p, _ in failed] == [".staging-old"]


# ---- unsafe members are refused before anything is unpacked ----


def _tar(path, entries):
    """entries: (name, bytes) for a file, (name, ("sym" | "hard", target)) for a link,
    (name, ("dir",)) for a folder."""
    with tarfile.open(path, "w:gz") as t:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data == ("dir",):
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            elif isinstance(data, tuple):
                info.type = tarfile.SYMTYPE if data[0] == "sym" else tarfile.LNKTYPE
                info.linkname = data[1]
                t.addfile(info)
            else:
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return path


def _zip(path, entries):
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


def _refuses(tmp_path, server, part, match):
    with pytest.raises(BuildError, match=match):
        extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])
    assert not list(tmp_path.glob("bin-*"))  # nothing was unpacked


SERVER = [("llama/x.so", b"server")]


def test_a_part_cannot_write_through_a_symlinked_folder(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [("cuda", ("sym", "llama")), ("cuda/x.so", b"part")])

    _refuses(tmp_path, server, part, "link|sibling")


def test_a_zip_part_cannot_climb_out_with_dot_dot(tmp_path):
    server = _zip(tmp_path / "s.zip", [("x.dll", b"server")])
    part = _zip(tmp_path / "p.zip", [("../x.dll", b"part")])

    _refuses(tmp_path, server, part, r"'\.\.'")


@pytest.mark.parametrize("name", ["a/../llama/x.so", "../escape.so", "/etc/x.so"])
def test_tar_traversal_and_absolute_names_are_refused_before_unpacking(tmp_path, name):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [(name, b"part")])

    _refuses(tmp_path, server, part, r"empty|'\.\.'")


@pytest.mark.parametrize("name", ["C:/x.dll", "C:x.dll", "\\x.dll", "\\\\srv\\share\\x.dll"])
def test_zip_drive_and_backslash_root_names_are_refused(tmp_path, name):
    server = _zip(tmp_path / "s.zip", [("x.dll", b"server")])
    part = _zip(tmp_path / "p.zip", [(name, b"part")])

    _refuses(tmp_path, server, part, "outside A-Z")


@pytest.mark.parametrize(
    "link",
    [
        ("sym", "../llama/x.so"),
        ("sym", "/usr/lib/x.so"),
        ("sym", "d"),  # a folder
        ("sym", "missing.so"),
        ("hard", "llama/x.so"),  # another folder
    ],
)
def test_links_must_be_plain_links_to_a_sibling_file(tmp_path, link):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [("rt/d/f.so", b"f"), ("rt/l.so", link)])

    _refuses(tmp_path, server, part, "sibling")


def test_a_file_listed_again_over_its_own_link_is_refused(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(
        tmp_path / "p.tar.gz",
        [("rt/y.so", b"y"), ("rt/x.so", ("sym", "y.so")), ("rt/x.so", b"through")],
    )

    _refuses(tmp_path, server, part, "twice")


@pytest.mark.parametrize(
    "name", ["llama/caf\u00e9.so", "llama/cafe\u0301.so", "llama/l\u0131bx.so", "rt/COM\u00b9.dll"]
)
def test_non_ascii_names_are_refused(tmp_path, name):
    server = _tar(tmp_path / "s.tar.gz", [("llama/x.so", b"server")])
    part = _tar(tmp_path / "p.tar.gz", [(name, b"part")])

    _refuses(tmp_path, server, part, "outside A-Z")


def test_a_tar_name_that_is_not_utf8_is_refused_before_any_folder(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = tmp_path / "p.tar.gz"
    with tarfile.open(part, "w:gz", format=tarfile.GNU_FORMAT, errors="surrogateescape") as t:
        info = tarfile.TarInfo("rt/x\udcff.so")  # the raw byte 0xFF in the header
        info.size = 1
        t.addfile(info, io.BytesIO(b"p"))
    assert b"rt/x\xff.so" in __import__("gzip").decompress(part.read_bytes())

    _refuses(tmp_path, server, part, "not UTF-8")


def test_sibling_link_chains_like_the_real_server_tars_unpack(tmp_path):
    server = _tar(
        tmp_path / "s.tar.gz",
        [
            ("llama-b1/llama-server", b"bin"),
            ("llama-b1/libmtmd.so.1.0.0", b"lib"),
            ("llama-b1/libmtmd.so.1", ("sym", "libmtmd.so.1.0.0")),
            ("llama-b1/libmtmd.so", ("sym", "libmtmd.so.1")),
        ],
    )
    part = _tar(tmp_path / "p.tar.gz", [("cudart-b1/libcudart.so.12", b"rt")])

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / "llama-b1" / "libmtmd.so").read_bytes() == b"lib"
    assert (tree / "llama-b1" / "libmtmd.so").is_symlink()
    assert (tree / "cudart-b1" / "libcudart.so.12").read_bytes() == b"rt"


# ---- portable names and exact link targets ----


def _archive(path, entries):
    return _zip(path, entries) if path.name.endswith(".zip") else _tar(path, entries)


@pytest.mark.parametrize("suffix", [".zip", ".tar.gz"])
@pytest.mark.parametrize(
    "name",
    [
        "rt/x.dll.",  # Windows strips a trailing dot
        "rt./x.dll",
        "rt/...",
        "rt/x.dll ",  # a space
        "rt /x.dll",
        "rt/a<b.dll",
        "rt/a>b.dll",
        "rt/a:b.dll",
        'rt/a"b.dll',
        "rt/a|b.dll",
        "rt/a?b.dll",
        "rt/a*b.dll",
        "rt/a$b.dll",
        "rt/a\x01b.dll",
        "rt/a\x7fb.dll",
        "rt/a\\b.dll",  # Windows reads a backslash as a separator
        "rt/a\u00a0.dll",  # a no-break space
        "rt/a\uff1ab.dll",  # a fullwidth colon
    ],
)
def test_names_outside_the_allowlist_are_refused(tmp_path, name, suffix):
    server = _archive(tmp_path / f"s{suffix}", [("llama/x.so", b"server")])
    part = _archive(tmp_path / f"p{suffix}", [(name, b"part")])

    _refuses(tmp_path, server, part, re.escape(repr(name)))


@pytest.mark.parametrize("suffix", [".zip", ".tar.gz"])
@pytest.mark.parametrize(
    "name",
    [
        "rt/CON",
        "rt/prn.dll",
        "rt/Aux",
        "rt/nul.tar.gz",
        "rt/CONIN$",
        "rt/conout$.dll",
        "rt/COM0.dll",
        "rt/com9",
        "rt/LPT0",
        "rt/lpt9.dll",
        "COM5/x.dll",  # a reserved folder name too
    ],
)
def test_reserved_device_names_are_refused(tmp_path, name, suffix):
    server = _archive(tmp_path / f"s{suffix}", [("llama/x.so", b"server")])
    part = _archive(tmp_path / f"p{suffix}", [(name, b"part")])

    _refuses(tmp_path, server, part, "device name")


@pytest.mark.parametrize(
    "name", ["rt/CONSOLE.dll", "rt/com10.dll", "rt/lpt.dll", "rt/.hidden", "rt/a+b_c-1.0.so"]
)
def test_allowed_names_that_only_look_reserved_unpack(tmp_path, name):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _zip(tmp_path / "p.zip", [(name, b"part")])

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / name).read_bytes() == b"part"


@pytest.mark.parametrize(
    "server_name, part_name",
    [
        ("llama/x.so", "llama/X.so"),  # identical bytes, still refused
        ("llama/x.so", "LLAMA/y.so"),  # a folder spelled two ways
    ],
)
def test_names_differing_only_by_case_are_refused(tmp_path, server_name, part_name):
    server = _tar(tmp_path / "s.tar.gz", [(server_name, b"same")])
    part = _zip(tmp_path / "p.zip", [(part_name, b"same")])

    _refuses(tmp_path, server, part, "differs only by case")


def test_names_differing_only_by_case_in_one_archive_are_refused(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", [("llama/x.so", b"a"), ("llama/X.so", b"b")])
    part = _zip(tmp_path / "p.zip", [("rt/y.dll", b"y")])

    _refuses(tmp_path, server, part, "differs only by case")


def test_zip_members_are_written_one_by_one_not_by_extractall(tmp_path, monkeypatch):
    import zipfile

    def refuse(*_a, **_k):
        raise AssertionError("ZipFile.extractall must not be used")

    monkeypatch.setattr(zipfile.ZipFile, "extractall", refuse)
    server = _zip(tmp_path / "s.zip", [("bin/", b""), ("bin/llama-server.exe", b"exe")])
    part = _zip(tmp_path / "p.zip", [("cudart64_12.dll", b"rt"), ("sub/cublas.dll", b"bl")])

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / "bin" / "llama-server.exe").read_bytes() == b"exe"
    assert (tree / "cudart64_12.dll").read_bytes() == b"rt"
    assert (tree / "sub" / "cublas.dll").read_bytes() == b"bl"


@pytest.mark.parametrize(
    "file, target",
    [
        ("x.so", "X.so"),
        ("x.so", "x.SO"),
        ("x.so", "x.so/"),  # a trailing slash
        ("x.so", "./x.so"),
        ("x.so", "x.so."),  # a trailing dot
    ],
)
def test_a_symlink_target_must_name_its_file_exactly(tmp_path, file, target):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [(f"rt/{file}", b"x"), ("rt/l.so", ("sym", target))])

    _refuses(tmp_path, server, part, "sibling")


def test_a_symlink_listed_before_its_target_and_chains_unpack(tmp_path):
    server = _tar(
        tmp_path / "s.tar.gz",
        [
            ("llama-b1/libggml.so", ("sym", "libggml.so.1")),
            ("llama-b1/libggml.so.1", ("sym", "libggml.so.1.0.0")),
            ("llama-b1/libggml.so.1.0.0", b"lib"),
        ],
    )
    part = _tar(tmp_path / "p.tar.gz", [("cudart-b1/libcudart.so.12", b"rt")])

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / "llama-b1" / "libggml.so").read_bytes() == b"lib"


def test_a_symlink_cycle_is_refused(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [("rt/a.so", ("sym", "b.so")), ("rt/b.so", ("sym", "a.so"))])

    _refuses(tmp_path, server, part, "sibling")


@pytest.mark.parametrize(
    "end",
    [
        [],  # the chain's last target is missing
        [("rt/c.so", ("dir",))],  # a folder
        [("rt/c.so", ("hard", "rt/f.so")), ("rt/f.so", b"f")],  # a link, not a regular file
    ],
)
def test_a_symlink_chain_must_end_at_a_regular_file(tmp_path, end):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(
        tmp_path / "p.tar.gz",
        [("rt/a.so", ("sym", "b.so")), ("rt/b.so", ("sym", "c.so")), *end],
    )

    _refuses(tmp_path, server, part, "sibling")


def test_a_hardlink_to_an_earlier_sibling_file_unpacks(tmp_path):
    server = _tar(
        tmp_path / "s.tar.gz", [("llama/x.so", b"lib"), ("llama/y.so", ("hard", "llama/x.so"))]
    )
    part = _tar(tmp_path / "p.tar.gz", [("rt/z.so", b"z")])

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / "llama" / "y.so").read_bytes() == b"lib"


@pytest.mark.parametrize(
    "entries",
    [
        [("rt/y.so", ("hard", "rt/x.so")), ("rt/x.so", b"x")],  # target listed later
        [("rt/x.so", b"x"), ("rt/y.so", ("hard", "rt/X.so"))],  # target spelled another way
        [("rt/x.so", b"x"), ("rt/s.so", ("sym", "x.so")), ("rt/y.so", ("hard", "rt/s.so"))],
    ],
)
def test_a_hardlink_must_name_an_earlier_regular_file_exactly(tmp_path, entries):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", entries)

    _refuses(tmp_path, server, part, "sibling")


@pytest.mark.parametrize("target", ["/rt/x.so", "rt/x.so/", "./rt/x.so", "rt//x.so", "rt/./x.so"])
def test_a_hardlink_target_is_compared_as_exact_text(tmp_path, target):
    server = _tar(tmp_path / "s.tar.gz", SERVER)
    part = _tar(tmp_path / "p.tar.gz", [("rt/x.so", b"x"), ("rt/y.so", ("hard", target))])

    _refuses(tmp_path, server, part, "sibling")


def test_a_symlink_to_a_member_of_another_archive_is_refused(tmp_path):
    server = _tar(tmp_path / "s.tar.gz", SERVER)  # holds llama/x.so
    part = _tar(tmp_path / "p.tar.gz", [("llama/l.so", ("sym", "x.so"))])

    _refuses(tmp_path, server, part, "sibling")


@pytest.mark.parametrize(
    "server, part",
    [
        ([("llama", b"a file")], [("llama/x.dll", b"part")]),  # a file used as a folder
        ([("llama/x.so", b"s")], [("llama/x.so/", b"")]),  # a file listed again as a folder
        ([("rt/", b"")], [("rt", b"a file")]),  # a folder listed again as a file
    ],
)
def test_a_path_is_never_both_a_file_and_a_folder(tmp_path, server, part):
    server = _zip(tmp_path / "s.zip", server)
    part = _zip(tmp_path / "p.zip", part)

    _refuses(tmp_path, server, part, "folder")


# ---- names are checked as stored, before the archive libraries rewrite them ----


def test_a_zip_name_flagged_utf8_but_not_utf8_is_refused_with_its_index(tmp_path):
    import zipfile

    server = _zip(tmp_path / "s.zip", [("x.dll", b"server")])
    part = tmp_path / "p.zip"
    with zipfile.ZipFile(part, "w") as z:
        z.writestr("rt/a.dll", b"a")
        z.writestr("rt/é.dll", b"e")  # flagged UTF-8: stored as c3 a9
    part.write_bytes(part.read_bytes().replace(b"\xc3\xa9", b"\xff\xfe"))

    _refuses(tmp_path, server, part, r"p\.zip: member 1 .*not valid UTF-8")


def _zip_raw(path, name, data=b"part"):
    """A zip whose stored name is ``name`` exactly (ZipInfo would cut it at a NUL)."""
    import zipfile

    info = zipfile.ZipInfo("placeholder")
    info.filename = name
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(info, data)
    return path


def test_a_zip_name_with_a_nul_is_refused_not_cut_short(tmp_path):
    server = _zip(tmp_path / "s.zip", [("x.dll", b"server")])
    part = _zip_raw(tmp_path / "p.zip", "rt/x.dll\x00evil")

    _refuses(tmp_path, server, part, re.escape(repr("rt/x.dll\x00evil")))


def test_a_zip_backslash_is_refused_where_zipfile_would_turn_it_into_a_slash(tmp_path, monkeypatch):
    import os
    import types
    import zipfile

    server = _zip(tmp_path / "s.zip", [("x.dll", b"server")])
    part = _zip_raw(tmp_path / "p.zip", "rt\\x.dll")
    windows_os = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os)})
    windows_os.sep = "\\"  # what ZipInfo sees on Windows
    monkeypatch.setattr(zipfile, "os", windows_os)

    _refuses(tmp_path, server, part, re.escape(repr("rt\\x.dll")))


def _tar_raw(path, info, data=b"", fmt=tarfile.USTAR_FORMAT):
    with tarfile.open(path, "w:gz", format=fmt) as t:
        info.size = len(data) if info.isreg() else 0
        t.addfile(info, io.BytesIO(data) if info.isreg() else None)
    return path


@pytest.mark.parametrize("member_type", [tarfile.CONTTYPE, tarfile.FIFOTYPE, b"Z"])
def test_tar_rejects_special_stored_types(tmp_path, member_type):
    archive = _tar_raw(tmp_path / "special.tar.gz", _info("special", member_type))
    with pytest.raises(BuildError, match=r"special\.tar\.gz.*special tar member"):
        check_safe_members([archive])


@pytest.mark.parametrize("kind", [tarfile.DIRTYPE, tarfile.LNKTYPE, tarfile.SYMTYPE])
def test_tar_refuses_non_regular_members_with_payloads(tmp_path, kind):
    archive = tmp_path / "payload.tar.gz"
    member = _info("member", kind)
    member.size = 512
    archive.write_bytes(gzip.compress(member.tobuf() + bytes(1536)))
    with pytest.raises(BuildError, match="non-regular tar member with a payload"):
        check_safe_members([archive])


def test_tar_refuses_a_pax_size_for_a_link(tmp_path):
    archive = _tar_raw(
        tmp_path / "link.tar.gz",
        _info("member", tarfile.SYMTYPE, "target", {"size": "512"}),
        fmt=tarfile.PAX_FORMAT,
    )
    with pytest.raises(BuildError, match="non-regular tar member with a payload"):
        check_safe_members([archive])


def test_tar_refuses_sparse_pax_members(tmp_path):
    archive = _tar_raw(
        tmp_path / "sparse.tar.gz",
        _info("member", pax={"SCHILY.realsize": "512"}),
        fmt=tarfile.PAX_FORMAT,
    )
    with pytest.raises(BuildError, match="sparse tar member"):
        check_safe_members([archive])


def test_zip_refuses_a_folder_with_payload(tmp_path):
    archive = tmp_path / "payload.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("folder/", "payload")
    with pytest.raises(BuildError, match="zip folder with a payload"):
        check_safe_members([archive])


@pytest.mark.parametrize("suffix", [".tar.gz", ".zip"])
def test_archive_set_caps_unpacked_bytes(tmp_path, suffix):
    archives = []
    for index in range(2):
        archive = tmp_path / f"part{index}{suffix}"
        payload = bytes(range(256)) * 56
        if suffix == ".zip":
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr(f"file{index}", payload)
        else:
            _tar_raw(archive, _info(f"file{index}"), payload)
        archives.append(archive)
    assert len(payload) <= 20 * sum(path.stat().st_size for path in archives) < 2 * len(payload)
    with pytest.raises(BuildError, match=r"part1\..*unpacked size limit"):
        check_safe_members(archives)


def test_tar_extension_has_a_separate_byte_limit(tmp_path):
    archive = tmp_path / "metadata.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as t:
        t.addfile(_info("entry", pax={"comment": "x" * 65_536}))
    with pytest.raises(BuildError, match="oversized tar extension record"):
        check_safe_members([archive])


def test_tar_trailing_padding_is_bounded(tmp_path):
    archive = tmp_path / "padding.tar.gz"
    with tarfile.open(archive, "w") as t:
        t.addfile(_info("entry"))
    with archive.open("ab") as f:
        f.write(bytes(65_537))
    with pytest.raises(BuildError, match="excessive trailing tar padding"):
        check_safe_members([archive])


def test_archive_set_shares_the_entry_limit(tmp_path, monkeypatch):
    from model_artifacts import build

    monkeypatch.setattr(build, "_ARCHIVE_ENTRY_COUNT", 2, raising=False)
    archive = _tar_raw(
        tmp_path / "metadata.tar.gz",
        _info("first", pax={"comment": "metadata"}),
        fmt=tarfile.PAX_FORMAT,
    )
    part = _tar_raw(tmp_path / "part.tar.gz", _info("second"))
    with pytest.raises(BuildError, match="archive set member limit"):
        check_safe_members([archive, part])


def test_zip_member_has_a_separate_byte_limit(tmp_path, monkeypatch):
    from model_artifacts import build

    monkeypatch.setattr(build, "_ARCHIVE_MEMBER_BYTES", 8, raising=False)
    archive = tmp_path / "member.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("member", b"123456789")
    with pytest.raises(BuildError, match="unpacked size limit"):
        check_safe_members([archive])


def _info(name, type=tarfile.REGTYPE, linkname="", pax=None):
    info = tarfile.TarInfo(name)
    info.type = type
    info.linkname = linkname
    if pax:
        info.pax_headers = pax
    return info


@pytest.mark.parametrize(
    "info, fmt",
    [
        (_info("rt/x.so\x00evil"), tarfile.USTAR_FORMAT),  # cut at the NUL by tarfile
        (_info("rt/" + "a" * 120 + "\x00evil"), tarfile.GNU_FORMAT),  # in a GNU long name
        (_info("rt/x.so", pax={"path": "rt/x.so\x00evil"}), tarfile.PAX_FORMAT),
        (_info("rt/l.so", tarfile.SYMTYPE, "x.so\x00evil"), tarfile.USTAR_FORMAT),  # a target
        (_info("rt/l.so", tarfile.SYMTYPE, "a" * 120 + "\x00x"), tarfile.GNU_FORMAT),
    ],
)
def test_a_tar_name_or_target_with_a_nul_is_refused(tmp_path, info, fmt):
    server = _tar(tmp_path / "s.tar.gz", [("rt/x.so", b"x")])
    part = _tar_raw(tmp_path / "p.tar.gz", info, b"part", fmt)

    _refuses(tmp_path, server, part, "NUL")


@pytest.mark.parametrize(
    "info, fmt",
    [
        (_info("rt/y.so/", tarfile.AREGTYPE), tarfile.USTAR_FORMAT),  # tarfile reads a folder
        (_info("rt/y.so", pax={"path": "rt/y.so/"}), tarfile.PAX_FORMAT),  # tarfile drops the /
    ],
)
def test_a_tar_trailing_slash_on_a_non_folder_is_refused(tmp_path, info, fmt):
    server = _tar(tmp_path / "s.tar.gz", [("rt/x.so", b"x")])
    part = _tar_raw(tmp_path / "p.tar.gz", info, b"part", fmt)

    _refuses(tmp_path, server, part, "not a folder")


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_a_tar_folder_with_two_trailing_slashes_is_refused(tmp_path, fmt):
    server = _tar(tmp_path / "s.tar.gz", [("rt/x.so", b"x")])
    name = "rt//" if fmt != tarfile.GNU_FORMAT else "r" * 120 + "//"
    part = _tar_raw(tmp_path / "p.tar.gz", _info(name, tarfile.DIRTYPE), fmt=fmt)

    _refuses(tmp_path, server, part, re.escape(repr(name)))


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_tar_folders_long_names_and_links_as_stored_unpack(tmp_path, fmt):
    long = "d" * 120
    server = _tar(tmp_path / "s.tar.gz", [("rt/x.so", b"x")])
    part = tmp_path / "p.tar.gz"
    with tarfile.open(part, "w:gz", format=fmt) as t:
        for info, data in [
            (_info("cu", tarfile.DIRTYPE), None),  # stored as "cu/"
            (_info(f"cu/{long}", tarfile.DIRTYPE), None),
            (_info(f"cu/{long}/lib.so.1.0"), b"lib"),
            (_info(f"cu/{long}/lib.so", tarfile.SYMTYPE, "lib.so.1.0"), None),
        ]:
            info.size = len(data) if data else 0
            t.addfile(info, io.BytesIO(data) if data else None)

    tree = extract(server, tmp_path / "bin", sha256_file(server), parts=[(part, sha256_file(part))])

    assert (tree / "cu" / long / "lib.so").read_bytes() == b"lib"
