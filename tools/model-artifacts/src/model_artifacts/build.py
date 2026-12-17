"""Build the F16 and Q8_0 GGUF files from the sentence-transformers checkpoint.

Every tool comes from the llama.cpp release pinned in ``pins.toml``: the converter and the
gguf package from the tag's source archive, ``llama-quantize`` from the tag's release asset
for this machine. Downloads are cached and checked against their pinned SHA-256 before use.

Outputs (the two GGUF files, ``build-manifest.json`` and ``build-log.txt``) go to an output
directory that must be outside git or ignored by it. The manifest is partial: it lists the
model files with size and SHA-256; the fingerprint and the default are added later.
"""

from __future__ import annotations

import argparse
import atexit
import bz2
import contextlib
import errno
import gzip
import hashlib
import json
import lzma
import os
import platform
import re
import secrets
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from model_artifacts.common import (
    ArtifactError,
    cache_arg,
    check_out_dir,
    component_problem,
    exit_on_terminate,
    find_one,
)
from model_artifacts.manifest import (
    SCHEMA_VERSION,
    FileEntry,
    ManifestError,
    file_dict,
    validate_file,
)

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_CACHE = Path.home() / ".cache" / "ebsim-model-artifacts"

DIMENSION = 1024
POOLING = "last"
NORMALIZE = True
CONTEXT_LENGTH = 32768
GGUF_POOLING_LAST = 3  # gguf.PoolingType.LAST
CHECKPOINT_FILES = ("config.json", "modules.json", "model.safetensors")
CONVERTER_PYTHON = "3.12.14"  # exact interpreter for the converter environment
CONVERTER_LOCK = "converter-requirements.txt"

_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1 << 20


class BuildError(ArtifactError):
    """The build cannot continue."""


class PinsError(ValueError):
    """pins.toml is malformed or has no entry for the request."""


# ---- checksums ----


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def measure(path: Path, *, quant: str) -> FileEntry:
    """Size and SHA-256 of a built GGUF file as a manifest entry."""
    size = path.stat().st_size
    if size == 0:
        raise BuildError(f"{path} is empty")
    return FileEntry(
        name=path.name,
        kind="model",
        format="gguf",
        quant=quant,
        size=size,
        sha256=sha256_file(path),
    )


def verify_file(path: Path, sha256: str, size: int | None = None) -> None:
    if size is not None and (actual_size := path.stat().st_size) != size:
        raise BuildError(f"{path}: size mismatch, expected {size}, got {actual_size}")
    if (actual := sha256_file(path)) != sha256:
        raise BuildError(f"{path}: SHA-256 mismatch, expected {sha256}, got {actual}")


def write_partial_manifest(
    path: Path,
    *,
    model_id: str,
    llama_cpp_tag: str,
    gguf_version: str,
    files: list[FileEntry],
    extra: dict[str, Any] | None = None,
) -> None:
    """Write the build's manifest: model settings and checked file entries, no fingerprint."""
    for f in files:
        try:
            validate_file(f)
        except ManifestError as exc:
            raise BuildError(str(exc)) from exc
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "partial": True,
        "model": {
            "id": model_id,
            "dimension": DIMENSION,
            "pooling": POOLING,
            "normalize": NORMALIZE,
            "context_length": CONTEXT_LENGTH,
        },
        "llama_cpp_tag": llama_cpp_tag,
        "gguf_version": gguf_version,
        "files": [file_dict(f) for f in files],
    }
    data.update(extra or {})
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


# ---- pins ----


@dataclass(frozen=True)
class LlamaCppPin:
    tag: str
    commit: str
    release_url: str
    source_url: str
    source_sha256: str
    gguf_version: str


@dataclass(frozen=True)
class PartAsset:
    """Another release asset a server build needs (the CUDA runtime), unpacked beside it."""

    asset: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ServerAsset:
    os: str
    arch: str
    variant: str
    asset: str
    size: int
    sha256: str
    parts: tuple[PartAsset, ...] = ()


@dataclass(frozen=True)
class HfCheckpointPin:
    asset: str
    size: int
    sha256: str
    weights_sha256: str


@dataclass(frozen=True)
class Pins:
    llama_cpp: LlamaCppPin
    servers: list[ServerAsset]
    hf_checkpoint: HfCheckpointPin | None = None

    def server_for(self, os: str, arch: str, variant: str = "cpu") -> ServerAsset:
        for s in self.servers:
            if (s.os, s.arch, s.variant) == (os, arch, variant):
                return s
        raise PinsError(f"no pinned server asset for {os}/{arch} ({variant})")


def _pick(table: Any, cls: type, where: str, optional: tuple[str, ...] = ()) -> Any:
    if not isinstance(table, dict):
        raise PinsError(f"{where} must be a table")
    fields = cls.__dataclass_fields__
    missing = [k for k in fields if k not in table and k not in optional]
    if missing:
        raise PinsError(f"{where} is missing {', '.join(missing)}")
    return cls(**{k: table[k] for k in fields if k in table})


def _server(table: Any, where: str) -> ServerAsset:
    server = _pick(table, ServerAsset, where, optional=("parts",))
    parts = table.get("parts", [])
    if not isinstance(parts, list):
        raise PinsError(f"{where} parts must be a list of {{ asset, size, sha256 }} tables")
    return replace(
        server,
        parts=tuple(_pick(p, PartAsset, f"{where} part {j}") for j, p in enumerate(parts)),
    )


def _check_asset(a: ServerAsset | PartAsset | HfCheckpointPin, what: str) -> None:
    if not isinstance(a.asset, str) or not a.asset:
        raise PinsError(f"{what} asset must be a non-empty file name, got {a.asset!r}")
    if not isinstance(a.sha256, str) or not _SHA256.fullmatch(a.sha256):
        raise PinsError(f"{what} {a.asset} sha256 must be 64 lowercase hex characters")
    if not isinstance(a.size, int) or isinstance(a.size, bool) or a.size <= 0:
        raise PinsError(f"{what} {a.asset} size must be an integer above 0")


def load_pins(path: Path) -> Pins:
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise PinsError(f"{path} is not valid TOML: {exc}") from exc
    llama = _pick(data.get("llama_cpp"), LlamaCppPin, "[llama_cpp]")
    if not _SHA256.fullmatch(str(llama.source_sha256)):
        raise PinsError("[llama_cpp] source_sha256 must be 64 lowercase hex characters")
    servers = [_server(s, f"[[server]] {i}") for i, s in enumerate(data.get("server", []))]
    seen: set[str] = set()
    for s in servers:
        for a, what in ((s, "server"), *((p, f"server {s.asset} part") for p in s.parts)):
            _check_asset(a, what)
            if a.asset in seen:  # one file name is one download; a part is not shared
                raise PinsError(f"{a.asset} is pinned twice")
            seen.add(a.asset)
    checkpoint = None
    if "hf_checkpoint" in data:
        checkpoint = _pick(data["hf_checkpoint"], HfCheckpointPin, "[hf_checkpoint]")
        _check_asset(checkpoint, "[hf_checkpoint]")
        if problem := component_problem(checkpoint.asset):
            raise PinsError(f"[hf_checkpoint] asset {checkpoint.asset!r} {problem}")
        if not checkpoint.asset.endswith(".tar.gz"):
            raise PinsError("[hf_checkpoint] asset must end in .tar.gz")
        if not isinstance(checkpoint.weights_sha256, str) or not _SHA256.fullmatch(
            checkpoint.weights_sha256
        ):
            raise PinsError("[hf_checkpoint] weights_sha256 must be 64 lowercase hex characters")
    return Pins(llama_cpp=llama, servers=servers, hf_checkpoint=checkpoint)


_OS = {"darwin": "macos", "linux": "linux", "windows": "windows"}
_ARCH = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}


def host_platform(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    system = system if system is not None else platform.system()
    machine = machine if machine is not None else platform.machine()
    try:
        return _OS[system.lower()], _ARCH[machine.lower()]
    except KeyError:
        raise BuildError(f"unsupported platform {system}/{machine}") from None


# ---- arguments ----


@dataclass(frozen=True)
class BuildConfig:
    checkpoint: Path
    out: Path
    cache: Path
    pins: Path
    model_id: str
    force: bool

    @property
    def f16_path(self) -> Path:
        return self.out / f"{self.model_id}-F16.gguf"

    @property
    def q8_path(self) -> Path:
        return self.out / f"{self.model_id}-Q8_0.gguf"

    @property
    def manifest_path(self) -> Path:
        return self.out / "build-manifest.json"

    @property
    def log_path(self) -> Path:
        return self.out / "build-log.txt"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-build",
        description="Convert the checkpoint to F16 GGUF, quantize to Q8_0, record checksums.",
    )
    p.add_argument(
        "--checkpoint",
        type=Path,
        required=True,
        help="sentence-transformers checkpoint folder",
    )
    p.add_argument(
        "--out",
        type=Path,
        default=PROJECT_DIR / "out",
        help="output folder; must be outside git or ignored by it (default: %(default)s)",
    )
    p.add_argument(
        "--cache",
        type=Path,
        default=DEFAULT_CACHE,
        help="download and extraction cache (default: %(default)s)",
    )
    p.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    p.add_argument(
        "--model-id",
        default=None,
        help="file name stem and manifest model id (default: the checkpoint folder name)",
    )
    p.add_argument("--force", action="store_true", help="overwrite existing outputs")
    ns = p.parse_args(argv)
    ns.cache = cache_arg(p, ns.cache)
    return ns


def validate_args(ns: argparse.Namespace) -> BuildConfig:
    ckpt = ns.checkpoint.expanduser().resolve()
    if not ckpt.is_dir():
        raise BuildError(f"checkpoint {ckpt} is not a directory")
    for name in CHECKPOINT_FILES:
        if not (ckpt / name).is_file():
            raise BuildError(f"checkpoint {ckpt} has no {name}")
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    cfg = BuildConfig(
        checkpoint=ckpt,
        out=out,
        cache=ns.cache,
        pins=ns.pins.expanduser().resolve(),
        model_id=ns.model_id or ckpt.name,
        force=ns.force,
    )
    if not cfg.force:
        existing = [p for p in (cfg.f16_path, cfg.q8_path) if p.exists()]
        if existing:
            names = ", ".join(p.name for p in existing)
            raise BuildError(f"{names} already exist in {out}; pass --force to overwrite")
    return cfg


# ---- GGUF metadata ----


def check_gguf_metadata(meta: dict[str, Any]) -> None:
    """Fail unless the converted file carries the embedding settings EBSim relies on."""
    arch = meta.get("general.architecture")
    pooling = meta.get(f"{arch}.pooling_type")
    if pooling != GGUF_POOLING_LAST:
        raise BuildError(f"GGUF pooling_type is {pooling!r}, expected {GGUF_POOLING_LAST} (last)")
    dim = meta.get(f"{arch}.embedding_length")
    if dim != DIMENSION:
        raise BuildError(f"GGUF embedding_length is {dim!r}, expected {DIMENSION}")
    ctx = meta.get(f"{arch}.context_length")
    if not isinstance(ctx, int) or ctx < CONTEXT_LENGTH:
        raise BuildError(f"GGUF context_length is {ctx!r}, expected at least {CONTEXT_LENGTH}")


# Runs in the converter's Python with the pinned gguf-py first on sys.path.
_READ_METADATA = """
import json, sys
sys.path.insert(0, sys.argv[1])
import gguf
reader = gguf.GGUFReader(sys.argv[2])
meta = {"_gguf_module": gguf.__file__}
for name, field in reader.fields.items():
    if field.types and field.types[0] != gguf.GGUFValueType.ARRAY:
        value = field.contents()
        if isinstance(value, str) and len(value) > 200:
            value = value[:200] + "..."
        meta[name] = value
print(json.dumps(meta))
"""

_CONVERTER_VERSIONS = """
import importlib.metadata as md, json, platform
names = ["torch", "transformers", "numpy", "safetensors", "sentencepiece", "protobuf"]
v = {"python": platform.python_version()}
for n in names:
    try:
        v[n] = md.version(n)
    except md.PackageNotFoundError:
        v[n] = None
print(json.dumps(v))
"""


# ---- tools ----


class Runner:
    """Runs commands and records each one for the build log."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self._aliases: list[tuple[str, str]] = []

    def alias(self, real: Path, logical: Path) -> None:
        """Show and record ``real`` (a per-run folder or file) as its stable ``logical`` path."""
        self._aliases.append((str(real), str(logical)))
        self._aliases.sort(key=lambda a: len(a[0]), reverse=True)  # longest prefix first

    def display(self, text: str) -> str:
        for real, logical in self._aliases:
            text = text.replace(real, logical)
        return text

    def run(
        self,
        cmd: list[str],
        *,
        capture: bool = False,
        include_stderr: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> str:
        """Run ``cmd`` (in ``env``, else this environment); with ``capture``, return its stdout
        (plus stderr if asked)."""
        real = shlex.join(cmd)
        line = self.display(real)  # stable names in the record and on screen
        self.commands.append(line)
        print(f"+ {line}", flush=True)
        r = subprocess.run(cmd, check=False, capture_output=capture, text=True, env=env)
        if r.returncode != 0:
            detail = f"\n{r.stderr}" if capture else ""
            raise BuildError(f"command failed ({r.returncode}): {real}{detail}")
        if not capture:
            return ""
        return r.stdout + r.stderr if include_stderr else r.stdout


def _new_part_file(dest: Path) -> Path:
    """A new, empty ``<dest>.<random>.part`` created with mode 0666, so the OS applies the umask
    (normal permissions for a shared cache) without the process ever changing its umask."""
    while True:
        part = dest.with_name(f"{dest.name}.{secrets.token_hex(4)}.part")
        try:
            os.close(os.open(part, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666))
        except FileExistsError:
            continue
        return part


def fetch(runner: Runner, url: str, dest: Path, sha256: str, size: int | None = None) -> Path:
    """Download ``url`` to ``dest`` unless a verified copy is cached there."""
    if dest.is_file():
        try:
            verify_file(dest, sha256, size)
            print(f"cached {dest}", flush=True)
            return dest
        except (BuildError, FileNotFoundError):
            pass  # replaced atomically below; never unlinked (a peer may have just fixed it)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # A part file of its own (concurrent downloads never share one), renamed into place only
    # after it verifies; the log shows the stable <dest>.part name.
    part = _new_part_file(dest)
    runner.alias(part, dest.with_name(dest.name + ".part"))
    try:
        runner.run(["curl", "-fsSL", "--retry", "3", "-o", str(part), url])
        verify_file(part, sha256, size)
        os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)
    return dest


_RUN_FOLDERS: list[Path] = []


def run_folder(dest: Path) -> Path:
    """A fresh folder ``<dest>-<random>`` for this run only.

    It is removed when the command finishes (``run_folders_removed``) and, as a fallback, at
    exit. Nothing here ever removes another run's folder; a killed run's leftovers are deleted
    by hand (see the README).
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=f"{dest.name}-", dir=dest.parent))
    _RUN_FOLDERS.append(folder)
    return folder


def remove_run_folders() -> None:
    """Remove every per-run folder this process made."""
    while _RUN_FOLDERS:
        shutil.rmtree(_RUN_FOLDERS.pop(), ignore_errors=True)


atexit.register(remove_run_folders)


# ---- locks (portable: a file created with O_CREAT | O_EXCL, removed in finally) ----

OUT_LOCK = ".ma-build.lock"  # one per --out folder: one build writes there at a time


@contextlib.contextmanager
def exclusive_lock(path: Path, busy: str) -> Iterator[Path]:
    """Hold ``path`` as a lock file for the ``with`` block; ``busy`` explains a refusal."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        raise BuildError(f"{busy} (lock file {path})") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}) + "\n")
        yield path
    finally:
        path.unlink(missing_ok=True)


def out_lock(out: Path) -> contextlib.AbstractContextManager[Path]:
    """Only one ma-build writes into ``out`` at a time."""
    lock = out / OUT_LOCK
    return exclusive_lock(
        lock,
        f"another ma-build is writing into {out}. If no build is running there (one crashed),"
        " remove the lock file and run again",
    )


@contextlib.contextmanager
def run_folders_removed() -> Iterator[None]:
    """Remove this run's per-run folders when the block ends, however it ends."""
    try:
        yield
    finally:
        remove_run_folders()


def _rmtree_collecting(folder: Path) -> list[tuple[Path, str]]:
    """Remove ``folder``, going on past entries that cannot be removed; return those errors."""
    errors: list[tuple[Path, str]] = []

    def record(_func: Any, path: str, exc: BaseException) -> None:
        if isinstance(exc, OSError) and exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
            return  # a parent left non-empty by a failure below: not a failure of its own
        errors.append((Path(path), str(exc)))

    try:
        shutil.rmtree(folder, onexc=record)
    except OSError as exc:
        errors.append((folder, str(exc)))
    return errors


def remove_stale_staging(out: Path) -> tuple[list[Path], list[tuple[Path, str]]]:
    """Remove staging folders of earlier, killed builds into ``out``.

    Call only while holding ``out_lock(out)``: the lock proves no other build is publishing
    there, so every ``.staging-*`` folder (and the fixed ``.staging`` older versions used) is
    a leftover. Symlinks are never followed or removed. Returns what was removed and, apart,
    what could not be (with the error).
    """
    removed: list[Path] = []
    failed: list[tuple[Path, str]] = []
    for folder in sorted(out.glob(".staging*")):
        if folder.is_symlink() or not folder.is_dir():
            continue
        if folder.name == ".staging" or folder.name.startswith(".staging-"):
            errors = _rmtree_collecting(folder)
            if not errors and folder.exists():  # the folder itself stayed (e.g. a pending delete)
                errors = [(folder, "the folder still exists after removal")]
            if errors:  # one line per folder, naming the first entry that stayed
                first, why = errors[0]
                more = f" (and {len(errors) - 1} more)" if len(errors) > 1 else ""
                failed.append((folder, f"{first}: {why}{more}"))
            else:
                removed.append(folder)
    return removed, failed


def extract_source(archive: Path, dest: Path, sha256: str) -> Path:
    """Extract the pinned source tar into a fresh tree using tarfile's data filter."""
    verify_file(archive, sha256)
    tree = run_folder(dest)
    with tarfile.open(archive) as source:
        source.extractall(tree, filter="data")
    return tree


def extract(archive: Path, dest: Path, sha256: str, parts: Sequence[tuple[Path, str]] = ()) -> Path:
    """Re-check a server archive and extract it into a fresh per-run folder next to ``dest``.

    Nothing extracted earlier is trusted or reused: the tree that runs always comes from an
    archive whose SHA-256 was checked just now. Each call gets its own folder (``run_folder``),
    so commands sharing one cache never delete or overwrite a tree another is running from.

    ``parts`` are a server's other archives (the CUDA runtime) as (path, SHA-256), in their
    listed order. All are re-checked before anything is unpacked, then unpacked after the server
    archive into the same tree, as the manifest contract says. A part never replaces a file: a
    path in two archives must hold identical bytes there, or nothing is unpacked.
    """
    archives = [(archive, sha256), *parts]
    for path, sha in archives:
        verify_file(path, sha)
    check_safe_members([path for path, _ in archives])
    check_no_replaced_files([path for path, _ in archives])
    tree = run_folder(dest)
    for path, _ in archives:
        if path.name.endswith(".zip"):
            _unzip(path, tree)
        else:
            with tarfile.open(path) as t:
                t.extractall(tree, filter="data")
    return tree


def _unzip(archive: Path, tree: Path) -> None:
    """Write each (already validated) member at its exact name, never through
    ``ZipFile.extractall``, which rewrites names on Windows."""
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            names = _path(info.filename).split("/")
            if names == [""]:
                continue
            target = tree.joinpath(*names)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)


def _path(name: str) -> str:
    """A validated member's path: its name, without the trailing ``/`` of a zip folder."""
    return name[:-1] if name.endswith("/") else name


_ARCHIVE_EXPANSION = 20
_ARCHIVE_MEMBER_BYTES = 8 * 1024**3
_ARCHIVE_ENTRY_COUNT = 100_000
_TAR_METADATA_BYTES = 64 * 1024
_TAR_TRAILING_BYTES = 64 * 1024


class _ArchiveBudget:
    def __init__(self, archives: Sequence[Path]) -> None:
        self.remaining_bytes = _ARCHIVE_EXPANSION * sum(a.stat().st_size for a in archives)
        self.remaining_entries = _ARCHIVE_ENTRY_COUNT

    def count(self, archive: Path, name: str) -> None:
        if not self.remaining_entries:
            raise BuildError(
                f"{archive.name}: member {name!r} exceeds the archive set member limit"
            )
        self.remaining_entries -= 1

    def reserve(self, archive: Path, name: str, size: int) -> None:
        if not 0 <= size <= min(_ARCHIVE_MEMBER_BYTES, self.remaining_bytes):
            raise BuildError(f"{archive.name}: member {name!r} exceeds the unpacked size limit")
        self.remaining_bytes -= size


def _members(archive: Path, budget: _ArchiveBudget) -> list[tuple[str, str, str, str, str]]:
    """Every member as (name, kind, link target, written name, written link target).

    Name and target are as stored in the archive, before the archive library rewrites them;
    the written ones are what that library will use when unpacking. Kind is file, dir, symlink,
    hardlink or other.
    """
    if archive.name.endswith(".zip"):
        return _zip_members(archive, budget)
    return _tar_members(archive, budget)


def _zip_members(archive: Path, budget: _ArchiveBudget) -> list[tuple[str, str, str, str, str]]:
    """Zip names as stored in the central directory (``orig_filename``): ``zipfile`` cuts a name
    at a NUL, turns a backslash into ``/`` on Windows and may take the name from a Unicode Path
    extra field, so ``filename`` can differ."""
    try:
        with zipfile.ZipFile(archive) as z:
            infos = z.infolist()
    except UnicodeDecodeError:
        index, raw = _zip_bad_utf8_name(archive)
        raise BuildError(
            f"{archive.name}: member {index} (counting from 0) has a name flagged UTF-8 that is"
            f" not valid UTF-8 ({raw!r}); nothing was unpacked"
        ) from None
    except zipfile.BadZipFile as exc:
        raise BuildError(
            f"{archive.name}: not a readable zip ({exc}); nothing was unpacked"
        ) from exc
    out = []
    for i in infos:
        budget.count(archive, i.orig_filename)
        budget.reserve(archive, i.orig_filename, i.file_size)
        kind = "dir" if i.is_dir() else "symlink" if stat.S_ISLNK(i.external_attr >> 16) else "file"
        if kind == "dir" and i.file_size:
            raise BuildError(
                f"{archive.name}: member {i.orig_filename!r} is a zip folder with a payload"
            )
        out.append((i.orig_filename, kind, "", i.filename, ""))
    return out


def _zip_bad_utf8_name(archive: Path) -> tuple[int, bytes]:
    """The index and raw bytes of the first central directory name flagged UTF-8 (general
    purpose bit 11) that does not decode as UTF-8."""
    with archive.open("rb") as fp:
        end = zipfile._EndRecData(fp)  # the same lookup zipfile does, zip64 included
        size, offset = end[zipfile._ECD_SIZE], end[zipfile._ECD_OFFSET]
        concat = end[zipfile._ECD_LOCATION] - size - offset
        if end[zipfile._ECD_SIGNATURE] == zipfile.stringEndArchive64:
            concat -= zipfile.sizeEndCentDir64 + zipfile.sizeEndCentDir64Locator
        fp.seek(offset + concat)
        data = fp.read(size)
    pos = index = 0
    while pos + zipfile.sizeCentralDir <= len(data):
        cd = struct.unpack(zipfile.structCentralDir, data[pos : pos + zipfile.sizeCentralDir])
        start = pos + zipfile.sizeCentralDir
        raw = data[start : start + cd[zipfile._CD_FILENAME_LENGTH]]
        if cd[zipfile._CD_FLAG_BITS] & 0x800:
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                return index, raw
        pos = start + sum(
            cd[f]
            for f in (
                zipfile._CD_FILENAME_LENGTH,
                zipfile._CD_EXTRA_FIELD_LENGTH,
                zipfile._CD_COMMENT_LENGTH,
            )
        )
        index += 1
    raise BuildError(f"{archive.name}: a member name is not valid UTF-8; nothing was unpacked")


class _ReadLog:
    """A read-only stream that keeps every read by position, so the header blocks ``tarfile``
    parsed can be read again as stored. ``tarfile`` seeks over member data without reading it,
    so only headers, GNU long names and pax records are kept."""

    def __init__(self, raw: Any, archive: Path, budget: _ArchiveBudget) -> None:
        self._raw = raw
        self._archive = archive
        self._budget = budget
        self._reads: dict[int, bytes] = {}
        self._metadata = False

    def read(self, size: int = -1) -> bytes:
        pos = self._raw.tell()
        data = self._raw.read(size)
        self._reads[pos] = data
        if self._metadata:
            # tarfile reads the padded metadata payload before asking for the next header.
            self._metadata = False
        elif size == tarfile.BLOCKSIZE and data:
            self._check_header(data, pos)
        return data

    def _check_header(self, data: bytes, pos: int) -> None:
        if data == bytes(tarfile.BLOCKSIZE):
            if len(self._raw.read(_TAR_TRAILING_BYTES + 1)) > _TAR_TRAILING_BYTES:
                raise BuildError(f"{self._archive.name}: excessive trailing tar padding")
            return
        where = f"header at byte {pos}"
        self._budget.count(self._archive, where)
        if len(data) != tarfile.BLOCKSIZE:
            raise BuildError(f"{self._archive.name}: truncated tar {where}")
        try:
            size = tarfile.nti(data[124:136])
            checksums = tarfile.calc_chksums(data)
            if size < 0 or tarfile.nti(data[148:156]) not in checksums:
                raise ValueError("invalid size or checksum")
        except (tarfile.HeaderError, ValueError) as exc:
            raise BuildError(f"{self._archive.name}: unreadable tar {where}") from exc
        stored_type = data[156:157]
        if stored_type in _TAR_EXTENSIONS:
            if size > _TAR_METADATA_BYTES:
                raise BuildError(f"{self._archive.name}: oversized tar extension record at {where}")
            self._budget.reserve(self._archive, where, size)
            self._metadata = size > 0
        elif stored_type not in _TAR_MEMBER_KINDS:
            name, _ = _stored_text(data[:100])
            raise BuildError(f"{self._archive.name}: member {name!r} is a special tar member")
        elif _TAR_MEMBER_KINDS[stored_type] != "file" and size:
            name, _ = _stored_text(data[:100])
            raise BuildError(
                f"{self._archive.name}: member {name!r} is a non-regular tar member with a payload"
            )

    def seek(self, pos: int, whence: int = 0) -> int:
        return self._raw.seek(pos, whence)

    def tell(self) -> int:
        return self._raw.tell()

    def span(self, start: int, end: int) -> bytes:
        out = bytearray()
        while start + len(out) < end:
            block = self._reads.get(start + len(out))
            if not block:
                raise BuildError(f"{self._archive.name}: truncated tar metadata")
            out += block
        return bytes(out[: end - start])

    def discard_reads(self) -> None:
        self._reads.clear()


def _decompressed(archive: Path) -> Any:
    with archive.open("rb") as fh:
        head = fh.read(6)
    if head.startswith(b"\x1f\x8b"):
        return gzip.open(archive, "rb")
    if head.startswith(b"BZh"):
        return bz2.open(archive, "rb")
    if head.startswith(b"\xfd7zXZ\x00"):
        return lzma.open(archive, "rb")
    return archive.open("rb")


_TAR_EXTENSIONS = (
    tarfile.GNUTYPE_LONGNAME,
    tarfile.GNUTYPE_LONGLINK,
    tarfile.XHDTYPE,
    tarfile.XGLTYPE,
    tarfile.SOLARIS_XHDTYPE,
)
_TAR_MEMBER_KINDS = {
    tarfile.REGTYPE: "file",
    tarfile.AREGTYPE: "file",
    tarfile.DIRTYPE: "dir",
    tarfile.SYMTYPE: "symlink",
    tarfile.LNKTYPE: "hardlink",
}


def _stored_text(raw: bytes) -> tuple[str, bool]:
    """A NUL-terminated stored field or GNU long name as text, and whether a NUL sits inside it
    (any byte other than NUL after the first NUL)."""
    text = raw.rstrip(b"\0")
    return text.decode("utf-8", "backslashreplace"), b"\0" in text


def _tar_members(archive: Path, budget: _ArchiveBudget) -> list[tuple[str, str, str, str, str]]:
    """Tar names as stored: the pax ``path`` record, else a GNU long name, else the ustar
    ``prefix``/``name`` fields (and likewise ``linkpath``, long link, ``linkname``). ``tarfile``
    cuts these at a NUL and drops trailing slashes, so its names can differ."""
    with _decompressed(archive) as raw:
        log = _ReadLog(raw, archive, budget)
        out = []
        try:
            with tarfile.open(fileobj=log, mode="r:", encoding="utf-8", errors="strict") as t:
                for m in t:
                    budget.reserve(archive, m.name, m.size)
                    out.append(_stored_tar_member(archive, m, log.span(m.offset, m.offset_data)))
                    log.discard_reads()
        except UnicodeDecodeError as exc:
            near = exc.object[max(0, exc.start - 40) : exc.end + 40]
            raise BuildError(
                f"{archive.name}: a member name is not UTF-8 (near {near!r}); nothing was unpacked"
            ) from None
        except (tarfile.TarError, EOFError, RecursionError) as exc:
            raise BuildError(
                f"{archive.name}: not a readable tar ({exc}); nothing was unpacked"
            ) from exc
        return out


def _stored_tar_member(
    archive: Path, m: tarfile.TarInfo, blocks: bytes
) -> tuple[str, str, str, str, str]:
    long_name = long_link = None
    pos = 0
    while blocks[pos + 156 : pos + 157] in _TAR_EXTENSIONS:
        size = tarfile.nti(blocks[pos + 124 : pos + 136])
        body = blocks[pos + 512 : pos + 512 + size]
        if blocks[pos + 156 : pos + 157] == tarfile.GNUTYPE_LONGNAME:
            long_name = body
        elif blocks[pos + 156 : pos + 157] == tarfile.GNUTYPE_LONGLINK:
            long_link = body
        pos += 512 + -(-size // 512) * 512
    header = blocks[pos : pos + 512]
    stored_type = header[156:157]
    if "path" in m.pax_headers:
        name, nul = m.pax_headers["path"], "\0" in m.pax_headers["path"]
    elif long_name is not None:
        name, nul = _stored_text(long_name)
    else:
        name, nul = _stored_text(header[0:100])
        prefix, nul_prefix = _stored_text(header[345:500])
        nul = nul or nul_prefix
        if prefix and stored_type not in tarfile.GNU_TYPES:
            name = f"{prefix}/{name}"
    if "linkpath" in m.pax_headers:
        target, nul_target = m.pax_headers["linkpath"], "\0" in m.pax_headers["linkpath"]
    elif long_link is not None:
        target, nul_target = _stored_text(long_link)
    else:
        target, nul_target = _stored_text(header[157:257])
    if nul or nul_target:
        raise BuildError(
            f"{archive.name}: member {name!r} has a NUL in its stored"
            f" {'name' if nul else 'link target'}; nothing was unpacked"
        )
    if name.endswith("/") and stored_type != tarfile.DIRTYPE:
        raise BuildError(
            f"{archive.name}: member {name!r} ends with '/' but is not a folder"
            f" (type {stored_type!r}); nothing was unpacked"
        )
    if any(key.startswith("GNU.sparse.") or key == "SCHILY.realsize" for key in m.pax_headers):
        raise BuildError(f"{archive.name}: member {name!r} is a sparse tar member")
    kind = _TAR_MEMBER_KINDS[stored_type]
    if kind != "file" and m.size:
        raise BuildError(
            f"{archive.name}: member {name!r} is a non-regular tar member with a payload"
        )
    return name, kind, target, m.name, m.linkname


def check_safe_members(archives: Sequence[Path]) -> None:
    """Refuse, before anything is unpacked, any member that could land outside the unpack folder,
    write through a link, or get another name on Windows, macOS or Linux.

    Names: tar names must be UTF-8; every path component (a zip folder's trailing ``/`` aside)
    must pass ``component_problem``, and no two paths or folder prefixes in the set may differ
    only by ASCII case. Kinds: special files and zip symlinks. A path that is a folder in one
    member and a file or link in another, or that passes through a file or link member of any
    archive in the set. Links, compared as exact text: a symlink's target is one allowed
    component naming a regular file of its folder in the same archive, or a symlink that
    resolves so, without a cycle; a hardlink's target names a regular file listed earlier in
    the same folder and archive.
    """

    def refuse(archive: Path, name: str, why: str) -> None:
        raise BuildError(f"{archive.name}: member {name!r} {why}; nothing was unpacked")

    def target_ok(target: str) -> bool:
        return all(component_problem(c) is None for c in target.split("/"))

    leaves: dict[str, tuple[Path, str, str]] = {}  # files and links, by path
    folders: dict[str, tuple[Path, str]] = {}
    spellings: dict[str, tuple[str, Path, str]] = {}
    budget = _ArchiveBudget(archives)
    listed = [(a, _members(a, budget)) for a in archives]
    for archive, members in listed:
        for name, kind, target, written, written_target in members:
            components = (name[:-1] if kind == "dir" and name.endswith("/") else name).split("/")
            for component in components:
                problem = component_problem(component)
                if problem:
                    refuse(archive, name, problem)
            if _path(written) != _path(name) or written_target != target:
                refuse(
                    archive,
                    name,
                    f"(link target {target!r}) is stored differently from what would be written:"
                    f" {written!r} (link target {written_target!r})",
                )
            for i in range(1, len(components) + 1):
                prefix = "/".join(components[:i])
                other = spellings.setdefault(prefix.lower(), (prefix, archive, name))
                if other[0] != prefix:
                    refuse(
                        archive, name, f"differs only by case from {other[2]!r} of {other[1].name}"
                    )
            if kind == "other":
                refuse(archive, name, "is not a file, folder or link")
            if kind == "symlink" and archive.name.endswith(".zip"):
                refuse(archive, name, "is a zip symlink")
        kinds: dict[str, tuple[str, str]] = {}
        for name, kind, target, _, _ in members:
            kinds.setdefault(_path(name), (kind, target))
        files_so_far: set[str] = set()
        for name, kind, target, _, _ in members:
            path = _path(name)
            folder = path.rsplit("/", 1)[0] if "/" in path else ""
            if kind == "file":
                files_so_far.add(path)
            if kind == "hardlink":
                target_folder = target.rsplit("/", 1)[0] if "/" in target else ""
                if not target_ok(target) or target not in files_so_far or target_folder != folder:
                    refuse(archive, name, f"links to {target!r}, not an earlier sibling file")
            if kind == "symlink":
                seen = {path}
                step = target
                while True:  # a chain of sibling symlinks must end at a regular file
                    sibling = f"{folder}/{step}" if folder else step
                    hit = kinds.get(sibling)
                    if (
                        "/" in step
                        or not target_ok(step)
                        or hit is None
                        or hit[0] not in ("file", "symlink")
                        or sibling in seen
                    ):
                        refuse(archive, name, f"links to {target!r}, not a sibling file")
                    if hit[0] == "file":
                        break
                    seen.add(sibling)
                    step = hit[1]
            if kind == "dir":
                folders.setdefault(path, (archive, name))
            else:
                leaves.setdefault(path, (archive, name, kind))
        dupes: dict[str, str] = {}
        for name, kind, *_ in members:
            path = _path(name)
            if path in dupes and "link" in (dupes[path] + kind):
                refuse(archive, name, "is listed twice, once as a link")
            dupes[path] = kind
    for path, (archive, name) in folders.items():
        if path in leaves:
            other = leaves[path]
            refuse(
                archive, name, f"is a folder, but {other[1]!r} of {other[0].name} is a {other[2]}"
            )
    for archive, members in listed:
        for name, *_ in members:
            components = _path(name).split("/")
            for i in range(1, len(components)):
                via = leaves.get("/".join(components[:i]))
                if via is not None:
                    refuse(
                        archive,
                        name,
                        f"uses the {via[2]} {via[1]!r} of {via[0].name} as a folder",
                    )


def _member_names(archive: Path) -> list[str]:
    """The files and links an archive unpacks (folders hold no bytes that could differ)."""
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            return [i.filename for i in z.infolist() if not i.is_dir()]
    with tarfile.open(archive) as t:
        return [m.name for m in t.getmembers() if not m.isdir()]


def _member_digest(archive: Path, name: str) -> str:
    """SHA-256 of one member's bytes (a link: of its target), read in chunks."""
    digest = hashlib.sha256()
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z, z.open(name) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    with tarfile.open(archive) as t:
        member = t.getmember(name)
        if not member.isfile():
            return f"{member.type!r} -> {member.linkname}"
        fh = t.extractfile(member)
        assert fh is not None
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def part_folders(tree: Path, parts: Sequence[Path]) -> list[Path]:
    """Each part's unpacked top folders in ``tree``, parts in their listed order.

    A member under a folder contributes that top folder; a member at the archive's root (a flat
    part, as on Windows) contributes ``tree`` itself.
    """
    folders: list[Path] = []
    for part in parts:
        for name in _member_names(part):
            names = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
            folder = tree / names[0] if len(names) > 1 else tree
            if folder not in folders:
                folders.append(folder)
    return folders


def check_no_replaced_files(archives: Sequence[Path]) -> None:
    """Refuse when a later archive would replace a file of an earlier one with other bytes.

    The same path in two archives is fine when the bytes are identical (either copy will do).
    """
    seen: dict[str, tuple[Path, str]] = {}
    for archive in archives:
        for name in _member_names(archive):
            key = _path(name)
            if key not in seen:
                seen[key] = (archive, name)
                continue
            first, first_name = seen[key]
            if first == archive:
                continue  # one archive's own layout is upstream's, not a replacement
            if _member_digest(first, first_name) != _member_digest(archive, name):
                raise BuildError(
                    f"{name!r} is in both {first.name} and {archive.name} with different bytes;"
                    " a part never replaces a file from the server archive or an earlier part,"
                    " so nothing was unpacked"
                )


def check_source_commit(archive: Path, commit: str) -> None:
    """Fail unless the archive's pax header names ``commit`` (GitHub writes it as ``comment``)."""
    with tarfile.open(archive) as t:
        t.next()
        found = t.pax_headers.get("comment")
    if found != commit:
        raise BuildError(f"{archive.name} is commit {found!r}, pins say {commit!r}")


_LOCK_TAG = re.compile(r"^# llama\.cpp tag: (\S+)$", re.MULTILINE)
_LOCK_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\S*)")


def check_converter_lock(lock: Path, tag: str) -> None:
    """Fail unless ``lock`` was compiled for ``tag`` and pins every package exactly, with hashes."""
    text = lock.read_text(encoding="utf-8")
    m = _LOCK_TAG.search(text)
    if not m or m.group(1) != tag:
        raise BuildError(f"{lock.name} was compiled for tag {m and m.group(1)!r}, pins say {tag!r}")
    # One requirement per logical line; a trailing backslash continues it onto its hashes.
    for logical in text.replace("\\\n", " ").splitlines():
        line = logical.strip()
        if not line or line.startswith(("#", "--")):
            continue
        req = _LOCK_REQUIREMENT.match(line)
        if not req or not req.group(2).startswith("=="):
            raise BuildError(f"{lock.name}: {line.split()[0]} is not pinned with ==")
        if "--hash=sha256:" not in line:
            raise BuildError(f"{lock.name}: {req.group(1)} has no hash")


def _gguf_py_version(source: Path) -> str:
    data = tomllib.loads((source / "gguf-py" / "pyproject.toml").read_text(encoding="utf-8"))
    project = data.get("project") or data.get("tool", {}).get("poetry", {})
    return str(project["version"])


class Toolchain(Protocol):
    """The steps that turn a checkpoint into checked GGUF files."""

    commands: list[str]

    def describe(self) -> dict[str, Any]: ...
    def convert(self, checkpoint: Path, f16: Path) -> None: ...
    def quantize(self, f16: Path, q8: Path) -> None: ...
    def metadata(self, gguf: Path) -> dict[str, Any]: ...


@dataclass
class LlamaCppToolchain:
    """The pinned converter (run in ``python``) and the pinned ``llama-quantize``."""

    runner: Runner
    python: list[str]
    source: Path
    quantize_bin: Path
    server_bin: Path

    @property
    def commands(self) -> list[str]:
        return self.runner.commands

    def describe(self) -> dict[str, Any]:
        versions = self.runner.run([*self.python, "-I", "-c", _CONVERTER_VERSIONS], capture=True)
        server_version = self.runner.run(
            [str(self.server_bin), "--version"], capture=True, include_stderr=True
        )
        return {
            "converter_env": json.loads(versions),
            "llama_server_version": server_version.strip(),
        }

    def convert(self, checkpoint: Path, f16: Path) -> None:
        script = str(self.source / "convert_hf_to_gguf.py")
        self.runner.run(
            [*self.python, script, str(checkpoint), "--outtype", "f16", "--outfile", str(f16)]
        )

    def quantize(self, f16: Path, q8: Path) -> None:
        self.runner.run([str(self.quantize_bin), str(f16), str(q8), "Q8_0"])

    def metadata(self, gguf: Path) -> dict[str, Any]:
        gguf_py = str(self.source / "gguf-py")
        out = self.runner.run(
            [*self.python, "-I", "-c", _READ_METADATA, gguf_py, str(gguf)], capture=True
        )
        meta = json.loads(out)
        if isinstance(meta.get("_gguf_module"), str):
            meta["_gguf_module"] = self.runner.display(meta["_gguf_module"])
        return meta


def produce(
    cfg: BuildConfig,
    toolchain: Toolchain,
    *,
    llama_cpp_tag: str,
    gguf_version: str,
    extra: dict[str, Any],
) -> list[FileEntry]:
    """Convert, quantize, check and measure in a staging folder, then publish to ``cfg.out``.

    Nothing reaches ``cfg.out`` until every step has passed, so a failed run leaves the previous
    build (files and the manifest describing them) exactly as it was. Publishing removes the old
    manifest first and writes the new one last, so no manifest ever describes other bytes.
    """
    cfg.out.mkdir(parents=True, exist_ok=True)
    # A staging folder of this run's own; the records name it by its stable path.
    stage = run_folder(cfg.out / ".staging")

    def stable(commands: list[str]) -> list[str]:
        return [c.replace(str(stage), str(cfg.out / ".staging")) for c in commands]

    try:
        f16, q8 = stage / cfg.f16_path.name, stage / cfg.q8_path.name
        description = toolchain.describe()
        toolchain.convert(cfg.checkpoint, f16)
        toolchain.quantize(f16, q8)
        metadata: dict[str, Any] = {}
        for quant, path in (("F16", f16), ("Q8_0", q8)):
            meta = toolchain.metadata(path)
            check_gguf_metadata(meta)
            metadata[quant] = meta
        files = [measure(f16, quant="F16"), measure(q8, quant="Q8_0")]
        write_partial_manifest(
            stage / cfg.manifest_path.name,
            model_id=cfg.model_id,
            llama_cpp_tag=llama_cpp_tag,
            gguf_version=gguf_version,
            files=files,
            extra={
                **extra,
                **description,
                "gguf_metadata": metadata,
                "commands": stable(toolchain.commands),
            },
        )
        (stage / cfg.log_path.name).write_text(
            "\n".join(stable(toolchain.commands)) + "\n", encoding="utf-8"
        )

        cfg.manifest_path.unlink(missing_ok=True)
        cfg.log_path.unlink(missing_ok=True)
        for target in (cfg.f16_path, cfg.q8_path, cfg.log_path, cfg.manifest_path):
            (stage / target.name).replace(target)
        return files
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def build(cfg: BuildConfig) -> dict[str, Any]:
    """Build both files under an exclusive lock on ``cfg.out``; this run's folders go at the end."""
    with run_folders_removed(), out_lock(cfg.out):
        removed, failed = remove_stale_staging(cfg.out)  # safe: the out lock is held
        for stale in removed:
            print(f"removed {stale} (left by an earlier, killed build)", flush=True)
        for stale, error in failed:
            print(f"ma-build: warning: could not remove {stale}: {error}", file=sys.stderr)
        pins = load_pins(cfg.pins)
        lc = pins.llama_cpp
        os_name, arch = host_platform()
        asset = pins.server_for(os_name, arch)
        runner = Runner()
        tag_cache = cfg.cache / lc.tag

        # Converter and gguf package: the tag's source archive.
        src_archive = fetch(
            runner, lc.source_url, tag_cache / f"llama.cpp-{lc.tag}-src.tar.gz", lc.source_sha256
        )
        check_source_commit(src_archive, lc.commit)
        src_root = extract_source(src_archive, tag_cache / "src", lc.source_sha256)
        runner.alias(src_root, tag_cache / "src")  # records show the stable location
        source = find_one(src_root, "convert_hf_to_gguf.py").parent
        gguf_version = _gguf_py_version(source)
        if gguf_version != lc.gguf_version:
            raise BuildError(f"gguf-py at {lc.tag} is {gguf_version}, pins say {lc.gguf_version}")

        # llama-quantize (and llama-server): the tag's release asset for this machine.
        bin_archive = fetch(
            runner,
            f"{lc.release_url}/{asset.asset}",
            tag_cache / asset.asset,
            asset.sha256,
            asset.size,
        )
        exe = ".exe" if os_name == "windows" else ""
        bin_dest = tag_cache / f"bin-{os_name}-{arch}-{asset.variant}"
        bin_root = extract(bin_archive, bin_dest, asset.sha256)
        runner.alias(bin_root, bin_dest)

        # Converter environment: exactly the committed, hashed lock, in a fresh venv.
        lock = PROJECT_DIR / CONVERTER_LOCK
        check_converter_lock(lock, lc.tag)
        # A venv of this run's own (concurrent builds never clear each other's), recorded as
        # <cache>/<tag>/converter-venv.
        venv = run_folder(tag_cache / "converter-venv") / "venv"
        runner.alias(venv, tag_cache / "converter-venv")
        runner.run(["uv", "venv", "--clear", "--python", CONVERTER_PYTHON, str(venv)])
        venv_python = venv / ("Scripts/python.exe" if os_name == "windows" else "bin/python")
        runner.run(
            ["uv", "pip", "sync", "--require-hashes", "--python", str(venv_python), str(lock)]
        )
        python = [str(venv_python)]
        toolchain = LlamaCppToolchain(
            runner=runner,
            python=python,
            source=source,
            quantize_bin=find_one(bin_root, f"llama-quantize{exe}"),
            server_bin=find_one(bin_root, f"llama-server{exe}"),
        )
        extra = {
            "checkpoint": {
                "name": cfg.checkpoint.name,
                "model_safetensors_sha256": sha256_file(cfg.checkpoint / "model.safetensors"),
            },
            "llama_cpp": {
                "tag": lc.tag,
                "commit": lc.commit,
                "source_sha256": lc.source_sha256,
                "tools_asset": asdict(asset),
            },
        }
        files = produce(
            cfg, toolchain, llama_cpp_tag=lc.tag, gguf_version=gguf_version, extra=extra
        )
        return {"files": [asdict(f) for f in files], "manifest": str(cfg.manifest_path)}


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        cfg = validate_args(ns)
        summary = build(cfg)
    except (ArtifactError, PinsError) as exc:
        print(f"build: error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
