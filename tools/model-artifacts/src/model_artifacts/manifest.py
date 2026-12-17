"""The manifest.json schema: model settings, file checksums and the fingerprint.

The manifest ships inside the extension zip and is the trust anchor for every checksum, so
both writing and loading validate it. Files are listed by name only; download locations are
resolved by consumers against a configurable base URL or a local folder.

Schema 2 lets one server build span several archives: a ``server`` entry lists the names of its
``server-part`` entries (a CUDA runtime, for example) in ``parts``. A client unpacks the server
archive first, then each part in the listed order, into one folder. A part never replaces a
file: a path in two of these archives must hold identical bytes in both, or the client refuses
the build and unpacks nothing. Whatever starts ``llama-server`` then makes the parts' libraries
findable, per OS: on Linux it prepends each part's unpacked top folder to ``LD_LIBRARY_PATH``
(the bundled runtime first, ahead of any system CUDA), because the server's libraries look
only beside themselves; on Windows the parts are flat archives whose DLLs land beside the
binary; macOS builds have no parts.

One strict rule for the ``parts`` key in the JSON: only a schema 2 ``server`` entry with at
least one part carries it, as a non-empty list of names. Every other entry, and every entry of a
schema 1 manifest, has no ``parts`` key at all (not an empty list, not null). In memory,
``FileEntry.parts`` is the list, empty when the key is absent.
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from model_artifacts.common import component_problem

SCHEMA_VERSION = 2  # what write_manifest writes
SUPPORTED_SCHEMA_VERSIONS = (1, 2)  # what load_manifest reads; schema 1 has no parts
FILE_KINDS = ("model", "server", "server-part")
PLATFORM = ("os", "arch", "variant")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ManifestError(ValueError):
    """The manifest is malformed or violates a validation rule."""


@dataclass(frozen=True)
class ModelInfo:
    id: str
    dimension: int
    pooling: str
    normalize: bool
    context_length: int


@dataclass(frozen=True)
class FileEntry:
    name: str
    # "model" (a GGUF file), "server" (a pinned llama-server binary archive) or "server-part"
    # (another archive a server build needs, unpacked into the same folder as the server)
    kind: str
    format: str
    quant: str | None
    size: int
    sha256: str  # lowercase hex, as hashlib's hexdigest() prints it
    os: str | None = None
    arch: str | None = None
    variant: str | None = None  # server builds: "cpu" (portable) or a GPU build like "cuda-12.8"
    # A server's server-part names in unpacking order, after the server archive. Empty when
    # none, and always empty on other kinds; the JSON then has no "parts" key.
    parts: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Fingerprint:
    probes: list[str]
    vectors: list[list[float]]
    threshold: float


@dataclass(frozen=True)
class CheckpointArchive:
    name: str
    format: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Manifest:
    schema_version: int
    model: ModelInfo
    llama_cpp_tag: str
    gguf_version: str
    files: list[FileEntry]
    fingerprint: Fingerprint
    default_model_file: str
    hf_checkpoint: CheckpointArchive | None = None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _is_finite(value: Any) -> bool:
    try:
        return _is_number(value) and math.isfinite(value)
    except OverflowError:  # an integer too large for a float
        return False


def _check_str(value: Any, what: str, *, optional: bool = False) -> None:
    """A non-empty string (or None when ``optional``)."""
    if optional and value is None:
        return
    if not isinstance(value, str) or not value:
        kind = "a non-empty string or null" if optional else "a non-empty string"
        raise ManifestError(f"{what} must be {kind}, got {value!r}")


def validate_file(f: FileEntry) -> None:
    """Raise ManifestError when one file entry breaks a rule consumers rely on."""
    _check_str(f.name, "file entry name")
    if problem := component_problem(f.name):
        raise ManifestError(f"file entry name {f.name!r} {problem}")
    for attr in ("kind", "format"):
        _check_str(getattr(f, attr), f"file {f.name!r} {attr}")
    for attr in ("quant", "os", "arch", "variant"):
        _check_str(getattr(f, attr), f"file {f.name!r} {attr}", optional=True)
    if f.kind not in FILE_KINDS:
        raise ManifestError(f"file {f.name!r} has unknown kind {f.kind!r}")
    if not _is_int(f.size) or f.size <= 0:
        raise ManifestError(f"file {f.name!r} size must be above 0, got {f.size!r}")
    if not isinstance(f.sha256, str) or not _SHA256.fullmatch(f.sha256):
        raise ManifestError(
            f"file {f.name!r} sha256 must be 64 lowercase hex characters, got {f.sha256!r}"
        )
    if f.kind == "model" and not f.quant:
        raise ManifestError(f"model file {f.name!r} needs a quant")
    if f.kind == "model":
        for attr in ("os", "arch", "variant"):
            if getattr(f, attr) is not None:
                raise ManifestError(
                    f"model file {f.name!r} runs on every platform; {attr} must be null"
                )
    if f.kind in ("server", "server-part"):
        if f.quant is not None:
            raise ManifestError(f"{f.kind} file {f.name!r} has no quant; quant must be null")
        for attr in PLATFORM:
            if not getattr(f, attr):
                raise ManifestError(f"{f.kind} file {f.name!r} needs {attr}")
    if not isinstance(f.parts, list) or not all(isinstance(p, str) and p for p in f.parts):
        raise ManifestError(f"file {f.name!r} parts must be a list of file names, got {f.parts!r}")
    if f.kind != "server" and f.parts:
        raise ManifestError(f"only a server lists parts; {f.kind} file {f.name!r} lists some")


def _validate_parts(files: list[FileEntry]) -> None:
    """Every server-part is listed by exactly one server and shares its platform."""
    by_name = {f.name: f for f in files}
    owner: dict[str, FileEntry] = {}
    for server in (f for f in files if f.kind == "server"):
        for name in server.parts:
            if name in owner:
                where = "twice by" if owner[name] is server else "by more than one server, also"
                raise ManifestError(f"part {name!r} is listed {where} {server.name!r}")
            owner[name] = server
            part = by_name.get(name)
            if part is None or part.kind != "server-part":
                raise ManifestError(
                    f"server {server.name!r} lists part {name!r}, which is not a listed"
                    " server-part file"
                )
    for part in (f for f in files if f.kind == "server-part"):
        server = owner.get(part.name)
        if server is None:
            raise ManifestError(f"no server lists the server-part file {part.name!r}")
        for attr in PLATFORM:
            if getattr(part, attr) != getattr(server, attr):
                raise ManifestError(
                    f"part {part.name!r} has {attr} {getattr(part, attr)!r}, its server"
                    f" {server.name!r} has {getattr(server, attr)!r}; a part runs only with its"
                    " server"
                )


def _validate_checkpoint(m: Manifest, checkpoint: CheckpointArchive, names: set[str]) -> None:
    if m.schema_version != 2:
        raise ManifestError("hf_checkpoint requires schema_version 2")
    _check_str(checkpoint.name, "hf_checkpoint name")
    if problem := component_problem(checkpoint.name):
        raise ManifestError(f"hf_checkpoint name {checkpoint.name!r} {problem}")
    reserved = {"manifest.json", f"llama.cpp-{m.llama_cpp_tag}-LICENSE"}
    if checkpoint.name.casefold() in {name.casefold() for name in names | reserved}:
        raise ManifestError(f"hf_checkpoint name {checkpoint.name!r} collides with another file")
    if checkpoint.format != "tar.gz" or not checkpoint.name.endswith(".tar.gz"):
        raise ManifestError("hf_checkpoint must be a .tar.gz archive with format 'tar.gz'")
    if not _is_int(checkpoint.size) or checkpoint.size <= 0:
        raise ManifestError("hf_checkpoint size must be an integer above 0")
    if not isinstance(checkpoint.sha256, str) or not _SHA256.fullmatch(checkpoint.sha256):
        raise ManifestError("hf_checkpoint sha256 must be 64 lowercase hex characters")


def validate(m: Manifest) -> None:
    """Raise ManifestError when ``m`` breaks any rule consumers rely on."""
    # _is_int: True == 1 and 2.0 == 2 in Python, but a Java reader refuses both.
    if not _is_int(m.schema_version) or m.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ManifestError(
            f"unsupported schema_version {m.schema_version!r}; expected one of"
            f" {', '.join(map(str, SUPPORTED_SCHEMA_VERSIONS))}"
        )
    if m.schema_version == 1 and any(f.kind == "server-part" or f.parts for f in m.files):
        raise ManifestError("a schema_version 1 manifest has no server parts")
    _check_str(m.model.id, "model id")
    _check_str(m.model.pooling, "model pooling")
    if not isinstance(m.model.normalize, bool):
        raise ManifestError(f"model normalize must be true or false, got {m.model.normalize!r}")
    _check_str(m.llama_cpp_tag, "llama_cpp_tag")
    _check_str(m.gguf_version, "gguf_version")
    _check_str(m.default_model_file, "default_model_file")
    for key in ("dimension", "context_length"):
        value = getattr(m.model, key)
        if not _is_int(value) or value <= 0:
            raise ManifestError(f"model {key} must be an integer above 0, got {value!r}")

    seen: set[str] = set()
    platforms: set[tuple[str | None, ...]] = set()
    for f in m.files:
        validate_file(f)
        if f.name in seen:
            raise ManifestError(f"duplicate file name {f.name!r}")
        seen.add(f.name)
        if f.kind == "server":
            platform = (f.os, f.arch, f.variant)
            if platform in platforms:
                raise ManifestError(
                    f"two server files for {f.os}/{f.arch} ({f.variant}); a client could not"
                    " tell which to download"
                )
            platforms.add(platform)
    _validate_parts(m.files)
    if m.hf_checkpoint is not None:
        _validate_checkpoint(m, m.hf_checkpoint, seen)

    defaults = [f for f in m.files if f.kind == "model" and f.name == m.default_model_file]
    if len(defaults) != 1:
        raise ManifestError(
            f"default_model_file {m.default_model_file!r} must name exactly one listed model file"
        )

    fp = m.fingerprint
    if not fp.probes:
        raise ManifestError("fingerprint has no probes")
    for i, probe in enumerate(fp.probes):
        _check_str(probe, f"fingerprint probe {i}")
    if len(fp.vectors) != len(fp.probes):
        raise ManifestError(
            f"fingerprint has {len(fp.vectors)} vectors for {len(fp.probes)} probes"
        )
    for i, vec in enumerate(fp.vectors):
        if not isinstance(vec, list):
            raise ManifestError(f"fingerprint vector {i} must be a list of numbers")
        if not all(_is_finite(x) for x in vec):
            raise ManifestError(
                f"fingerprint vector {i} must hold only finite numbers (no NaN, infinity or null)"
            )
        if len(vec) != m.model.dimension:
            raise ManifestError(
                f"fingerprint vector {i} has length {len(vec)}, "
                f"model dimension is {m.model.dimension}"
            )
    if not _is_number(fp.threshold) or not 0.0 < fp.threshold <= 1.0:
        raise ManifestError(
            f"fingerprint threshold must be a number in (0, 1], got {fp.threshold!r}"
        )


def file_dict(f: FileEntry) -> dict[str, Any]:
    """One file entry as JSON: ``parts`` only when the entry has some (see the module doc)."""
    data = asdict(f)
    if not f.parts:
        del data["parts"]
    return data


def write_manifest(m: Manifest, path: str | os.PathLike[str]) -> None:
    """Validate ``m`` and write it as JSON. Nothing is written when validation fails.

    Only the current schema is written; schema 1 is read for compatibility only.
    """
    validate(m)
    if m.schema_version != SCHEMA_VERSION:
        raise ManifestError(
            f"writes only schema_version {SCHEMA_VERSION}, not {m.schema_version!r}"
        )
    # allow_nan=False: NaN and Infinity are not JSON, and a Java reader would refuse them.
    data = {**asdict(m), "files": [file_dict(f) for f in m.files]}
    if m.hf_checkpoint is None:
        del data["hf_checkpoint"]
    Path(path).write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", "utf-8")


def _require(data: dict[str, Any], key: str, where: str) -> Any:
    if not isinstance(data, dict):
        raise ManifestError(f"{where} must be a JSON object")
    if key not in data:
        raise ManifestError(f"{where} is missing {key!r}")
    return data[key]


def _list(value: Any, what: str) -> list[Any]:
    """A JSON array as given; never ``list(...)`` of a string, which would split it."""
    if not isinstance(value, list):
        raise ManifestError(f"{what} must be a list, got {type(value).__name__}")
    return list(value)


def _parts(f: dict[str, Any], schema_version: Any) -> list[Any]:
    """A file entry's parts under the strict rule: the key only on a schema 2 server, non-empty."""
    if "parts" not in f:
        return []
    name = f.get("name")
    if schema_version != 2:
        raise ManifestError(
            f"a schema_version {schema_version!r} manifest has no parts; file {name!r} carries"
            " a parts key"
        )
    if f.get("kind") != "server":
        raise ManifestError(
            f"only a server carries a parts key; {f.get('kind')} file {name!r} has one"
        )
    parts = f["parts"]
    if not isinstance(parts, list) or not parts:
        raise ManifestError(
            f"server file {name!r} parts must be a non-empty list of file names, got"
            f" {parts!r}; leave the key out when there are none"
        )
    return list(parts)


def _from_dict(data: Any) -> Manifest:
    schema_version = _require(data, "schema_version", "manifest")
    model = _require(data, "model", "manifest")
    fp = _require(data, "fingerprint", "manifest")
    files = _require(data, "files", "manifest")
    if not isinstance(files, list):
        raise ManifestError("manifest 'files' must be a list")
    checkpoint = None
    if "hf_checkpoint" in data:
        entry = data["hf_checkpoint"]
        fields = {
            key: _require(entry, key, "hf_checkpoint")
            for key in CheckpointArchive.__dataclass_fields__
        }
        if extra := entry.keys() - fields.keys():
            raise ManifestError(f"hf_checkpoint has unknown fields: {', '.join(sorted(extra))}")
        checkpoint = CheckpointArchive(**fields)
    try:
        return Manifest(
            schema_version=schema_version,
            model=ModelInfo(
                **{k: _require(model, k, "model") for k in ModelInfo.__dataclass_fields__}
            ),
            llama_cpp_tag=_require(data, "llama_cpp_tag", "manifest"),
            gguf_version=_require(data, "gguf_version", "manifest"),
            files=[
                FileEntry(
                    name=_require(f, "name", "file entry"),
                    kind=_require(f, "kind", "file entry"),
                    format=_require(f, "format", "file entry"),
                    quant=_require(f, "quant", "file entry"),
                    size=_require(f, "size", "file entry"),
                    sha256=_require(f, "sha256", "file entry"),
                    os=f.get("os"),
                    arch=f.get("arch"),
                    variant=f.get("variant"),
                    parts=_parts(f, schema_version),
                )
                for f in files
            ],
            fingerprint=Fingerprint(
                probes=_list(_require(fp, "probes", "fingerprint"), "fingerprint probes"),
                vectors=[
                    _list(v, f"fingerprint vector {i}")
                    for i, v in enumerate(
                        _list(_require(fp, "vectors", "fingerprint"), "fingerprint vectors")
                    )
                ],
                threshold=_require(fp, "threshold", "fingerprint"),
            ),
            default_model_file=_require(data, "default_model_file", "manifest"),
            hf_checkpoint=checkpoint,
        )
    except TypeError as exc:
        raise ManifestError(f"manifest has a value of the wrong type: {exc}") from exc


def load_manifest(path: str | os.PathLike[str]) -> Manifest:
    """Read and validate a manifest. Raises ManifestError on any problem."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    m = _from_dict(data)
    validate(m)
    return m
