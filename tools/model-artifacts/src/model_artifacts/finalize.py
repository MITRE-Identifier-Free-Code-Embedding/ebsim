"""Write the final ``manifest.json`` from the build, parity, fingerprint and benchmark outputs.

The manifest lists both GGUF files (from ``build-manifest.json``, their bytes re-hashed here),
the pinned ``llama-server`` release asset for every OS, architecture and variant in
``pins.toml`` (each followed by its parts, such as the CUDA runtime), the fingerprint (probes,
float32 reference vectors, threshold) and the default model file the benchmark chose. Each
input must describe exactly the built bytes: a parity, fingerprint or benchmark result measured
on other files is refused, and so is any failed check.
An optional checkpoint archive must match its pin and the build's recorded weights digest.
Nothing is written unless every check passes; ``load_manifest`` reads the result back.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import Any

from model_artifacts.build import (
    PROJECT_DIR,
    BuildError,
    Pins,
    PinsError,
    load_pins,
    verify_file,
)
from model_artifacts.common import (
    ArtifactError,
    check_out_dir,
    exit_on_terminate,
    model_entries,
    read_json,
)
from model_artifacts.default_rule import decide_default
from model_artifacts.fingerprint_ref import PROBES_PATH, THRESHOLD, load_probes
from model_artifacts.manifest import (
    SCHEMA_VERSION,
    CheckpointArchive,
    FileEntry,
    Fingerprint,
    Manifest,
    ManifestError,
    ModelInfo,
    load_manifest,
    validate,
    write_manifest,
)

ARCHIVE_FORMATS = (".tar.gz", ".zip")
MANIFEST_NAME = "manifest.json"


class FinalizeError(ArtifactError):
    """The inputs do not describe one consistent, passing build."""


def archive_format(name: str) -> str:
    for suffix in ARCHIVE_FORMATS:
        if name.endswith(suffix):
            return suffix[1:]
    raise FinalizeError(f"server asset {name} is not a .tar.gz or .zip archive")


def server_entries(pins: Pins) -> list[FileEntry]:
    """Every pinned llama-server release asset, by name, size and SHA-256.

    Each server's parts follow it as ``server-part`` entries on the same platform.
    """
    entries = []
    for s in pins.servers:
        platform = {"os": s.os, "arch": s.arch, "variant": s.variant}
        entries.append(
            FileEntry(
                name=s.asset,
                kind="server",
                format=archive_format(s.asset),
                quant=None,
                size=s.size,
                sha256=s.sha256,
                parts=[p.asset for p in s.parts],
                **platform,
            )
        )
        entries += [
            FileEntry(
                name=p.asset,
                kind="server-part",
                format=archive_format(p.asset),
                quant=None,
                size=p.size,
                sha256=p.sha256,
                **platform,
            )
            for p in s.parts
        ]
    return entries


def model_files(build_manifest: dict[str, Any]) -> list[FileEntry]:
    """The F16 and Q8_0 entries of the build manifest (exactly one of each)."""
    entries = model_entries(build_manifest)
    return [
        FileEntry(
            name=e["name"],
            kind="model",
            format=e["format"],
            quant=e["quant"],
            size=e["size"],
            sha256=e["sha256"],
        )
        for e in entries
    ]


def _check_same_files(source: str, measured: list[dict[str, Any]], files: list[FileEntry]) -> None:
    """``measured`` (from ``source``) names each model file with its built SHA-256 (and size)."""
    by_name = {m.get("name"): m for m in measured}
    for f in files:
        m = by_name.get(f.name)
        if m is None:
            raise FinalizeError(f"{source} has no result for {f.quant} ({f.name})")
        if m.get("sha256") != f.sha256 or m.get("size", f.size) != f.size:
            raise FinalizeError(
                f"{source} measured {f.quant} with SHA-256 {m.get('sha256')}, the built file is"
                f" {f.sha256}; rerun {source} on the built files"
            )


def check_parity(parity: dict[str, Any], files: list[FileEntry]) -> None:
    if parity.get("passed") is not True:
        raise FinalizeError("parity.json did not pass; a file missed its parity thresholds")
    _check_same_files("parity", parity.get("files", []), files)


def check_fingerprint(report: dict[str, Any], files: list[FileEntry]) -> Fingerprint:
    """The fingerprint section, from a passing run on these files at the agreed threshold."""
    if report.get("passed") is not True:
        raise FinalizeError("fingerprint.json did not pass; a file did not match its probes")
    section = report.get("fingerprint") or {}
    if section.get("threshold") != THRESHOLD or report.get("threshold") != THRESHOLD:
        raise FinalizeError(
            f"fingerprint.json was made at threshold {section.get('threshold')}, the agreed"
            f" threshold is {THRESHOLD}; rerun ma-fingerprint"
        )
    if section.get("probes") != load_probes(PROBES_PATH):
        raise FinalizeError(
            f"fingerprint.json probes differ from {PROBES_PATH.name}; rerun ma-fingerprint"
        )
    _check_same_files("fingerprint", report.get("files", []), files)
    return Fingerprint(
        probes=list(section["probes"]),
        vectors=[list(v) for v in section["vectors"]],
        threshold=section["threshold"],
    )


def recompute_default(benchmark: dict[str, Any]) -> str:
    """The default the agreed rule picks from benchmark.json's per-query reciprocal ranks."""
    try:
        rr = {
            q: benchmark["engines"][q]["directions"]["decomp_to_src"]["reciprocal_ranks"]
            for q in ("F16", "Q8_0")
        }
    except (KeyError, TypeError):
        raise FinalizeError(
            "benchmark.json has no Decomp-to-Src reciprocal ranks for F16 and Q8_0"
        ) from None
    try:
        return decide_default(rr["F16"], rr["Q8_0"]).default
    except ValueError as exc:
        raise FinalizeError(f"benchmark.json reciprocal ranks: {exc}") from exc


def chosen_default(benchmark: dict[str, Any], files: list[FileEntry]) -> str:
    """The file the benchmark's decision picked, benchmarked on exactly these bytes."""
    runs = benchmark.get("run", {})
    measured = [runs.get(f.quant, {}).get("server", {}).get("gguf") or {} for f in files]
    _check_same_files("benchmark", measured, files)
    default = benchmark.get("decision", {}).get("default")
    recomputed = recompute_default(benchmark)
    if recomputed != default:
        raise FinalizeError(
            f"benchmark.json says {default!r}, but the default recomputed from its"
            f" Decomp-to-Src reciprocal ranks is {recomputed!r}; rerun ma-benchmark assemble"
        )
    names = [f.name for f in files if f.quant == default]
    if not names:
        raise FinalizeError(f"benchmark chose {default!r}, which is not a built model file")
    return names[0]


def final_manifest(
    build_manifest: dict[str, Any],
    pins: Pins,
    parity: dict[str, Any],
    fingerprint: dict[str, Any],
    benchmark: dict[str, Any],
    *,
    with_checkpoint: bool = False,
) -> Manifest:
    """The validated final manifest. Local asset bytes are checked by ``check_bytes``."""
    lc = pins.llama_cpp
    tag, gguf = build_manifest.get("llama_cpp_tag"), build_manifest.get("gguf_version")
    if (tag, gguf) != (lc.tag, lc.gguf_version):
        raise FinalizeError(
            f"the files were built with llama.cpp {tag} and gguf {gguf}; pins.toml pins"
            f" {lc.tag} and gguf {lc.gguf_version}"
        )
    checkpoint = None
    if with_checkpoint:
        pin = pins.hf_checkpoint
        if pin is None:
            raise FinalizeError("--with-checkpoint requires an [hf_checkpoint] pin")
        recorded = build_manifest.get("checkpoint")
        if not isinstance(recorded, dict) or (
            recorded.get("model_safetensors_sha256") != pin.weights_sha256
        ):
            raise FinalizeError(
                "build-manifest.json checkpoint weights SHA-256 does not match pins.toml"
            )
        checkpoint = CheckpointArchive(pin.asset, "tar.gz", pin.size, pin.sha256)
    models = model_files(build_manifest)
    check_parity(parity, models)
    fp = check_fingerprint(fingerprint, models)
    default = chosen_default(benchmark, models)
    model = build_manifest["model"]
    m = Manifest(
        schema_version=SCHEMA_VERSION,
        model=ModelInfo(**{k: model[k] for k in ModelInfo.__dataclass_fields__}),
        llama_cpp_tag=lc.tag,
        gguf_version=lc.gguf_version,
        files=[*models, *server_entries(pins)],
        fingerprint=fp,
        default_model_file=default,
        hf_checkpoint=checkpoint,
    )
    try:
        validate(m)
    except ManifestError as exc:
        raise FinalizeError(f"the final manifest is invalid: {exc}") from exc
    return m


def check_bytes(
    folder: Path, files: list[FileEntry], checkpoint: CheckpointArchive | None = None
) -> None:
    """Re-hash the GGUF files and optional checkpoint against the manifest."""
    local_files: list[FileEntry | CheckpointArchive] = [f for f in files if f.kind == "model"]
    if checkpoint is not None:
        local_files.append(checkpoint)
    for f in local_files:
        try:
            verify_file(folder / f.name, f.sha256, f.size)
        except (BuildError, OSError) as exc:
            raise FinalizeError(str(exc)) from exc


# ---- command ----


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-finalize",
        description="Write manifest.json from the build, parity, fingerprint and benchmark.",
    )
    p.add_argument(
        "--build-out",
        type=Path,
        default=PROJECT_DIR / "out",
        help="folder with build-manifest.json, GGUFs and optional checkpoint"
        " (default: %(default)s)",
    )
    p.add_argument("--out", type=Path, default=None, help="where manifest.json goes")
    p.add_argument("--parity", type=Path, default=None, help="default: BUILD_OUT/parity.json")
    p.add_argument(
        "--fingerprint", type=Path, default=None, help="default: BUILD_OUT/fingerprint.json"
    )
    p.add_argument("--benchmark", type=Path, default=None, help="default: BUILD_OUT/benchmark.json")
    p.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    p.add_argument(
        "--with-checkpoint", action="store_true", help="include and verify the pinned checkpoint"
    )
    ns = p.parse_args(argv)
    ns.out = ns.out or ns.build_out
    for name in ("parity", "fingerprint", "benchmark"):
        if getattr(ns, name) is None:
            setattr(ns, name, ns.build_out / f"{name}.json")
    return ns


def run(ns: argparse.Namespace) -> Path:
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    path = out / MANIFEST_NAME
    path.unlink(missing_ok=True)  # never leave an earlier manifest beside a failed run
    build_out = ns.build_out.expanduser().resolve()
    m = final_manifest(
        build_manifest=read_json(build_out / "build-manifest.json"),
        pins=load_pins(ns.pins),
        parity=read_json(ns.parity.expanduser()),
        fingerprint=read_json(ns.fingerprint.expanduser()),
        benchmark=read_json(ns.benchmark.expanduser()),
        with_checkpoint=ns.with_checkpoint,
    )
    check_bytes(build_out, m.files, m.hf_checkpoint)
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / (MANIFEST_NAME + ".part")
    write_manifest(m, tmp)
    if load_manifest(tmp) != m:
        tmp.unlink()
        raise FinalizeError("manifest.json does not read back as written")
    tmp.replace(path)
    return path


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        path = run(ns)
    except (ArtifactError, ManifestError, PinsError, OSError) as exc:
        print(f"finalize: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        traceback.print_exc()
        print(f"finalize: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    m = load_manifest(path)
    print(f"wrote {path}: default {m.default_model_file}, {len(m.files)} files")
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
