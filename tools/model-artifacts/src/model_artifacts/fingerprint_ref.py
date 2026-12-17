"""Compute the fingerprint's reference vectors and check every GGUF file against them.

The 16 committed probes (``probes/probes.json``, stored trimmed) are embedded by the fp32
sentence-transformers reference. The vectors are stored at float32, and each GGUF file, served
by the pinned ``llama-server`` with the production settings, must match them under ``matches``
(every probe at cosine >= 0.995; F16 and Q8_0 are the same identity). Optional other models
(``--other-model``) are embedded too and must not match. The result, fingerprint included, goes
to ``fingerprint.json``; ``finalize`` takes the fingerprint from there (only from a passing run).

The probe, vector and verdict logic are pure functions with unit tests; the models and the
server are only touched by ``run``.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np

from model_artifacts.build import (
    DEFAULT_CACHE,
    PROJECT_DIR,
    BuildError,
    PinsError,
    run_folders_removed,
    sha256_file,
    verify_file,
)
from model_artifacts.common import (
    QUANTS,
    ArtifactError,
    cache_arg,
    check_out_dir,
    exit_on_terminate,
    model_entries,
    write_json_atomic,
)
from model_artifacts.fingerprint import matches
from model_artifacts.parity import (
    LlamaServer,
    pinned_server,
    reference_embed,
)

PROBES_PATH = PROJECT_DIR / "probes" / "probes.json"
PROBE_COUNT = 16
# Lead decision (#15): lowered from 0.999 after Q8_0 measured 0.99911 on a hybrid CUDA+CPU
# llama-server; the base model before fine-tuning scores 0.20, far below.
THRESHOLD = 0.995


class FingerprintError(ArtifactError):
    """The fingerprint cannot be computed (as opposed to computed and not matching)."""


# ---- probes and stored vectors ----


def load_probes(path: Path) -> list[str]:
    """The probe texts: exactly 16, unique, non-empty, and stored already trimmed."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    probes = data.get("probes") if isinstance(data, dict) else None
    if not isinstance(probes, list):
        raise FingerprintError(f"{path} has no 'probes' list")
    if len(probes) != PROBE_COUNT:
        raise FingerprintError(f"{path} has {len(probes)} probes, expected {PROBE_COUNT} probes")
    for i, p in enumerate(probes):
        if not isinstance(p, str):
            raise FingerprintError(f"probe {i} is not a string")
        if not p:
            raise FingerprintError(f"probe {i} is empty")
        if p != p.strip():
            # Clients trim every input before embedding; a stored probe must be that input.
            raise FingerprintError(f"probe {i} is not trimmed")
    if len(set(probes)) != len(probes):
        raise FingerprintError(f"{path} has a repeated probe")
    return probes


def to_float32_lists(vectors: np.ndarray) -> list[list[float]]:
    """Vectors rounded to float32, each value written as its shortest float32 decimal.

    ``float32(value)`` of every stored value gives back the float32 vector exactly.
    """
    v = np.asarray(vectors, dtype=np.float32)
    if not np.all(np.isfinite(v)):
        raise FingerprintError("reference vectors must be finite")
    return [[float(str(x)) for x in row] for row in v]


def fingerprint_section(
    probes: Sequence[str], vectors: list[list[float]], dimension: int
) -> dict[str, Any]:
    """The manifest's ``fingerprint`` value (see ``manifest.Fingerprint``)."""
    if len(vectors) != len(probes):
        raise FingerprintError(f"{len(vectors)} vectors for {len(probes)} probes")
    for i, v in enumerate(vectors):
        if len(v) != dimension:
            raise FingerprintError(f"vector {i} has length {len(v)}, dimension is {dimension}")
    return {"probes": list(probes), "vectors": vectors, "threshold": THRESHOLD}


# ---- checks ----


def check_file(
    quant: str,
    reference: list[list[float]],
    candidate: list[list[float]],
    ref_tokens: Sequence[int],
    server_tokens: Sequence[int],
) -> dict[str, Any]:
    """One GGUF file's probe vectors against the stored reference vectors.

    A probe the server tokenized differently was not the input the reference embedded, so it
    fails the file whatever its cosine.
    """
    result = matches(reference, candidate, THRESHOLD)
    failures = []
    if not result.ok:
        if math.isfinite(result.min_cosine):
            failures.append(f"minimum probe cosine {result.min_cosine} is below {THRESHOLD}")
        else:
            failures.append(
                "a probe cosine is not finite (the server returned a NaN, infinite, null or zero"
                " vector)"
            )
    mismatched = [
        i for i, (a, b) in enumerate(zip(ref_tokens, server_tokens, strict=True)) if a != b
    ]
    if mismatched:
        failures.append(f"server token counts differ from the reference on probes {mismatched}")
    return {
        "quant": quant,
        "passed": not failures,
        "failures": failures,
        "min_cosine": result.min_cosine,
        "min_probe": int(np.argmin(result.per_probe)),
        "per_probe": result.per_probe,
        "token_count_mismatches": mismatched,
    }


def check_other_model(
    name: str, reference: list[list[float]], candidate: list[list[float]]
) -> dict[str, Any]:
    """Whether another model passes for this one; a different dimension is rejected outright."""
    dimension = len(candidate[0]) if candidate else 0
    try:
        result = matches(reference, candidate, THRESHOLD)
    except ValueError as exc:
        return {
            "model": name,
            "dimension": dimension,
            "matched": False,
            "rejected": str(exc),
            "min_cosine": None,
            "per_probe": None,
        }
    return {
        "model": name,
        "dimension": dimension,
        "matched": result.ok,
        "rejected": None,
        "min_cosine": result.min_cosine,
        "per_probe": result.per_probe,
    }


def overall_passed(files: Sequence[dict[str, Any]], others: Sequence[dict[str, Any]]) -> bool:
    """True only when every built file was checked once and matched, and no other model did."""
    if sorted(f["quant"] for f in files) != sorted(QUANTS):
        return False
    return all(f["passed"] for f in files) and not any(o["matched"] for o in others)


# ---- models ----


def other_embed(model: str, texts: list[str], device: str) -> np.ndarray:
    """Another sentence-transformers model's vectors for the probes, as that model makes them."""
    import sentence_transformers
    import torch

    st = sentence_transformers.SentenceTransformer(
        model, device=device, model_kwargs={"dtype": torch.float32}
    )
    return st.encode(texts, batch_size=1, convert_to_numpy=True)


# ---- command ----


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-fingerprint",
        description="Compute the fingerprint reference vectors and check both GGUF files.",
    )
    p.add_argument("--checkpoint", type=Path, required=True, help="sentence-transformers folder")
    p.add_argument(
        "--out",
        type=Path,
        default=PROJECT_DIR / "out",
        help="where fingerprint.json and the server logs go (default: %(default)s)",
    )
    p.add_argument(
        "--build-out",
        type=Path,
        default=None,
        help="folder with build-manifest.json and the GGUF files, only read (default: OUT)",
    )
    p.add_argument("--probes", type=Path, default=PROBES_PATH)
    p.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    p.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    p.add_argument("--device", default="cpu", help="reference device: cpu or mps (default: cpu)")
    p.add_argument(
        "--other-model",
        action="append",
        default=[],
        help="a different sentence-transformers model (name or folder) that must not match;"
        " repeatable",
    )
    ns = p.parse_args(argv)
    ns.cache = cache_arg(p, ns.cache)
    return ns


def run(ns: argparse.Namespace) -> dict[str, Any]:
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    build_out = (ns.build_out or ns.out).expanduser().resolve()
    manifest_path = build_out / "build-manifest.json"
    if not manifest_path.is_file():
        raise FingerprintError(f"no {manifest_path}; run ma-build first")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    models = model_entries(manifest)  # exactly one F16 and one Q8_0, before any server starts

    checkpoint = ns.checkpoint.expanduser().resolve()
    ckpt_sha = sha256_file(checkpoint / "model.safetensors")
    built_from = manifest["checkpoint"]["model_safetensors_sha256"]
    if ckpt_sha != built_from:
        raise FingerprintError(f"checkpoint is {ckpt_sha}, the files were built from {built_from}")

    probes = load_probes(ns.probes)
    ref, ref_tokens, ref_info = reference_embed(checkpoint, probes, ns.device)
    # Consumers compare against the stored float32 values, so the files are checked against
    # exactly those.
    stored = to_float32_lists(ref)
    section = fingerprint_section(probes, stored, manifest["model"]["dimension"])

    server_bin, server_info, server_libs = pinned_server(ns.pins, ns.cache)
    files = []
    for entry in models:
        gguf = build_out / entry["name"]
        try:
            verify_file(gguf, entry["sha256"], entry["size"])
        except BuildError as exc:
            raise FingerprintError(str(exc)) from exc
        log_path = out / f"fingerprint-server-{entry['quant']}.log"
        vectors, server_tokens = [], []
        with LlamaServer(server_bin, gguf, log_path, library_path=server_libs) as server:
            for text in probes:
                v, n = server.embed(text)
                vectors.append(v)
                server_tokens.append(n)
            command = server.command
        result = check_file(entry["quant"], stored, vectors, ref_tokens, server_tokens)
        files.append(
            {"name": entry["name"], "sha256": entry["sha256"], "server_command": command, **result}
        )
        print(
            f"{entry['quant']}: min probe cosine {result['min_cosine']:.7f}"
            f" -> {'match' if result['passed'] else 'NO MATCH'}",
            flush=True,
        )

    others = []
    for name in ns.other_model:
        other = check_other_model(name, stored, other_embed(name, probes, ns.device).tolist())
        others.append(other)
        verdict = "MATCHED (wrong)" if other["matched"] else "rejected"
        detail = other["rejected"] or f"min probe cosine {other['min_cosine']:.6f}"
        print(f"other model {name}: {detail} -> {verdict}", flush=True)

    passed = overall_passed(files, others)
    return {
        "passed": passed,
        "threshold": THRESHOLD,
        "probes_file": {"path": str(ns.probes), "sha256": sha256_file(ns.probes)},
        "probe_tokens": ref_tokens,
        "reference": {**ref_info, "model_safetensors_sha256": ckpt_sha},
        "llama_server": server_info,
        "build_manifest": str(manifest_path),
        "files": files,
        "other_models": others,
        "fingerprint": section,
    }


EXIT_PASS = 0  # both files match and no other model does; the manifest has the fingerprint
EXIT_NO_MATCH = 1  # the check ran: a file did not match or another model did
EXIT_ERROR = 2  # usage or environment error: the check could not run (argparse also uses 2)


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        with run_folders_removed():
            report = run(ns)
    except (ArtifactError, PinsError, OSError) as exc:
        print(f"fingerprint: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        traceback.print_exc()
        print(f"fingerprint: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    path = ns.out.expanduser().resolve() / "fingerprint.json"
    write_json_atomic(path, report)
    print(f"wrote {path}: {'PASS' if report['passed'] else 'FAIL'}")
    return EXIT_PASS if report["passed"] else EXIT_NO_MATCH


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
