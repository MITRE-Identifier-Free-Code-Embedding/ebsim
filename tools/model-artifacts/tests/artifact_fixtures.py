"""Small stand-ins for the run outputs (build, parity, fingerprint, benchmark) and GGUF files.

The shapes follow the real files in ``out/``; the values are tiny and synthetic.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from model_artifacts.fingerprint_ref import PROBES_PATH, THRESHOLD, load_probes

DIM = 4
CHECKPOINT_SHA = "c" * 64
TAG = "b12651"
GGUF_VERSION = "0.19.0"
QUANTS = ("F16", "Q8_0")


def gguf_name(quant: str) -> str:
    return f"BUSTA-IFCE-Qwen3-0.6B-{quant}.gguf"


def write_ggufs(folder: Path) -> dict[str, dict[str, Any]]:
    """Two fake GGUF files; returns name, size and SHA-256 per quant."""
    folder.mkdir(parents=True, exist_ok=True)
    out = {}
    for quant, body in zip(QUANTS, (b"GGUF f16 bytes" * 3, b"GGUF q8 bytes"), strict=True):
        path = folder / gguf_name(quant)
        path.write_bytes(body)
        out[quant] = {
            "name": path.name,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
    return out


def build_manifest(ggufs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "partial": True,
        "model": {
            "id": "BUSTA-IFCE-Qwen3-0.6B",
            "dimension": DIM,
            "pooling": "last",
            "normalize": True,
            "context_length": 32768,
        },
        "llama_cpp_tag": TAG,
        "gguf_version": GGUF_VERSION,
        "files": [
            {
                **ggufs[q],
                "kind": "model",
                "format": "gguf",
                "quant": q,
                "os": None,
                "arch": None,
            }
            for q in QUANTS
        ],
        "checkpoint": {"name": "BUSTA-IFCE-Qwen3-0.6B", "model_safetensors_sha256": CHECKPOINT_SHA},
        "llama_cpp": {"tag": TAG, "commit": "f" * 40},
    }


def parity_report(ggufs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    thresholds = {
        "F16": {"min_cosine": 0.9999, "min_top1_kept": None},
        "Q8_0": {"min_cosine": 0.999, "min_top1_kept": 48},
    }
    stats = {
        "F16": (0.9999990, 0.9999968, 0.9999982, 50, 1.0),
        "Q8_0": (0.9995889, 0.9993480, 0.9994052, 49, 0.978),
    }
    files = []
    for q in QUANTS:
        mean, low, long_min, top1, top10 = stats[q]
        files.append(
            {
                **ggufs[q],
                "quant": q,
                "passed": True,
                "failures": [],
                "thresholds": thresholds[q],
                "cosine": {
                    "n": 366,
                    "mean": mean,
                    "min": low,
                    "min_id": "q16",
                    "long": {"n": 48, "mean": mean, "min": long_min},
                },
                "queries": 50,
                "top1_kept": top1,
                "top1_lost": [] if top1 == 50 else ["q15"],
                "top10_agreement": top10,
                "token_count_mismatches": [],
            }
        )
    return {
        "passed": True,
        "reference": {"dtype": "float32", "device": "cpu", "max_seq_length": 32768},
        "llama_server": {
            "tag": TAG,
            "asset": {"os": "macos", "arch": "arm64", "variant": "cpu"},
        },
        "corpus": {
            "functions": 316,
            "queries": 50,
            "inputs_over_2048_tokens": 48,
            "max_tokens": 31437,
            "projects": ["zlib", "lua", "sqlite"],
        },
        "thresholds": thresholds,
        "files": files,
    }


def unit_vectors(n: int) -> list[list[float]]:
    return [[1.0 if j == i % DIM else 0.0 for j in range(DIM)] for i in range(n)]


def fingerprint_report(
    ggufs: dict[str, dict[str, Any]], threshold: float = THRESHOLD
) -> dict[str, Any]:
    probes = load_probes(PROBES_PATH)
    mins = {"F16": 0.9999991, "Q8_0": 0.9995648}
    return {
        "passed": True,
        "threshold": threshold,
        "llama_server": {
            "tag": TAG,
            "asset": {"os": "macos", "arch": "arm64", "variant": "cpu"},
        },
        "files": [
            {
                "name": ggufs[q]["name"],
                "sha256": ggufs[q]["sha256"],
                "quant": q,
                "passed": True,
                "min_cosine": mins[q],
                "min_probe": 9,
                "token_count_mismatches": [],
            }
            for q in QUANTS
        ],
        "other_models": [
            {
                "model": "/hf/all-MiniLM-L6-v2",
                "dimension": 384,
                "matched": False,
                "rejected": "vector dimension differs",
                "min_cosine": None,
            },
            {
                "model": "/hf/Qwen3-Embedding-0.6B",
                "dimension": 1024,
                "matched": False,
                "rejected": None,
                "min_cosine": 0.2045687,
            },
        ],
        "fingerprint": {
            "probes": probes,
            "vectors": unit_vectors(len(probes)),
            "threshold": threshold,
        },
    }


def benchmark_report(ggufs: dict[str, dict[str, Any]], default: str = "Q8_0") -> dict[str, Any]:
    def scores(d2s: float, s2d: float) -> dict[str, Any]:
        return {
            "decomp_to_src": {
                "mrr": d2s,
                "recall_at_1": 0.31,
                "recall_at_10": 0.67,
                "queries": 29500,
            },
            "src_to_decomp": {
                "mrr": s2d,
                "recall_at_1": 0.30,
                "recall_at_10": 0.63,
                "queries": 29500,
            },
        }

    table = {
        "reference": scores(0.4217, 0.4111),
        "reference-2048": scores(0.4172, 0.4072),
        "F16": scores(0.4220, 0.4110),
        "Q8_0": scores(0.4218, 0.4112),
    }
    backend = "llama.cpp CUDA build, automatic fit (hybrid CUDA and CPU layers)"
    flags = ["-t", "4", "--poll", "0", "-lv", "4"]
    split = {
        "F16": {
            "backend": backend,
            "gpu_layers": 7,
            "cpu_layers": 22,
            "total_layers": 29,
            "gpu_free_mib_at_start": 7227,
            "fit_projected_mib": 8433,
            "extra_flags": flags,
        },
        "Q8_0": {
            "backend": backend,
            "gpu_layers": 9,
            "cpu_layers": 20,
            "total_layers": 29,
            "gpu_free_mib_at_start": 7331,
            "fit_projected_mib": 7900,
            "extra_flags": flags,
        },
    }
    run = {
        e: {
            "engine": e,
            "checkpoint": {"model_safetensors_sha256": CHECKPOINT_SHA},
            "test_set": {"rows": 29500},
            "gpu": {"index": 1, "name": "NVIDIA H100 NVL"},
        }
        for e in table
    }
    run["F16"]["gpu"] = {"index": 0, "name": "NVIDIA H100 NVL"}
    for q in QUANTS:
        run[q]["server"] = {
            "gguf": dict(ggufs[q]),
            "prompt_limit": 32767,
            "sent_as_token_ids": 17,
            "token_count_mismatches": 6,
            "backend_split": split[q],
            "asset": {"asset": "llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz"},
        }
    return {
        "rule": "Q8_0 is the default iff the CI contains 0 or the drop is at most 0.005",
        "decision": {
            "direction": "decomp_to_src",
            "default": default,
            "mrr_f16": 0.42201,
            "mrr_q8": 0.42180,
            "delta": 0.00020,
            "ci_low": -0.00024,
            "ci_high": 0.00064,
            "reason": "95% CI of F16 - Q8_0 MRR [-0.0002, 0.0006] contains 0",
        },
        "src_to_decomp_comparison": {
            "informational": True,
            "direction": "src_to_decomp",
            "default": "Q8_0",
            "mrr_f16": 0.41102,
            "mrr_q8": 0.41116,
            "delta": -0.00014,
            "ci_low": -0.00057,
            "ci_high": 0.00030,
            "reason": "95% CI of F16 - Q8_0 MRR [-0.0006, 0.0003] contains 0",
        },
        "mrr": {e: {d: v["mrr"] for d, v in t.items()} for e, t in table.items()},
        "scores": table,
        "sanity_2048": {
            "engine": "reference-2048",
            "max_seq_length": 2048,
            "mrr": 0.4172,
            "published_mrr": 0.4104,
            "difference": 0.0068,
        },
        "test_rows": 29500,
        "fingerprint_cuda": {
            "F16": {"quant": "F16", "min_cosine": 0.9999805, "min_probe": 9},
            "Q8_0": {"quant": "Q8_0", "min_cosine": 0.9991136, "min_probe": 9},
        },
        "backend_split": split,
        "run": run,
        "engines": engines_rr(default),
    }


def engines_rr(default: str) -> dict[str, Any]:
    """Per-query reciprocal ranks that make ``decide_default`` choose ``default``."""
    f16, q8 = (0.5, 0.5) if default == "Q8_0" else (1.0, 0.1)

    def engine(rr: float) -> dict[str, Any]:
        ranks = {str(i): rr for i in range(40)}
        return {"directions": {"decomp_to_src": {"reciprocal_ranks": ranks}}}

    return {"F16": engine(f16), "Q8_0": engine(q8)}


def write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return path


def write_run_outputs(folder: Path, default: str = "Q8_0") -> dict[str, dict[str, Any]]:
    """Every input ``finalize`` and ``report`` read, written into ``folder``."""
    ggufs = write_ggufs(folder)
    write_json(folder / "build-manifest.json", build_manifest(ggufs))
    write_json(folder / "parity.json", parity_report(ggufs))
    write_json(folder / "fingerprint.json", fingerprint_report(ggufs))
    write_json(folder / "benchmark.json", benchmark_report(ggufs, default))
    return ggufs


# ---- pinned llama.cpp assets (fake bytes, real pins.toml layout) ----

COMMIT = "f" * 40
SERVERS = (
    ("macos", "arm64", "cpu", f"llama-{TAG}-bin-macos-arm64.tar.gz"),
    ("windows", "x64", "cpu", f"llama-{TAG}-bin-win-cpu-x64.zip"),
    ("linux", "x64", "cuda-12.8", f"llama-{TAG}-bin-ubuntu-cuda-12.8-x64.tar.gz"),
)
# Extra archives a server build needs beside its own (the CUDA runtime), by server asset.
SERVER_PARTS = {
    f"llama-{TAG}-bin-ubuntu-cuda-12.8-x64.tar.gz": (
        f"cudart-llama-{TAG}-bin-ubuntu-cuda-12.8-x64.tar.gz",
    ),
}
LICENSE_TEXT = b"MIT License\n\nCopyright (c) 2023-2026 The ggml authors\n"
CHECKPOINT_NAME = "BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz"


def write_checkpoint_archive(folder: Path, pins: Path) -> tuple[Path, str]:
    body = b"synthetic checkpoint archive"
    archive = folder / CHECKPOINT_NAME
    archive.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    with pins.open("a", encoding="utf-8") as fh:
        fh.write(
            f'\n[hf_checkpoint]\nasset = "{archive.name}"\nsize = {len(body)}\n'
            f'sha256 = "{digest}"\nweights_sha256 = "{CHECKPOINT_SHA}"\n'
        )
    return archive, digest


def write_pins(root: Path, parts: dict[str, tuple[str, ...]] | None = None) -> dict[str, Any]:
    """A fake llama.cpp release under ``root/remote`` and a pins.toml describing it.

    ``parts`` replaces ``SERVER_PARTS`` (server asset -> its part assets, in listed order).
    Returns the pins path, the remote folder (what the fake fetcher downloads from) and the
    SHA-256 of every asset.
    """
    import io
    import tarfile

    remote = root / "remote"
    remote.mkdir(parents=True, exist_ok=True)

    def fake_asset(name: str) -> tuple[int, str]:
        body = f"{name} archive bytes".encode()
        (remote / name).write_bytes(body)
        return len(body), hashlib.sha256(body).hexdigest()

    servers = []
    for os_name, arch, variant, asset in SERVERS:
        size, sha = fake_asset(asset)
        listed = SERVER_PARTS if parts is None else parts
        pinned_parts = [(part, *fake_asset(part)) for part in listed.get(asset, ())]
        servers.append((os_name, arch, variant, asset, size, sha, pinned_parts))
    src = remote / f"{TAG}.tar.gz"
    with tarfile.open(src, "w:gz") as t:
        for name, data in (
            (f"llama.cpp-{TAG}/README.md", b"readme"),
            (f"llama.cpp-{TAG}/LICENSE", LICENSE_TEXT),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    src_sha = hashlib.sha256(src.read_bytes()).hexdigest()
    lines = [
        "[llama_cpp]",
        f'tag = "{TAG}"',
        f'commit = "{COMMIT}"',
        f'release_url = "https://github.com/ggml-org/llama.cpp/releases/download/{TAG}"',
        f'source_url = "https://github.com/ggml-org/llama.cpp/archive/refs/tags/{TAG}.tar.gz"',
        f'source_sha256 = "{src_sha}"',
        f'gguf_version = "{GGUF_VERSION}"',
    ]
    for os_name, arch, variant, asset, size, sha, server_parts in servers:
        lines += [
            "",
            "[[server]]",
            f'os = "{os_name}"',
            f'arch = "{arch}"',
            f'variant = "{variant}"',
            f'asset = "{asset}"',
            f"size = {size}",
            f'sha256 = "{sha}"',
        ]
        if server_parts:
            tables = ", ".join(
                f'{{ asset = "{n}", size = {z}, sha256 = "{h}" }}' for n, z, h in server_parts
            )
            lines.append(f"parts = [{tables}]")
    pins = root / "pins.toml"
    pins.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"pins": pins, "remote": remote, "source_sha256": src_sha}
