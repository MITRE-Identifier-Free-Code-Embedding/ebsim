"""Retrieval benchmark that picks the default file: the paper's evaluation on three engines.

A thin wrapper around ``~/ifce-eval/eval_ret.py`` (the paper's retrieval evaluation on the IFCE
test split). It ranks exactly as that script does (combined pool of every source and every
decompiled function, the query's own entry excluded, rank = 1 + candidates scoring strictly
above the paired target) but keeps each query's reciprocal rank, keyed by the test row's
``function_id``, so the default rule can pair queries across files.

Engines, each run on its own with ``benchmark run --engine NAME`` where the test set lives:

- ``reference``: fp32 sentence-transformers, ``max_seq_length`` 32768 (production setting);
- ``F16`` and ``Q8_0``: the pinned CUDA ``llama-server`` with the production settings
  (``parity.server_command``), one input per request in EBSim's request shape;
- ``reference-2048``: the reference at the paper's 2048-token setting, a sanity check
  against the published Decomp-to-Src MRR (not part of the default rule).

Every engine embeds the trimmed input (``parity.model_input``). ``llama-server`` with a
32768-token context refuses a prompt of 32768 tokens or more, so an input over 32767 tokens is
sent as token ids truncated the reference's way (end-of-text kept) to 32767. ``benchmark
assemble`` checks that every engine ranked the same query ids in one run (one checkpoint, one
test set, the built GGUF files), applies ``default_rule.decide_default`` to Decomp-to-Src, and
writes ``benchmark.json``: scores and metadata only, never test text or vectors.
"""

from __future__ import annotations

import argparse
import contextlib
import gc
import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import time
import traceback
from collections.abc import Iterator, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

import numpy as np

from model_artifacts.build import (
    CONTEXT_LENGTH,
    DEFAULT_CACHE,
    DIMENSION,
    PROJECT_DIR,
    BuildError,
    PinsError,
    run_folders_removed,
    sha256_file,
    verify_file,
)
from model_artifacts.common import (
    ArtifactError,
    cache_arg,
    check_out_dir,
    exit_on_terminate,
    model_entries,
    write_json_atomic,
)
from model_artifacts.default_rule import decide_default
from model_artifacts.fingerprint import matches
from model_artifacts.fingerprint_ref import PROBES_PATH, load_probes, to_float32_lists
from model_artifacts.parity import (
    LlamaServer,
    model_input,
    pinned_server,
    server_prompt_limit,
)

PAPER_MAX_SEQ = 2048
PUBLISHED_D2S_MRR = 0.4104  # the paper's Decomp-to-Src MRR for this checkpoint
GGUF_ENGINES = ("F16", "Q8_0")
ENGINES = ("reference", "reference-2048", *GGUF_ENGINES)
DIRECTIONS = ("decomp_to_src", "src_to_decomp")
RANK_CHUNK = 512  # eval_ret.py's query block size
# Reported, not enforced: the CPU fingerprint run measured Q8_0 at 0.99956; a CUDA value below
# this level is called out for review. The fingerprint match threshold is
# fingerprint_ref.THRESHOLD (0.995).
FINGERPRINT_FLAG = 0.9993
CUDA_VARIANT = "cuda-12.8"


class BenchmarkError(ArtifactError):
    """The benchmark cannot run or its inputs do not fit together."""


def max_seq_for(engine: str) -> int:
    return PAPER_MAX_SEQ if engine == "reference-2048" else CONTEXT_LENGTH


# ---- ranking (eval_ret.py's ``ev``) ----


def eval_ranks(
    queries: np.ndarray, pool: np.ndarray, self_off: int, tgt_off: int, chunk: int = RANK_CHUNK
) -> np.ndarray:
    """Rank of each query's paired target in ``pool``, the query's own pool entry excluded."""
    n = len(queries)
    ranks = np.empty(n, dtype=np.int64)
    for s in range(0, n, chunk):
        sims = queries[s : s + chunk] @ pool.T
        b = sims.shape[0]
        rows = np.arange(b)
        idx = np.arange(s, s + b)
        target = sims[rows, tgt_off + idx].copy()
        sims[rows, self_off + idx] = -1e9
        ranks[s : s + b] = (sims > target[:, None]).sum(axis=1) + 1
    return ranks


def direction_scores(ranks: np.ndarray, query_ids: Sequence[Any]) -> dict[str, Any]:
    rr = 1.0 / ranks.astype(np.float64)
    return {
        "queries": len(rr),
        "mrr": float(rr.mean()),
        "recall_at_1": float((ranks <= 1).mean()),
        "recall_at_10": float((ranks <= 10).mean()),
        "reciprocal_ranks": {str(q): float(r) for q, r in zip(query_ids, rr, strict=True)},
    }


def evaluate(
    source: np.ndarray, decompiled: np.ndarray, query_ids: Sequence[Any]
) -> dict[str, dict[str, Any]]:
    """Both directions over the combined pool [sources; decompilations], as eval_ret.py."""
    n = len(source)
    if decompiled.shape != source.shape:
        raise BenchmarkError(f"source has {source.shape} rows, decompiled {decompiled.shape} rows")
    if len(query_ids) != n:
        raise BenchmarkError(f"{len(query_ids)} query ids for {n} rows")
    if len({str(q) for q in query_ids}) != n:
        raise BenchmarkError("query ids are repeated")
    s = np.ascontiguousarray(source, dtype=np.float32)
    d = np.ascontiguousarray(decompiled, dtype=np.float32)
    pool = np.concatenate([s, d])
    return {
        "decomp_to_src": direction_scores(eval_ranks(d, pool, self_off=n, tgt_off=0), query_ids),
        "src_to_decomp": direction_scores(eval_ranks(s, pool, self_off=0, tgt_off=n), query_ids),
    }


def check_pairing(scores: dict[str, dict[str, Any]]) -> None:
    """Every engine must hold reciprocal ranks for the same query ids in every direction."""
    first = None
    for engine, result in scores.items():
        for direction in DIRECTIONS:
            block = result.get("directions", {}).get(direction)
            if block is None:
                raise BenchmarkError(f"{engine} has no {direction} scores")
            ids = set(block["reciprocal_ranks"])
            if first is None:
                first = (engine, ids)
            elif ids != first[1]:
                missing = sorted(first[1] - ids)[:5]
                extra = sorted(ids - first[1])[:5]
                raise BenchmarkError(
                    f"{engine} {direction} query ids differ from {first[0]}"
                    f" (missing {missing}, extra {extra})"
                )


# ---- inputs, batching, GPU ----


def token_batches(lengths: Sequence[int], max_tokens: int, max_batch: int) -> list[list[int]]:
    """Longest-first batches whose padded size (count x longest) stays within ``max_tokens``.

    An input longer than the budget forms a batch of its own.
    """
    order = sorted(range(len(lengths)), key=lambda i: -lengths[i])
    batches: list[list[int]] = []
    batch: list[int] = []
    for i in order:
        longest = lengths[batch[0]] if batch else lengths[i]
        if batch and (len(batch) >= max_batch or (len(batch) + 1) * longest > max_tokens):
            batches.append(batch)
            batch = []
        batch.append(i)
    if batch:
        batches.append(batch)
    return batches


def server_input(
    text: str, truncated: Sequence[int], full_tokens: int, limit: int
) -> str | list[int]:
    """What llama-server gets: the model input, or for an over-long input its truncated ids.

    The reference truncates an input over its ``max_seq_length`` to that many tokens (keeping
    the end-of-text token); llama-server refuses an input over its prompt limit (see
    ``server_prompt_limit``), so the benchmark sends the ids truncated the same way to that
    limit. Inputs within the limit go as text, through the server's own tokenizer, as EBSim
    sends them.
    """
    if full_tokens <= limit:
        return model_input(text)
    if len(truncated) != limit:
        raise BenchmarkError(f"truncated ids have {len(truncated)} tokens, expected {limit}")
    return [int(t) for t in truncated]


def pick_gpu(nvidia_smi_csv: str, min_free_mib: int) -> dict[str, Any]:
    """The GPU with the most free memory, from ``index, name, memory.total, memory.used``."""
    gpus = []
    for line in nvidia_smi_csv.strip().splitlines():
        index, name, total, used = (x.strip() for x in line.split(","))
        gpus.append(
            {
                "index": int(index),
                "name": name,
                "total_mib": int(total),
                "free_mib": int(total) - int(used),
            }
        )
    if not gpus:
        raise BenchmarkError("no GPU listed by nvidia-smi")
    best = max(gpus, key=lambda g: g["free_mib"])
    if best["free_mib"] < min_free_mib:
        raise BenchmarkError(
            f"the most free GPU memory is {best['free_mib']} MiB on GPU {best['index']},"
            f" {min_free_mib} MiB needed; wait for other jobs instead of forcing it"
        )
    return best


def _probes_sha256(probes: Sequence[str]) -> str:
    return hashlib.sha256(json.dumps(list(probes)).encode("utf-8")).hexdigest()


def probe_reference(
    vectors: list[list[float]], tokens: Sequence[int], checkpoint_sha256: str, probes: Sequence[str]
) -> dict[str, Any]:
    """probe-reference.json: the probes' fp32 vectors, with the run they belong to."""
    return {
        "checkpoint_sha256": checkpoint_sha256,
        "probes_sha256": _probes_sha256(probes),
        "vectors": vectors,
        "tokens": list(tokens),
    }


def load_probe_reference(
    path: Path, checkpoint_sha256: str, probes: Sequence[str]
) -> dict[str, Any]:
    """The probe vectors the reference engine wrote for this checkpoint and these probes."""
    if not path.is_file():
        raise BenchmarkError("run the reference engine first (it writes the probe vectors)")
    data = json.loads(path.read_text("utf-8"))
    if "checkpoint_sha256" not in data or "probes_sha256" not in data:
        raise BenchmarkError(f"{path.name} records no provenance; rerun the reference engine")
    if data["checkpoint_sha256"] != checkpoint_sha256:
        raise BenchmarkError(
            f"{path.name} is from checkpoint {data['checkpoint_sha256']}, this run uses"
            f" {checkpoint_sha256}; rerun the reference engine"
        )
    if data["probes_sha256"] != _probes_sha256(probes):
        raise BenchmarkError(f"{path.name} was made from other probes; rerun the reference engine")
    return data


def mismatch_rows(mismatched: Sequence[int], ids: Sequence[Any]) -> list[dict[str, Any]]:
    """Which test rows the server tokenized differently: function id and side, never text.

    Inputs are every source, then every decompilation, in test-row order.
    """
    n = len(ids)
    return [
        {"function_id": ids[i % n], "input": "source" if i < n else "decompilation"}
        for i in mismatched
    ]


def fingerprint_cuda(
    quant: str,
    reference: list[list[float]],
    candidate: list[list[float]],
    ref_tokens: Sequence[int],
    server_tokens: Sequence[int],
) -> dict[str, Any]:
    """Probe cosines of one file served on CUDA against the fp32 reference vectors."""
    result = matches(reference, candidate, threshold=FINGERPRINT_FLAG)
    return {
        "quant": quant,
        "min_cosine": result.min_cosine,
        "min_probe": int(np.argmin(result.per_probe)),
        "per_probe": result.per_probe,
        "flag_level": FINGERPRINT_FLAG,
        "below_flag": not result.ok,
        "token_count_mismatches": [
            i for i, (a, b) in enumerate(zip(ref_tokens, server_tokens, strict=True)) if a != b
        ],
    }


_OFFLOADED = re.compile(r"offloaded (\d+)/(\d+) layers to GPU")
_PROJECTED = re.compile(r"projected to use (\d+) MiB of device memory vs\. (\d+) MiB of free")
_DEVICE = re.compile(r"common_params_fit_impl:\s+- (CUDA\d+ \(.*\):\s+\d+ layers.*free)\s*$")


def parse_backend_split(log: str) -> dict[str, Any] | None:
    """Where llama.cpp put the layers, from a server log written with ``-lv 4``.

    On a GPU too full for the whole model, llama.cpp's automatic fit keeps only some layers on
    the GPU; the rest run on the CPU. None when the log does not say.
    """
    offloaded = _OFFLOADED.findall(log)
    if not offloaded:
        return None
    gpu, total = (int(x) for x in offloaded[-1])
    projected = _PROJECTED.findall(log)
    split: dict[str, Any] = {"gpu_layers": gpu, "total_layers": total, "cpu_layers": total - gpu}
    if projected:
        split["fit_projected_mib"], split["fit_free_mib"] = (int(x) for x in projected[-1])
    split["devices"] = [m.group(1) for line in log.splitlines() if (m := _DEVICE.search(line))]
    return split


# ---- assembly ----


def _decision_dict(f16: dict[str, float], q8: dict[str, float], direction: str) -> dict[str, Any]:
    return {"direction": direction, **asdict(decide_default(f16, q8))}


def assemble(
    scores: dict[str, dict[str, Any]],
    fingerprints: dict[str, dict[str, Any]],
    run: dict[str, Any],
) -> dict[str, Any]:
    """benchmark.json: MRR table, the default decision, sanity check, per-query ranks."""
    missing = [e for e in ENGINES if e not in scores]
    if missing:
        raise BenchmarkError(f"no scores for {', '.join(missing)}; run those engines first")
    check_pairing({e: scores[e] for e in ENGINES})
    no_fingerprint = [e for e in GGUF_ENGINES if e not in fingerprints]
    if no_fingerprint:
        raise BenchmarkError(f"no CUDA fingerprint for {', '.join(no_fingerprint)}")

    def rr(engine: str, direction: str) -> dict[str, float]:
        return scores[engine]["directions"][direction]["reciprocal_ranks"]

    table = {
        e: {
            d: {k: scores[e]["directions"][d][k] for k in ("mrr", "recall_at_1", "recall_at_10")}
            | {"queries": scores[e]["directions"][d]["queries"]}
            for d in DIRECTIONS
        }
        for e in ENGINES
    }
    sanity = scores["reference-2048"]["directions"]["decomp_to_src"]["mrr"]
    return {
        "rule": (
            "Q8_0 is the default iff the paired-bootstrap 95% CI of Decomp-to-Src MRR"
            " (F16 - Q8_0) contains 0 or the drop is at most 0.005"
        ),
        "decision": _decision_dict(
            rr("F16", "decomp_to_src"), rr("Q8_0", "decomp_to_src"), "decomp_to_src"
        ),
        "src_to_decomp_comparison": {
            "informational": True,
            **_decision_dict(
                rr("F16", "src_to_decomp"), rr("Q8_0", "src_to_decomp"), "src_to_decomp"
            ),
        },
        "mrr": {e: {d: table[e][d]["mrr"] for d in DIRECTIONS} for e in ENGINES},
        "scores": table,
        "sanity_2048": {
            "engine": "reference-2048",
            "max_seq_length": PAPER_MAX_SEQ,
            "mrr": sanity,
            "published_mrr": PUBLISHED_D2S_MRR,
            "difference": sanity - PUBLISHED_D2S_MRR,
        },
        "test_rows": scores["reference"]["test_rows"],
        "fingerprint_cuda": fingerprints,
        "backend_split": {
            e: run.get(e, {}).get("server", {}).get("backend_split") for e in GGUF_ENGINES
        },
        "run": run,
        "engines": {e: scores[e] for e in ENGINES},
    }


# ---- the VM side: test set, engines ----


def load_test_set(path: Path) -> tuple[list[str], list[str], list[int], dict[str, Any]]:
    """Sources, decompilations and function ids of the test split, plus its identity."""
    import datasets

    ds = datasets.load_from_disk(str(path))
    if isinstance(ds, datasets.DatasetDict):
        ds = ds[next(iter(ds.keys()))]
    arrows = sorted(path.glob("*.arrow"))
    info = {
        "rows": len(ds),
        "arrow_sha256": {p.name: sha256_file(p) for p in arrows},
        "query_id_column": "function_id",
    }
    return list(ds["source"]), list(ds["decompilation"]), list(ds["function_id"]), info


def library_versions() -> dict[str, str]:
    libs = ("sentence-transformers", "transformers", "torch", "datasets", "numpy")
    return {lib: importlib.metadata.version(lib) for lib in libs}


def truncated_ids(
    tokenizer: Any, texts: Sequence[str], full: Sequence[int], limit: int
) -> dict[int, list[int]]:
    """The ids of each input over ``limit`` tokens, truncated as sentence-transformers does.

    The truncation keeps the end-of-text token, as Transformer.tokenize does input by input.
    """
    out = {}
    for i, n in enumerate(full):
        if n > limit:
            enc = tokenizer([model_input(texts[i])], truncation="longest_first", max_length=limit)
            out[i] = enc["input_ids"][0]
    return out


@contextlib.contextmanager
def efficient_attention() -> Iterator[None]:
    """fp32 attention in O(length) memory: expand the KV heads, use only the efficient kernel.

    transformers asks SDPA for grouped-query attention (``enable_gqa``) when there is no
    padding mask; the memory-efficient kernel does not support that in fp32, so SDPA falls back
    to the math kernel, which builds the full score matrix (4 GiB per head at 32768 tokens).
    Expanding the KV heads first (``repeat_kv``, exact) keeps the efficient kernel usable; the
    kernel choice is pinned so a fallback raises instead of using the math kernel.
    """
    from torch.nn.attention import SDPBackend, sdpa_kernel
    from transformers.integrations import sdpa_attention

    original = sdpa_attention.use_gqa_in_sdpa
    sdpa_attention.use_gqa_in_sdpa = lambda *_a, **_k: False
    try:
        with sdpa_kernel([SDPBackend.EFFICIENT_ATTENTION]):
            yield
    finally:
        sdpa_attention.use_gqa_in_sdpa = original


def reference_plan(
    lengths: Sequence[int], gpu_max_tokens: int, max_tokens: int, max_batch: int
) -> tuple[list[list[int]], list[int]]:
    """GPU batches for inputs up to ``gpu_max_tokens``; longer inputs go to the CPU, shortest first.

    fp32 activations of a long input do not fit in the small GPU share a shared machine leaves,
    so those inputs run one at a time on the CPU (the same fp32 model, as in the parity check).
    """
    short = [i for i, n in enumerate(lengths) if n <= gpu_max_tokens]
    long = sorted(
        (i for i, n in enumerate(lengths) if n > gpu_max_tokens), key=lambda i: lengths[i]
    )
    batches = token_batches([lengths[i] for i in short], max_tokens, max_batch)
    return [[short[j] for j in b] for b in batches], long


def _encode(model: Any, texts: list[str]) -> np.ndarray:
    # eval_ret.py's encode settings.
    return model.encode(
        texts,
        batch_size=len(texts),
        normalize_embeddings=True,
        convert_to_numpy=True,
        show_progress_bar=False,
    )


def embed_reference(
    gpu_model: Any,
    load_cpu_model: Any,
    texts: Sequence[str],
    lengths: Sequence[int],
    plan: tuple[list[list[int]], list[int]],
) -> np.ndarray:
    """The reference vectors: GPU batches first (then the GPU is released), then the CPU tail.

    The GPU runs with the memory-efficient SDPA kernel only (see ``efficient_attention``).
    """
    import torch

    batches, cpu_inputs = plan
    out = np.zeros((len(texts), DIMENSION), dtype=np.float32)
    start = time.monotonic()
    for done, batch in enumerate(batches, 1):
        with efficient_attention():
            out[batch] = _encode(gpu_model, [model_input(texts[i]) for i in batch])
        if done % 200 == 0 or done == len(batches):
            print(f"  GPU batch {done}/{len(batches)} {time.monotonic() - start:.0f}s", flush=True)
    # The model holds reference cycles: collect them so the cache really returns the memory.
    del gpu_model
    gc.collect()
    torch.cuda.empty_cache()
    print("  GPU part done, GPU memory released", flush=True)
    if cpu_inputs:
        cpu_model = load_cpu_model()
        for done, i in enumerate(cpu_inputs, 1):
            out[i] = _encode(cpu_model, [model_input(texts[i])])[0]
            if done % 50 == 0 or done == len(cpu_inputs):
                print(
                    f"  CPU input {done}/{len(cpu_inputs)} ({lengths[i]} tokens)"
                    f" {time.monotonic() - start:.0f}s",
                    flush=True,
                )
    return out


def embed_server(
    server: LlamaServer,
    texts: Sequence[str],
    full_tokens: Sequence[int],
    truncated: dict[int, list[int]],
    limit: int,
) -> tuple[np.ndarray, list[int]]:
    vectors, served = [], []
    start = time.monotonic()
    for i, text in enumerate(texts):
        payload = server_input(text, truncated.get(i, []), full_tokens[i], limit)
        v, n = server.embed(payload)
        vectors.append(v)
        served.append(n)
        if (i + 1) % 5000 == 0:
            print(f"  served {i + 1}/{len(texts)} {time.monotonic() - start:.0f}s", flush=True)
    return np.asarray(vectors, dtype=np.float32), served


def _nvidia_smi(*query: str) -> str:
    return subprocess.run(
        ["nvidia-smi", f"--query-gpu={','.join(query)}", "--format=csv,noheader,nounits"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def run_engine(ns: argparse.Namespace) -> dict[str, Any]:
    engine = ns.engine
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    discard_scores(out, engine)
    max_seq = max_seq_for(engine)

    gpu = pick_gpu(
        _nvidia_smi("index", "name", "memory.total", "memory.used"), int(ns.min_free_gib * 1024)
    )
    os.environ["CUDA_VISIBLE_DEVICES"] = str(gpu["index"])
    # Fewer stranded blocks under the reference's GPU memory cap; set before torch loads CUDA.
    os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
    driver = _nvidia_smi("driver_version").splitlines()[0].strip()
    print(f"{engine}: GPU {gpu['index']} ({gpu['free_mib']} MiB free)", flush=True)

    checkpoint = ns.checkpoint.expanduser().resolve()
    ckpt_sha = sha256_file(checkpoint / "model.safetensors")
    build_manifest = json.loads((ns.build_out / "build-manifest.json").read_text("utf-8"))
    built_from = build_manifest["checkpoint"]["model_safetensors_sha256"]
    if ckpt_sha != built_from:
        raise BenchmarkError(f"checkpoint is {ckpt_sha}, the files were built from {built_from}")

    sources, decomps, ids, test_info = load_test_set(ns.test_set.expanduser().resolve())
    texts = sources + decomps
    n = len(sources)
    probes = load_probes(ns.probes)

    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(str(checkpoint))
    full = [len(x) for x in tokenizer([model_input(t) for t in texts])["input_ids"]]
    probe_tokens = [len(x) for x in tokenizer(probes)["input_ids"]]
    start = time.monotonic()
    run: dict[str, Any] = {
        "engine": engine,
        "max_seq_length": max_seq,
        "gpu": {**gpu, "driver": driver},
        "checkpoint": {"name": checkpoint.name, "model_safetensors_sha256": ckpt_sha},
        "libraries": library_versions(),
        "test_set": test_info,
        "inputs": {
            "trimmed": True,
            "over_max_seq": {
                "source": sum(1 for x in full[:n] if x > max_seq),
                "decompilation": sum(1 for x in full[n:] if x > max_seq),
            },
            "over_2048": sum(1 for x in full if x > PAPER_MAX_SEQ),
            "max_tokens": max(full),
        },
    }
    fingerprint = None

    if engine.startswith("reference"):
        import sentence_transformers
        import torch

        def load(device: str) -> Any:
            model = sentence_transformers.SentenceTransformer(
                str(checkpoint),
                device=device,
                model_kwargs={"attn_implementation": "sdpa", "dtype": torch.float32},
            )
            model.max_seq_length = max_seq
            return model

        torch.set_num_threads(ns.cpu_threads)
        if engine == "reference":
            # The probes' fp32 CPU vectors, the same computation as the stored fingerprint.
            probe_vecs = np.stack([_encode(load("cpu"), [p])[0] for p in probes])
            write_json_atomic(
                out / "probe-reference.json",
                probe_reference(to_float32_lists(probe_vecs), probe_tokens, ckpt_sha, probes),
            )
        total = torch.cuda.get_device_properties(0).total_memory
        torch.cuda.set_per_process_memory_fraction(min(1.0, ns.gpu_mem_gib * 2**30 / total))
        lengths = [min(x, max_seq) for x in full]
        plan = reference_plan(lengths, ns.gpu_max_tokens, ns.batch_tokens, ns.max_batch)
        vectors = embed_reference(load("cuda"), lambda: load("cpu"), texts, lengths, plan)
        run["reference"] = {
            "dtype": "float32",
            "attn_implementation": "sdpa",
            "gpu_sdpa_kernel": "EFFICIENT_ATTENTION, KV heads expanded",
            "gpu_inputs": sum(len(b) for b in plan[0]),
            "cpu_inputs": len(plan[1]),
            "gpu_max_tokens": ns.gpu_max_tokens,
            "batch_tokens": ns.batch_tokens,
            "max_batch": ns.max_batch,
            "cpu_threads": ns.cpu_threads,
            "gpu_mem_cap_gib": ns.gpu_mem_gib,
            "tf32_matmul": bool(torch.backends.cuda.matmul.allow_tf32),
            "peak_gpu_mib": int(torch.cuda.max_memory_allocated() / 2**20),
        }
    else:
        entry = next(e for e in model_entries(build_manifest) if e["quant"] == engine)
        gguf = ns.build_out / entry["name"]
        try:
            verify_file(gguf, entry["sha256"], entry["size"])
        except BuildError as exc:
            raise BenchmarkError(str(exc)) from exc
        probe_ref = load_probe_reference(out / "probe-reference.json", ckpt_sha, probes)
        server_bin, server_info, server_libs = pinned_server(
            ns.pins, ns.cache, variant=CUDA_VARIANT
        )
        log_path = out / f"benchmark-server-{engine}.log"
        # Production settings, plus a CPU thread limit without busy-polling: on a GPU too full
        # for every layer, llama.cpp's automatic fit runs some layers on the CPU, and its
        # default (one polling thread per core) would load the shared machine.
        # -lv 4 only adds log detail: it is where llama.cpp reports the GPU/CPU layer split.
        extra = ("-t", str(ns.server_threads), "--poll", "0", "-lv", "4")
        limit = server_prompt_limit(max_seq)
        server_truncated = truncated_ids(tokenizer, texts, full, limit)
        with LlamaServer(
            server_bin, gguf, log_path, extra_args=extra, library_path=server_libs
        ) as server:
            vectors, served = embed_server(server, texts, full, server_truncated, limit)
            probe_vecs, probe_served = [], []
            for p in probes:
                v, t = server.embed(p)
                probe_vecs.append(v)
                probe_served.append(t)
            command = server.command
        expected = [min(x, limit) for x in full]
        mismatched = [i for i, (a, b) in enumerate(zip(expected, served, strict=True)) if a != b]
        norms = np.linalg.norm(vectors.astype(np.float64), axis=1)
        split = parse_backend_split(log_path.read_text("utf-8", errors="replace"))
        run["server"] = {
            **server_info,
            "command": [Path(c).name if c in (str(server_bin), str(gguf)) else c for c in command],
            "gguf": {"name": entry["name"], "sha256": entry["sha256"], "size": entry["size"]},
            "token_count_mismatches": len(mismatched),
            "token_count_mismatch_ids": mismatch_rows(mismatched, ids),
            "prompt_limit": limit,
            "sent_as_token_ids": len(server_truncated),
            "backend_split": {
                "backend": "llama.cpp CUDA build, automatic fit (hybrid CUDA and CPU layers)",
                **(split or {"gpu_layers": None, "note": "not found in the server log"}),
                "gpu_free_mib_at_start": gpu["free_mib"],
                "extra_flags": list(extra),
            },
            "norm_max_deviation": float(np.max(np.abs(norms - 1.0))),
        }
        fingerprint = fingerprint_cuda(
            engine, probe_ref["vectors"], probe_vecs, probe_ref["tokens"], probe_served
        )
        # Measured on the same hybrid backend as the benchmark, not on CUDA alone.
        fingerprint["backend_split"] = run["server"]["backend_split"]
        print(f"{engine}: fingerprint min cosine {fingerprint['min_cosine']:.7f}", flush=True)

    run["seconds"] = round(time.monotonic() - start, 1)
    # Kept on the machine that holds the test set (it is test-data derived) so ranking can be
    # repeated without re-embedding; delete it with the rest of the work folder.
    np.save(out / f"vectors-{engine}.npy", vectors)
    directions = evaluate(vectors[:n], vectors[n:], ids)
    for d in DIRECTIONS:
        s = directions[d]
        print(f"  {engine} {d}: MRR={s['mrr']:.4f} R@1={s['recall_at_1']:.4f}", flush=True)
    result = {
        "engine": engine,
        "max_seq_length": max_seq,
        "test_rows": n,
        "directions": directions,
        "run": run,
    }
    if fingerprint is not None:
        result["fingerprint_cuda"] = fingerprint
    write_json_atomic(out / f"scores-{engine}.json", result)
    return result


def _engine_provenance(engine: str, run: dict[str, Any]) -> tuple[str, Any, Any]:
    try:
        return (
            run["checkpoint"]["model_safetensors_sha256"],
            run["test_set"]["arrow_sha256"],
            run["test_set"]["rows"],
        )
    except (KeyError, TypeError):
        raise BenchmarkError(
            f"scores-{engine}.json records no checkpoint or test set; rerun that engine"
        ) from None


def check_provenance(runs: dict[str, dict[str, Any]], build_manifest: dict[str, Any]) -> None:
    """Every engine's scores must come from one run: the checkpoint the GGUF files were built
    from, one test set (same arrow files, same rows) and, for the GGUF engines, exactly the
    files in ``build_manifest``. A scores file left over from another run is refused."""
    checkpoint = build_manifest["checkpoint"]["model_safetensors_sha256"]
    built = {e["quant"]: e for e in model_entries(build_manifest)}
    test_set = None
    for engine in ENGINES:
        ckpt, arrows, rows = _engine_provenance(engine, runs.get(engine, {}))
        if ckpt != checkpoint:
            raise BenchmarkError(
                f"{engine} was scored with checkpoint {ckpt}, the files were built from"
                f" {checkpoint}; rerun that engine"
            )
        if test_set is None:
            test_set = (arrows, rows)
        elif (arrows, rows) != test_set:
            raise BenchmarkError(f"{engine} was scored on another test set; rerun that engine")
        if engine in GGUF_ENGINES:
            gguf = runs[engine].get("server", {}).get("gguf") or {}
            want = built[engine]
            got = tuple(gguf.get(k) for k in ("name", "sha256", "size"))
            if got != (want["name"], want["sha256"], want["size"]):
                raise BenchmarkError(
                    f"{engine} was scored with GGUF {got[0]} ({got[1]}), not the built"
                    f" {want['name']} ({want['sha256']}); rerun that engine"
                )


def discard_scores(out: Path, engine: str) -> None:
    """Remove an engine's earlier scores so a failed rerun cannot leave them behind."""
    (out / f"scores-{engine}.json").unlink(missing_ok=True)


def assemble_out(out: Path, build_out: Path) -> dict[str, Any]:
    scores = {}
    for engine in ENGINES:
        path = out / f"scores-{engine}.json"
        if path.is_file():
            scores[engine] = json.loads(path.read_text("utf-8"))
    fingerprints = {
        e: scores[e].pop("fingerprint_cuda")
        for e in GGUF_ENGINES
        if "fingerprint_cuda" in scores.get(e, {})
    }
    run = {e: scores[e].pop("run") for e in scores}
    report = assemble(scores, fingerprints, run)
    build_manifest = json.loads((build_out / "build-manifest.json").read_text("utf-8"))
    check_provenance(run, build_manifest)
    write_json_atomic(out / "benchmark.json", report)
    return report


# ---- command ----


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-benchmark", description="Retrieval benchmark of the reference and both GGUF files."
    )
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="embed and rank the test split with one engine")
    r.add_argument("--engine", choices=ENGINES, required=True)
    r.add_argument("--test-set", type=Path, required=True, help="datasets folder of the test split")
    r.add_argument("--checkpoint", type=Path, required=True, help="sentence-transformers folder")
    r.add_argument("--out", type=Path, default=PROJECT_DIR / "out", help="scores go here")
    r.add_argument(
        "--build-out", type=Path, default=None, help="build-manifest.json and GGUFs (default: OUT)"
    )
    r.add_argument("--probes", type=Path, default=PROBES_PATH)
    r.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    r.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    r.add_argument("--min-free-gib", type=float, default=5.0, help="GPU memory needed to start")
    r.add_argument("--gpu-mem-gib", type=float, default=5.0, help="reference GPU memory cap")
    r.add_argument("--batch-tokens", type=int, default=4096, help="reference padded GPU batch")
    r.add_argument("--max-batch", type=int, default=64, help="reference inputs per GPU batch")
    r.add_argument(
        "--gpu-max-tokens", type=int, default=4096, help="longer reference inputs run on the CPU"
    )
    r.add_argument("--cpu-threads", type=int, default=32, help="reference CPU threads")
    r.add_argument("--server-threads", type=int, default=4, help="llama-server CPU threads")
    a = sub.add_parser("assemble", help="combine the engines' scores into benchmark.json")
    a.add_argument("--out", type=Path, default=PROJECT_DIR / "out")
    a.add_argument(
        "--build-out",
        type=Path,
        default=None,
        help="build-manifest.json the scores must match (default: OUT)",
    )
    ns = p.parse_args(argv)
    if ns.build_out is None:
        ns.build_out = ns.out
    # Resolved once here: a quoted ~ or a relative path means the same folder everywhere.
    ns.out = ns.out.expanduser().resolve()
    ns.build_out = ns.build_out.expanduser().resolve()
    if hasattr(ns, "cache"):
        ns.cache = cache_arg(p, ns.cache)
    return ns


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        if ns.command == "run":
            with run_folders_removed():
                run_engine(ns)
        else:
            report = assemble_out(ns.out, ns.build_out)
            d = report["decision"]
            print(
                f"default {d['default']}: {d['reason']}"
                f" (F16 {d['mrr_f16']:.4f}, Q8_0 {d['mrr_q8']:.4f})"
            )
    except (ArtifactError, PinsError, OSError) as exc:
        print(f"benchmark: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        traceback.print_exc()
        print(f"benchmark: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())
