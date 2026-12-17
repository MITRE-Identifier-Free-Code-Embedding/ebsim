"""Check each built GGUF file against the fp32 sentence-transformers reference.

Every corpus function and every fixed query is embedded twice: by the reference model
(sentence-transformers, fp32, ``max_seq_length`` 32768) and by the pinned ``llama-server``
serving one GGUF file (embedding mode, last-token pooling, ``-c 32768``), sent one input per
request in EBSim's request shape. Both sides embed the same model input (``model_input``:
surrounding whitespace stripped, as sentence-transformers does). Per-input cosine (mean,
minimum) and top-1 and top-10 agreement on the queries are compared with the agreed thresholds;
the command fails when any file misses them. Results go to ``out/parity.json`` (``--result``).

For engine measurements, ``--server-arg`` appends flags after the production ones (llama-server
uses the last occurrence of a flag), and ``--max-tokens N`` sends inputs over N tokens as token
ids cut the reference's way to N (end-of-text kept). Cut inputs are listed under ``cut_inputs``
with their cosine and left out of every threshold (``top1_excluded`` names the queries the
top-1 check skips because of them).

The statistics and threshold checks are pure functions, unit-tested on synthetic vectors; the
model and the server are only touched by ``main``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import socket
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from collections.abc import Collection, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

from model_artifacts.build import (
    CONTEXT_LENGTH,
    DEFAULT_CACHE,
    PROJECT_DIR,
    BuildError,
    PinsError,
    Runner,
    extract,
    fetch,
    host_platform,
    load_pins,
    part_folders,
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
    find_one,
    model_entries,
    write_json_atomic,
)

LONG_INPUT_TOKENS = 2048  # the paper's setting; longer inputs are reported separately
QUERY_COUNT = 50
TOP_K = 10
PORTS = range(8020, 8030)
RESERVED_PORTS = (8000, 8011)  # an unrelated process and the shared manual-check server


@dataclass(frozen=True)
class Thresholds:
    min_cosine: float
    min_top1_kept: int | None  # of QUERY_COUNT queries; None means not checked


THRESHOLDS: dict[str, Thresholds] = {
    "F16": Thresholds(min_cosine=0.9999, min_top1_kept=None),
    "Q8_0": Thresholds(min_cosine=0.999, min_top1_kept=48),
}
assert tuple(THRESHOLDS) == QUANTS  # one threshold per built file, in the same order


def server_prompt_limit(ctx: int) -> int:
    """The longest prompt llama-server embeds with context ``ctx``.

    It refuses a prompt of ``ctx`` tokens or more ("exceeds the available context size"), so
    an input the reference truncates to 32768 tokens goes to the server truncated to 32767.
    """
    return ctx - 1


SERVER_PROMPT_LIMIT = server_prompt_limit(CONTEXT_LENGTH)  # 32767 with -c 32768


def check_prompt_lengths(tokens: Sequence[int]) -> None:
    """Refuse inputs llama-server would reject: parity sends every input whole."""
    over = [i for i, n in enumerate(tokens) if n > SERVER_PROMPT_LIMIT]
    if over:
        raise ParityError(
            f"{len(over)} inputs exceed {SERVER_PROMPT_LIMIT} tokens, the most llama-server"
            f" accepts with -c {CONTEXT_LENGTH}; rebuild the corpus"
        )


def model_input(text: str) -> str:
    """The text the reference model actually embeds.

    sentence-transformers strips surrounding whitespace before tokenizing
    (``models.Transformer.tokenize``); llama-server embeds what it is sent. Ghidra's pseudo-C
    starts with a newline and ends with two, so the raw payload drifts to cosine 0.978 on short
    functions. Every input sent to llama-server, and every token count, uses this rule.
    """
    return text.strip()


def request_body(text: str | list[int]) -> dict[str, Any]:
    """One embedding request in the shape EBSim sends, carrying the model input.

    A list of token ids is sent as is (the benchmark's over-long inputs, already truncated
    exactly as the reference truncated them).
    """
    payload = model_input(text) if isinstance(text, str) else [int(t) for t in text]
    return {"model": "parity", "input": payload, "truncate_prompt_tokens": -1}


# The libraries that compute the reference vectors; a new version means new vectors.
REFERENCE_LIBRARIES = ("sentence_transformers", "transformers", "torch")


def reference_versions() -> dict[str, str]:
    """Installed versions of the reference libraries, without importing them."""
    try:
        return {
            lib: importlib.metadata.version(lib.replace("_", "-")) for lib in REFERENCE_LIBRARIES
        }
    except importlib.metadata.PackageNotFoundError as exc:
        raise ParityError(f"{exc.name} is not installed; run with `uv run --group parity`") from exc


def reference_key(
    texts: Sequence[str], checkpoint_sha256: str, device: str, versions: dict[str, str]
) -> str:
    """Cache key for reference vectors: texts, checkpoint, device, context and library versions."""
    missing = [lib for lib in REFERENCE_LIBRARIES if lib not in versions]
    if missing:
        raise ValueError(f"reference cache key needs the version of {', '.join(missing)}")
    h = hashlib.sha256()
    pinned = [versions[lib] for lib in REFERENCE_LIBRARIES]
    h.update(json.dumps([checkpoint_sha256, device, CONTEXT_LENGTH, pinned]).encode())
    for t in texts:
        data = t.encode("utf-8")
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()


class ParityError(ArtifactError):
    """The parity check cannot run (as opposed to running and failing a threshold)."""


# ---- statistics ----


def rowwise_cosine(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Cosine between row i of ``a`` and row i of ``b``; vectors need not be normalized."""
    a = np.asarray(a, dtype=np.float64)
    b = np.asarray(b, dtype=np.float64)
    if a.shape != b.shape or a.ndim != 2:
        raise ValueError(f"vector shape differs: {a.shape} and {b.shape}")
    na = np.linalg.norm(a, axis=1)
    nb = np.linalg.norm(b, axis=1)
    if np.any(na == 0) or np.any(nb == 0):
        raise ValueError("cannot compare a zero vector")
    return np.einsum("ij,ij->i", a, b) / (na * nb)


def cosine_summary(cos: np.ndarray, tokens: Sequence[int], ids: Sequence[str]) -> dict[str, Any]:
    """Mean and minimum cosine overall and over inputs longer than ``LONG_INPUT_TOKENS``."""
    cos = np.asarray(cos, dtype=np.float64)
    if not (len(cos) == len(tokens) == len(ids)) or len(cos) == 0:
        raise ValueError(
            f"length differs: {len(cos)} cosines, {len(tokens)} token counts, {len(ids)} ids"
        )
    long_mask = np.asarray(tokens) > LONG_INPUT_TOKENS
    long_cos = cos[long_mask]
    i = int(np.argmin(cos))
    return {
        "n": len(cos),
        "mean": float(cos.mean()),
        "min": float(cos[i]),
        "min_id": ids[i],
        "long": {
            "n": int(long_mask.sum()),
            "mean": float(long_cos.mean()) if len(long_cos) else None,
            "min": float(long_cos.min()) if len(long_cos) else None,
        },
    }


def top_k(queries: np.ndarray, corpus: np.ndarray, k: int) -> np.ndarray:
    """Indices of the ``k`` corpus rows most cosine-similar to each query, best first.

    Ties keep the lower index first, so equal scores rank the same way on both sides.
    """
    if k > len(corpus):
        raise ValueError(f"k={k} is larger than the corpus ({len(corpus)} rows)")
    q = np.asarray(queries, dtype=np.float64)
    c = np.asarray(corpus, dtype=np.float64)
    q = q / np.linalg.norm(q, axis=1, keepdims=True)
    c = c / np.linalg.norm(c, axis=1, keepdims=True)
    scores = q @ c.T
    return np.argsort(-scores, axis=1, kind="stable")[:, :k]


@dataclass(frozen=True)
class Agreement:
    top1_kept: int
    queries: int
    top10_mean: float  # mean over queries of |reference top-10 & candidate top-10| / 10
    top1_lost: list[int]  # indices of queries whose top-1 changed


def agreement(
    ref_queries: np.ndarray,
    ref_corpus: np.ndarray,
    cand_queries: np.ndarray,
    cand_corpus: np.ndarray,
    k: int = TOP_K,
) -> Agreement:
    """How far the candidate's rankings keep the reference's, query by query.

    Each side ranks its own corpus vectors with its own query vectors, as a search would.
    """
    if len(ref_queries) != len(cand_queries):
        raise ValueError(
            f"query count differs: reference {len(ref_queries)}, candidate {len(cand_queries)}"
        )
    if len(ref_corpus) != len(cand_corpus):
        raise ValueError(
            f"corpus size differs: reference {len(ref_corpus)}, candidate {len(cand_corpus)}"
        )
    ref = top_k(ref_queries, ref_corpus, k)
    cand = top_k(cand_queries, cand_corpus, k)
    lost = [i for i in range(len(ref)) if ref[i, 0] != cand[i, 0]]
    overlap = [len(set(ref[i]) & set(cand[i])) / k for i in range(len(ref))]
    return Agreement(
        top1_kept=len(ref) - len(lost),
        queries=len(ref),
        top10_mean=float(np.mean(overlap)),
        top1_lost=lost,
    )


def check_thresholds(
    quant: str, min_cosine: float, agree: Agreement, excluded: Collection[int] = ()
) -> list[str]:
    """Failures of one file against the agreed thresholds; empty when it passes.

    Queries in ``excluded`` (indices) are left out of the top-1 check, and the number of
    top-1 changes the threshold allows stays the same: at most ``QUERY_COUNT -
    min_top1_kept`` among the queries checked.
    """
    if quant not in THRESHOLDS:
        raise ValueError(f"no agreed thresholds for {quant}")
    if agree.queries != QUERY_COUNT:
        raise ValueError(f"thresholds are agreed for {QUERY_COUNT} queries, got {agree.queries}")
    t = THRESHOLDS[quant]
    failures = []
    if math.isnan(min_cosine) or not min_cosine >= t.min_cosine:
        failures.append(f"minimum cosine {min_cosine} is below {t.min_cosine}")
    if t.min_top1_kept is not None:
        left_out = set(excluded)
        lost = set(agree.top1_lost)
        checked = agree.queries - len(left_out)
        kept = agree.top1_kept - len(left_out - lost)
        needed = t.min_top1_kept - len(left_out)
        if kept < needed:
            scope = (
                f"{checked} checked queries ({len(left_out)} left out: cut inputs)"
                if left_out
                else f"{agree.queries} queries"
            )
            failures.append(f"top-1 kept on {kept} of {scope}, needs at least {needed}")
    return failures


def overall_passed(results: Sequence[dict[str, Any]]) -> bool:
    """True only when every quantization with thresholds was compared, once, and passed."""
    quants = [r["quant"] for r in results]
    if sorted(quants) != sorted(THRESHOLDS):
        return False
    return all(r["passed"] for r in results)


def gate_token_counts(
    result: dict[str, Any],
    ids: Sequence[str],
    ref_tokens: Sequence[int],
    server_tokens: Sequence[int],
) -> dict[str, Any]:
    """Fail the file when the server tokenized any input differently from the reference.

    A different count means the server embedded different text (whitespace, truncation), so
    its vectors are not comparable whatever their cosine.
    """
    mismatched = [i for i, a, b in zip(ids, ref_tokens, server_tokens, strict=True) if a != b]
    gated = {**result, "token_count_mismatches": mismatched}
    if mismatched:
        gated["failures"] = [
            *result["failures"],
            f"server token counts differ from the reference on {len(mismatched)} inputs:"
            f" {', '.join(mismatched)}",
        ]
        gated["passed"] = False
    return gated


def top1_touched_by_cut(
    ref_queries: np.ndarray,
    ref_corpus: np.ndarray,
    cand_queries: np.ndarray,
    cand_corpus: np.ndarray,
    corpus_ids: Sequence[str],
    query_ids: Sequence[str],
    cut: Collection[str],
) -> list[int]:
    """Queries whose top-1 a cut input decides: the query itself, or either side's top-1."""
    if not cut:
        return []
    ref_top = top_k(ref_queries, ref_corpus, 1)[:, 0]
    cand_top = top_k(cand_queries, cand_corpus, 1)[:, 0]
    return [
        i
        for i, q in enumerate(query_ids)
        if q in cut or corpus_ids[ref_top[i]] in cut or corpus_ids[cand_top[i]] in cut
    ]


def compare(
    quant: str,
    *,
    ref_corpus: np.ndarray,
    ref_queries: np.ndarray,
    cand_corpus: np.ndarray,
    cand_queries: np.ndarray,
    corpus_ids: Sequence[str],
    query_ids: Sequence[str],
    corpus_tokens: Sequence[int],
    query_tokens: Sequence[int],
    cut_ids: Collection[str] = (),
) -> dict[str, Any]:
    """The parity result for one file: statistics, threshold failures and per-input cosines.

    Inputs in ``cut_ids`` reached the server cut short (``--max-tokens``), so their vectors are
    not comparable with the full-length reference: they are listed under ``cut_inputs`` and
    left out of every threshold. The cosine statistics skip them; the top-1 check skips each
    query that was cut or whose reference or served top-1 is a cut input (``top1_excluded``).
    The reported rankings still use every vector as served, as a search would.
    """
    ref_all = np.vstack([ref_corpus, ref_queries])
    cand_all = np.vstack([cand_corpus, cand_queries])
    ids = [*corpus_ids, *query_ids]
    tokens = [*corpus_tokens, *query_tokens]
    cos = rowwise_cosine(ref_all, cand_all)
    cut = set(cut_ids)
    kept = [i for i, x in enumerate(ids) if x not in cut]
    summary = cosine_summary(cos[kept], [tokens[i] for i in kept], [ids[i] for i in kept])
    agree = agreement(ref_queries, ref_corpus, cand_queries, cand_corpus, k=TOP_K)
    excluded = top1_touched_by_cut(
        ref_queries, ref_corpus, cand_queries, cand_corpus, corpus_ids, query_ids, cut
    )
    failures = check_thresholds(quant, summary["min"], agree, excluded)
    norms = np.linalg.norm(np.asarray(cand_all, dtype=np.float64), axis=1)
    return {
        "quant": quant,
        "passed": not failures,
        "failures": failures,
        "thresholds": asdict(THRESHOLDS[quant]),
        "cosine": summary,
        "queries": agree.queries,
        "top1_kept": agree.top1_kept,
        "top1_lost": [query_ids[i] for i in agree.top1_lost],
        "top1_excluded": [query_ids[i] for i in excluded],
        "top10_agreement": agree.top10_mean,
        "norm_max_deviation": float(np.max(np.abs(norms - 1.0))),
        "per_input": [
            {"id": i, "tokens": int(n), "cosine": float(c)}
            for i, n, c in zip(ids, tokens, cos, strict=True)
        ],
        "cut_inputs": [
            {"id": i, "tokens": int(n), "cosine": float(c)}
            for i, n, c in zip(ids, tokens, cos, strict=True)
            if i in cut
        ],
    }


# ---- llama-server ----


def server_command(
    server_bin: str, gguf: str, port: int, extra_args: Sequence[str] = ()
) -> list[str]:
    """The production embedding settings: one slot holding the whole 32768-token context.

    ``extra_args`` (for example CPU thread limits on a shared machine) go after them.
    """
    ctx = str(CONTEXT_LENGTH)
    return [
        server_bin,
        "-m",
        gguf,
        "--embedding",
        "--pooling",
        "last",
        "-c",
        ctx,
        "-b",
        ctx,
        "-ub",
        ctx,
        "-np",
        "1",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--no-webui",
        *extra_args,
    ]


def _check_ports(ports: Sequence[int]) -> None:
    for port in ports:
        if port in RESERVED_PORTS:
            raise ValueError(f"port {port} is reserved (8000 and 8011 are never used)")


def _can_bind(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _port_range(ports: Sequence[int]) -> str:
    return f"{min(ports)}-{max(ports)}" if ports else "(none)"


def free_port(ports: Sequence[int] = PORTS) -> int:
    """The first port in ``ports`` that can be bound now; never a reserved one."""
    _check_ports(ports)
    for port in ports:
        if _can_bind(port):
            return port
    raise ParityError(f"no free port in {_port_range(ports)}")


# What llama-server logs once it owns its port, and when another process got there first.
LISTENING = "listening on http://127.0.0.1:{port}"
BIND_FAILED = "couldn't bind HTTP server socket"


def _post(url: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(
        url, json.dumps(body).encode("utf-8"), {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


class LlamaServer:
    """One ``llama-server`` process serving one GGUF file; always stopped on exit."""

    def __init__(
        self,
        server_bin: Path,
        gguf: Path,
        log_path: Path,
        ready_timeout: float = 600,
        ports: Sequence[int] = PORTS,
        extra_args: Sequence[str] = (),
        library_path: Sequence[Path] = (),
    ) -> None:
        _check_ports(ports)
        self.extra_args = tuple(extra_args)
        self.library_path = list(library_path)  # from pinned_server: the parts' folders
        self.server_bin = str(server_bin)
        self.gguf = str(gguf)
        self.ports = list(ports)
        self.log_path = log_path
        self.ready_timeout = ready_timeout
        self.port: int | None = None
        self.command: list[str] = []
        self.base = ""
        self.proc: subprocess.Popen[bytes] | None = None
        self._log: Any = None

    def __enter__(self) -> LlamaServer:
        """Start on the first port in range that the server itself manages to bind.

        A port that looks free can be taken before llama-server binds it; the server then
        logs a bind failure and exits, and the next port is tried. Ready means /health
        answers and this process's own log says it listens on the port.
        """
        self._log = open(self.log_path, "wb")
        try:
            for port in self.ports:
                if not _can_bind(port):
                    continue
                if self._start(port):
                    return self
            raise ParityError(f"no free port in {_port_range(self.ports)}; see {self.log_path}")
        except BaseException:
            # A with-block's __exit__ does not run when __enter__ raises: stop the server here.
            self.__exit__()
            raise

    def _start(self, port: int) -> bool:
        """Run the server on ``port``; False when another process won the port first."""
        self.port = port
        self.command = server_command(self.server_bin, self.gguf, port, self.extra_args)
        self.base = f"http://127.0.0.1:{port}"
        print(f"+ {' '.join(self.command)}", flush=True)
        self._log_start = self._log.tell()
        self.proc = subprocess.Popen(
            self.command,
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env=server_env(self.library_path, os.environ),
        )
        return self._wait_ready()

    def _own_log(self) -> str:
        self._log.flush()
        with open(self.log_path, "rb") as f:
            f.seek(self._log_start)
            return f.read().decode("utf-8", "replace")

    def _wait_ready(self) -> bool:
        assert self.proc is not None and self.port is not None
        listening = LISTENING.format(port=self.port)
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                if BIND_FAILED in self._own_log():
                    return False
                raise ParityError(
                    f"llama-server exited ({self.proc.returncode}); see {self.log_path}"
                )
            if listening in self._own_log():
                try:
                    with urllib.request.urlopen(f"{self.base}/health", timeout=5) as r:
                        if r.status == 200:
                            return True
                except (urllib.error.URLError, ConnectionError, TimeoutError):
                    pass
            time.sleep(0.5)
        raise ParityError(f"llama-server did not become ready; see {self.log_path}")

    def __exit__(self, *exc: object) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self._log is not None:
            self._log.close()

    def embed(self, text: str | list[int]) -> tuple[list[float], int]:
        """One input as the model input (or token ids); returns the vector and prompt tokens."""
        try:
            r = _post(f"{self.base}/v1/embeddings", request_body(text), timeout=1800)
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:500].decode("utf-8", "replace")
            raise ParityError(f"llama-server refused an input ({exc.code}): {detail}") from exc
        return r["data"][0]["embedding"], int(r["usage"]["prompt_tokens"])


def cut_token_ids(
    checkpoint: Path, texts: Sequence[str], tokens: Sequence[int], limit: int
) -> dict[int, list[int]]:
    """The ids of each input over ``limit`` tokens, cut the reference's way (end-of-text kept)."""
    from transformers import AutoTokenizer

    # benchmark imports this module, so its truncation is imported here, not at the top.
    from model_artifacts.benchmark import truncated_ids

    tokenizer = AutoTokenizer.from_pretrained(str(checkpoint))
    return truncated_ids(tokenizer, texts, tokens, limit)


def server_payloads(
    texts: Sequence[str], tokens: Sequence[int], cut: dict[int, list[int]], limit: int
) -> list[str | list[int]]:
    """Per input: the model input, or the cut ids of an input over ``limit``."""
    from model_artifacts.benchmark import server_input

    return [server_input(t, cut.get(i, []), tokens[i], limit) for i, t in enumerate(texts)]


def expected_server_tokens(tokens: Sequence[int], max_tokens: int | None) -> list[int]:
    """The prompt tokens the server should report: the reference's, capped at ``max_tokens``."""
    return [n if max_tokens is None else min(n, max_tokens) for n in tokens]


def server_log_path(result: Path, quant: str) -> Path:
    """The server log of one file, next to the result (``parity-server-<quant>.log`` by default)."""
    return result.with_name(f"{result.stem}-server-{quant}.log")


def result_path(ns: argparse.Namespace) -> Path:
    """Where the verdict goes: ``--result``, else ``OUT/parity.json``."""
    path = ns.result if ns.result is not None else ns.out / "parity.json"
    return path.expanduser().resolve()


def library_path(os_name: str, tree: Path, parts: Sequence[Path]) -> list[Path]:
    """The folders a server's process must find its parts' libraries in, per the manifest's
    parts contract: on Linux each part's unpacked top folder (the server's libraries look only
    beside themselves, ``RUNPATH $ORIGIN``); on Windows the parts are flat beside the binary and
    on macOS there are none, so nothing is added."""
    return part_folders(tree, parts) if os_name == "linux" else []


def server_env(folders: Sequence[Path], base: Mapping[str, str]) -> dict[str, str] | None:
    """``base`` with ``folders`` prepended to ``LD_LIBRARY_PATH``, so the bundled CUDA runtime
    comes before any system CUDA; None (inherit ``base`` as is) when there are no folders."""
    if not folders:
        return None
    env = dict(base)
    paths = [str(f) for f in folders]
    if env.get("LD_LIBRARY_PATH"):
        paths.append(env["LD_LIBRARY_PATH"])
    env["LD_LIBRARY_PATH"] = os.pathsep.join(paths)
    return env


def pinned_server(
    pins_path: Path, cache: Path, variant: str = "cpu"
) -> tuple[Path, dict[str, Any], list[Path]]:
    """The pinned ``llama-server`` for this machine, from just-verified release assets, its
    record, and the library path to start it with (``LlamaServer(library_path=...)``).

    A build with parts (a CUDA build and its CUDA runtime) gets all of them in one tree; on
    Linux the parts' top folders go first on ``LD_LIBRARY_PATH`` (``library_path``).
    """
    pins = load_pins(pins_path)
    lc = pins.llama_cpp
    os_name, arch = host_platform()
    asset = pins.server_for(os_name, arch, variant)
    tag_cache = cache / lc.tag
    archive = fetch(
        Runner(),
        f"{lc.release_url}/{asset.asset}",
        tag_cache / asset.asset,
        asset.sha256,
        asset.size,
    )
    # The server's parts (the CUDA runtime of a CUDA build) are unpacked beside it, in order.
    parts = [
        (
            fetch(Runner(), f"{lc.release_url}/{p.asset}", tag_cache / p.asset, p.sha256, p.size),
            p.sha256,
        )
        for p in asset.parts
    ]
    root = extract(
        archive, tag_cache / f"bin-{os_name}-{arch}-{asset.variant}", asset.sha256, parts
    )
    exe = ".exe" if os_name == "windows" else ""
    server = find_one(root, f"llama-server{exe}")
    folders = library_path(os_name, root, [path for path, _ in parts])
    version = Runner().run(
        [str(server), "--version"],
        capture=True,
        include_stderr=True,
        env=server_env(folders, os.environ),
    )
    return server, {"tag": lc.tag, "asset": asdict(asset), "version": version.strip()}, folders


# ---- reference ----


def reference_embed(
    checkpoint: Path, texts: list[str], device: str
) -> tuple[np.ndarray, list[int], dict[str, Any]]:
    """fp32 sentence-transformers vectors (normalized by the model's own module), token counts."""
    import sentence_transformers
    import torch
    import transformers

    model = sentence_transformers.SentenceTransformer(
        str(checkpoint), device=device, model_kwargs={"dtype": torch.float32}
    )
    model.max_seq_length = CONTEXT_LENGTH
    tok = model.tokenizer
    ids = [tok(model_input(t), add_special_tokens=True)["input_ids"] for t in texts]
    tokens = [len(x) for x in ids]
    # The model input rule must be exactly what the reference tokenizes, input by input.
    for i, t in enumerate(texts):
        seen = model.tokenize([t])["input_ids"][0].tolist()
        if seen != ids[i]:
            raise ParityError(f"model_input() differs from what sentence-transformers embeds: {i}")
    check_prompt_lengths(tokens)
    vectors = np.zeros((len(texts), model.get_sentence_embedding_dimension()), dtype=np.float32)
    order = sorted(range(len(texts)), key=lambda i: tokens[i])
    for done, i in enumerate(order, 1):
        vectors[i] = model.encode([texts[i]], batch_size=1, convert_to_numpy=True)[0]
        if done % 25 == 0 or tokens[i] > 8192:
            print(f"reference {done}/{len(texts)} ({tokens[i]} tokens)", flush=True)
    info = {
        "checkpoint": checkpoint.name,
        "device": device,
        "dtype": "float32",
        "max_seq_length": model.max_seq_length,
        "modules": [type(m).__name__ for m in model],
        "sentence_transformers": sentence_transformers.__version__,
        "transformers": transformers.__version__,
        "torch": torch.__version__,
    }
    return vectors, tokens, info


def cached_reference(
    cache_path: Path, key: str, compute: Any
) -> tuple[np.ndarray, list[int], dict[str, Any]]:
    """Reuse reference vectors computed for the same corpus, checkpoint and settings.

    The token counts are checked against the server's prompt limit on both paths, so a cache
    written before the 32767 cap still stops parity before any server starts.
    """
    if cache_path.is_file():
        with np.load(cache_path, allow_pickle=False) as z:
            if str(z["key"]) == key:
                print(f"reference vectors reused from {cache_path}", flush=True)
                info = json.loads(str(z["info"]))
                tokens = [int(n) for n in z["tokens"]]
                check_prompt_lengths(tokens)
                return z["vectors"], tokens, info
    vectors, tokens, info = compute()
    check_prompt_lengths(tokens)
    tmp = cache_path.with_name(cache_path.name + ".part")
    with open(tmp, "wb") as f:
        np.savez(
            f,
            key=np.array(key),
            vectors=vectors,
            tokens=np.array(tokens),
            info=np.array(json.dumps(info)),
        )
    os.replace(tmp, cache_path)
    return vectors, tokens, info


# ---- command ----


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def load_corpus(corpus_dir: Path) -> tuple[list[dict], list[dict], dict[str, Any]]:
    """The corpus and queries, checked against the checksums ``corpus`` recorded."""
    info_path = corpus_dir / "corpus-info.json"
    if not info_path.is_file():
        raise ParityError(f"no {info_path}; run ma-corpus first")
    info = json.loads(info_path.read_text(encoding="utf-8"))
    for name in ("corpus.jsonl", "queries.jsonl"):
        try:
            verify_file(corpus_dir / name, info["files"][name])
        except BuildError as exc:
            raise ParityError(str(exc)) from exc
    functions = _read_jsonl(corpus_dir / "corpus.jsonl")
    queries = _read_jsonl(corpus_dir / "queries.jsonl")
    if len(queries) != QUERY_COUNT:
        raise ParityError(f"corpus has {len(queries)} queries, the thresholds need {QUERY_COUNT}")
    return functions, queries, info


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-parity", description="Compare each built GGUF file with the fp32 reference."
    )
    p.add_argument("--checkpoint", type=Path, required=True, help="sentence-transformers folder")
    p.add_argument(
        "--out",
        type=Path,
        default=PROJECT_DIR / "out",
        help="build output folder with build-manifest.json (default: %(default)s)",
    )
    p.add_argument("--corpus", type=Path, default=None, help="corpus folder (default: OUT/corpus)")
    p.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    p.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    p.add_argument("--device", default="cpu", help="reference device: cpu or mps (default: cpu)")
    p.add_argument(
        "--server-arg",
        action="append",
        default=[],
        metavar="ARG",
        help="one llama-server argument appended after the production flags (repeatable;"
        " write --server-arg=-fa for a value starting with a dash)",
    )
    p.add_argument(
        "--result",
        type=Path,
        default=None,
        help="where to write the verdict (default: OUT/parity.json); server logs go next to it",
    )
    p.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        metavar="N",
        help="send inputs over N tokens as ids cut to N, left out of the cosine threshold",
    )
    ns = p.parse_args(argv)
    ns.cache = cache_arg(p, ns.cache)
    if ns.max_tokens is not None and not 1 <= ns.max_tokens <= SERVER_PROMPT_LIMIT:
        p.error(f"--max-tokens must be between 1 and {SERVER_PROMPT_LIMIT}")
    return ns


def run(ns: argparse.Namespace) -> dict[str, Any]:
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    result_file = result_path(ns)
    # Checked before the reference step, which can take half an hour on a cache miss.
    if not result_file.parent.is_dir():
        raise ParityError(f"--result folder {result_file.parent} does not exist")
    corpus_dir = (ns.corpus or out / "corpus").expanduser().resolve()
    checkpoint = ns.checkpoint.expanduser().resolve()
    manifest_path = out / "build-manifest.json"
    if not manifest_path.is_file():
        raise ParityError(f"no {manifest_path}; run ma-build first")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    # Exactly the files the thresholds cover, checked before any server starts.
    models = model_entries(manifest)

    # The reference must be the checkpoint the files were built from.
    ckpt_sha = sha256_file(checkpoint / "model.safetensors")
    built_from = manifest["checkpoint"]["model_safetensors_sha256"]
    if ckpt_sha != built_from:
        raise ParityError(f"checkpoint is {ckpt_sha}, the files were built from {built_from}")

    functions, queries, corpus_info = load_corpus(corpus_dir)
    texts = [f["text"] for f in functions] + [q["text"] for q in queries]
    n_corpus = len(functions)

    key = reference_key(texts, ckpt_sha, ns.device, reference_versions())
    ref, ref_tokens, ref_info = cached_reference(
        out / "parity-reference.npz",
        key,
        lambda: reference_embed(checkpoint, texts, ns.device),
    )
    ref_norms = np.linalg.norm(ref.astype(np.float64), axis=1)
    ids = [f["id"] for f in functions] + [q["id"] for q in queries]

    max_tokens = ns.max_tokens
    limit = SERVER_PROMPT_LIMIT if max_tokens is None else max_tokens
    cut = {} if max_tokens is None else cut_token_ids(checkpoint, texts, ref_tokens, max_tokens)
    payloads = server_payloads(texts, ref_tokens, cut, limit)
    if len(cut) == len(texts):
        raise ParityError(
            f"every input is over --max-tokens {max_tokens}; no vector is left to compare"
        )
    cut_ids = [ids[i] for i in sorted(cut)]

    server_bin, server_info, server_libs = pinned_server(ns.pins, ns.cache)
    results = []
    for entry in models:
        gguf = out / entry["name"]
        # Measure the exact bytes the manifest describes, right before serving them.
        try:
            verify_file(gguf, entry["sha256"], entry["size"])
        except BuildError as exc:
            raise ParityError(str(exc)) from exc
        log_path = server_log_path(result_file, entry["quant"])
        vectors, server_tokens = [], []
        with LlamaServer(
            server_bin, gguf, log_path, extra_args=ns.server_arg, library_path=server_libs
        ) as server:
            for done, payload in enumerate(payloads, 1):
                v, n = server.embed(payload)
                vectors.append(v)
                server_tokens.append(n)
                if done % 50 == 0:
                    print(f"{entry['quant']} {done}/{len(texts)}", flush=True)
            command = server.command
        cand = np.asarray(vectors, dtype=np.float64)
        result = compare(
            entry["quant"],
            ref_corpus=ref[:n_corpus],
            ref_queries=ref[n_corpus:],
            cand_corpus=cand[:n_corpus],
            cand_queries=cand[n_corpus:],
            corpus_ids=ids[:n_corpus],
            query_ids=ids[n_corpus:],
            corpus_tokens=ref_tokens[:n_corpus],
            query_tokens=ref_tokens[n_corpus:],
            cut_ids=cut_ids,
        )
        expected = expected_server_tokens(ref_tokens, max_tokens)
        result = gate_token_counts(result, ids, expected, server_tokens)
        results.append(
            {
                "name": entry["name"],
                "sha256": entry["sha256"],
                "size": entry["size"],
                "server_command": command,
                **result,
            }
        )
        cosine = result["cosine"]
        print(
            f"{entry['quant']}: mean {cosine['mean']:.6f} min {cosine['min']:.6f}"
            f" top-1 {result['top1_kept']}/{result['queries']}"
            f" top-10 {result['top10_agreement']:.3f} cut {len(cut_ids)}"
            f" -> {'pass' if result['passed'] else 'FAIL'}",
            flush=True,
        )

    corpus_tokens = ref_tokens[:n_corpus]
    return {
        "passed": overall_passed(results),
        "reference": {
            **ref_info,
            "model_safetensors_sha256": ckpt_sha,
            "norm_max_deviation": float(np.max(np.abs(ref_norms - 1.0))),
        },
        "llama_server": server_info,
        "server_args": list(ns.server_arg),
        "max_tokens": max_tokens,
        "corpus": {
            "functions": n_corpus,
            "queries": len(queries),
            "functions_over_2048_tokens": sum(n > LONG_INPUT_TOKENS for n in corpus_tokens),
            "inputs_over_2048_tokens": sum(n > LONG_INPUT_TOKENS for n in ref_tokens),
            "max_tokens": max(ref_tokens),
            "files": corpus_info["files"],
            "projects": [p["name"] for p in corpus_info["projects"]],
        },
        "thresholds": {q: asdict(t) for q, t in THRESHOLDS.items()},
        "files": results,
    }


EXIT_PASS = 0  # every file met its thresholds
EXIT_THRESHOLD = 1  # the check ran and a file missed a threshold
EXIT_ERROR = 2  # usage or environment error: the check could not run (argparse also uses 2)


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        with run_folders_removed():
            report = run(ns)
    except (ArtifactError, PinsError, OSError) as exc:
        # OSError covers missing files, refused connections and timeouts (URLError too).
        print(f"parity: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        # Anything else is a bug or a malformed input, never a threshold verdict.
        traceback.print_exc()
        print(f"parity: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    path = result_path(ns)
    write_json_atomic(path, report)
    print(f"wrote {path}: {'PASS' if report['passed'] else 'FAIL'}")
    return EXIT_PASS if report["passed"] else EXIT_THRESHOLD


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
