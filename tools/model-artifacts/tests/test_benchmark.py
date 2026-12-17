import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np
import pytest
from artifact_fixtures import CHECKPOINT_SHA, write_ggufs
from artifact_fixtures import build_manifest as make_build_manifest

from model_artifacts import benchmark
from model_artifacts.benchmark import (
    BenchmarkError,
    assemble,
    assemble_out,
    check_pairing,
    check_provenance,
    direction_scores,
    eval_ranks,
    evaluate,
    fingerprint_cuda,
    parse_args,
    parse_backend_split,
    pick_gpu,
    reference_plan,
    server_input,
    server_prompt_limit,
    token_batches,
    truncated_ids,
)


def unit_rows(rng: np.random.Generator, n: int, dim: int = 16) -> np.ndarray:
    v = rng.normal(size=(n, dim)).astype(np.float32)
    return v / np.linalg.norm(v, axis=1, keepdims=True)


def brute_force_ranks(queries, pool, self_off, tgt_off):
    """eval_ret.py's definition, one query at a time: 1 + candidates scoring above the target,
    the query's own pool entry excluded."""
    ranks = []
    for i, q in enumerate(queries):
        sims = pool @ q
        target = sims[tgt_off + i]
        others = [s for j, s in enumerate(sims) if j != self_off + i]
        ranks.append(1 + sum(1 for s in others if s > target))
    return np.array(ranks)


# ---- ranking, as eval_ret.py computes it ----


def test_eval_ranks_matches_the_per_query_definition_across_chunks():
    rng = np.random.default_rng(1)
    n = 37
    src, dec = unit_rows(rng, n), unit_rows(rng, n)
    pool = np.concatenate([src, dec])

    got = eval_ranks(dec, pool, self_off=n, tgt_off=0, chunk=8)

    np.testing.assert_array_equal(got, brute_force_ranks(dec, pool, n, 0))


def test_eval_ranks_excludes_the_query_itself():
    # Each decompiled query is identical to itself (cosine 1); without the exclusion every
    # rank would be at least 2.
    src = np.eye(3, dtype=np.float32)
    dec = np.eye(3, dtype=np.float32)
    pool = np.concatenate([src, dec])

    ranks = eval_ranks(dec, pool, self_off=3, tgt_off=0)

    np.testing.assert_array_equal(ranks, [1, 1, 1])


def test_eval_ranks_counts_only_strictly_better_candidates():
    # A tie with the target does not push it down (eval_ret.py counts sims > target).
    src = np.array([[1, 0], [1, 0], [0, 1]], dtype=np.float32)
    dec = np.array([[1, 0], [0.6, 0.8], [0, 1]], dtype=np.float32)
    pool = np.concatenate([src, dec])

    ranks = eval_ranks(dec, pool, self_off=3, tgt_off=0)

    # Query 1 scores 0.6 on its target, ties with src 0 and dec 0, and is beaten only by
    # src 2 and dec 2 (0.8): rank 3.
    np.testing.assert_array_equal(ranks, [1, 3, 1])


def test_direction_scores_keys_reciprocal_ranks_by_query_id():
    scores = direction_scores(np.array([1, 2, 10, 11]), [7, 8, 9, 10])

    assert scores["queries"] == 4
    assert scores["mrr"] == pytest.approx((1 + 0.5 + 0.1 + 1 / 11) / 4)
    assert scores["recall_at_1"] == pytest.approx(0.25)
    assert scores["recall_at_10"] == pytest.approx(0.75)
    assert scores["reciprocal_ranks"] == {"7": 1.0, "8": 0.5, "9": 0.1, "10": 1 / 11}


def test_evaluate_runs_both_directions_on_the_combined_pool():
    rng = np.random.default_rng(2)
    n = 20
    src, dec = unit_rows(rng, n), unit_rows(rng, n)
    pool = np.concatenate([src, dec])
    ids = list(range(100, 100 + n))

    result = evaluate(src, dec, ids)

    d2s = brute_force_ranks(dec, pool, n, 0)
    s2d = brute_force_ranks(src, pool, 0, n)
    assert result["decomp_to_src"]["mrr"] == pytest.approx(float(np.mean(1 / d2s)))
    assert result["src_to_decomp"]["mrr"] == pytest.approx(float(np.mean(1 / s2d)))
    assert list(result["decomp_to_src"]["reciprocal_ranks"]) == [str(i) for i in ids]


def test_evaluate_rejects_mismatched_shapes_and_repeated_ids():
    rng = np.random.default_rng(3)
    with pytest.raises(BenchmarkError, match="rows"):
        evaluate(unit_rows(rng, 4), unit_rows(rng, 5), [0, 1, 2, 3])
    with pytest.raises(BenchmarkError, match="ids"):
        evaluate(unit_rows(rng, 3), unit_rows(rng, 3), [0, 1, 2, 3])
    with pytest.raises(BenchmarkError, match="repeated"):
        evaluate(unit_rows(rng, 3), unit_rows(rng, 3), [0, 1, 1])


# ---- pairing ----


def scores_for(ids, rr=0.5):
    d = {"reciprocal_ranks": {str(i): rr for i in ids}}
    return {"directions": {"decomp_to_src": dict(d), "src_to_decomp": dict(d)}}


def test_check_pairing_accepts_the_same_query_ids_everywhere():
    check_pairing({"reference": scores_for([1, 2]), "F16": scores_for([2, 1])})


def test_check_pairing_rejects_a_missing_or_extra_query():
    with pytest.raises(BenchmarkError, match=r"F16.*decomp_to_src"):
        check_pairing({"reference": scores_for([1, 2, 3]), "F16": scores_for([1, 2])})


def test_check_pairing_rejects_a_missing_direction():
    bad = scores_for([1, 2])
    del bad["directions"]["src_to_decomp"]
    with pytest.raises(BenchmarkError, match="src_to_decomp"):
        check_pairing({"reference": scores_for([1, 2]), "Q8_0": bad})


# ---- batching, inputs, GPU choice ----


def test_token_batches_cover_every_input_once_within_the_budget():
    lengths = [5, 100, 30, 30, 2, 64, 1]

    batches = token_batches(lengths, max_tokens=128, max_batch=3)

    flat = sorted(i for b in batches for i in b)
    assert flat == list(range(len(lengths)))
    for b in batches:
        assert len(b) <= 3
        assert len(b) == 1 or len(b) * max(lengths[i] for i in b) <= 128


def test_token_batches_put_an_over_budget_input_alone():
    batches = token_batches([500, 10, 10], max_tokens=100, max_batch=8)

    assert [0] in batches
    assert sorted(i for b in batches for i in b) == [0, 1, 2]


def test_reference_plan_sends_long_inputs_to_the_cpu_shortest_first():
    lengths = [10, 5000, 300, 4096, 9000, 4097]

    gpu_batches, cpu = reference_plan(lengths, gpu_max_tokens=4096, max_tokens=4400, max_batch=8)

    assert cpu == [5, 1, 4]
    assert sorted(i for b in gpu_batches for i in b) == [0, 2, 3]
    for b in gpu_batches:
        assert len(b) == 1 or len(b) * max(lengths[i] for i in b) <= 4400


def test_server_input_sends_text_unless_it_is_over_the_context():
    assert server_input("  int f(void);\n", [1, 2, 3], full_tokens=3, limit=8) == "int f(void);"
    # Over the context: the exact token ids the reference embedded after its own truncation.
    assert server_input("x" * 50, [9, 9, 9], full_tokens=40, limit=3) == [9, 9, 9]


def test_server_prompt_limit_is_one_below_the_context():
    # llama-server refuses a prompt of n_ctx tokens ("exceeds the available context size"),
    # so with -c 32768 the longest input it embeds has 32767 tokens.
    assert server_prompt_limit(32768) == 32767


def test_server_input_refuses_truncated_ids_of_the_wrong_length():
    with pytest.raises(BenchmarkError, match="truncated"):
        server_input("x", [9, 9], full_tokens=40, limit=3)


NVIDIA_SMI = "0, NVIDIA H100 NVL, 95830, 88603\n1, NVIDIA H100 NVL, 95830, 80000\n"


def test_pick_gpu_takes_the_most_free_memory():
    gpu = pick_gpu(NVIDIA_SMI, min_free_mib=4096)

    assert gpu == {"index": 1, "name": "NVIDIA H100 NVL", "total_mib": 95830, "free_mib": 15830}


def test_pick_gpu_refuses_when_no_gpu_has_enough_free_memory():
    with pytest.raises(BenchmarkError, match="free"):
        pick_gpu(NVIDIA_SMI, min_free_mib=20000)
    with pytest.raises(BenchmarkError, match="no GPU"):
        pick_gpu("", min_free_mib=1)


# ---- fingerprint on CUDA ----


def test_fingerprint_cuda_reports_min_cosine_and_flags_low_values():
    ref = [[1.0, 0.0], [0.0, 1.0]]
    close = [[1.0, 0.0], [0.03, 1.0]]  # cosine about 0.99955

    result = fingerprint_cuda("Q8_0", ref, close, [3, 4], [3, 4])

    assert result["quant"] == "Q8_0"
    assert result["min_cosine"] == pytest.approx(1 / np.sqrt(1.0009))
    assert result["min_probe"] == 1
    assert result["below_flag"] is False
    assert result["flag_level"] == benchmark.FINGERPRINT_FLAG

    far = [[1.0, 0.0], [0.05, 1.0]]  # cosine about 0.99875
    assert fingerprint_cuda("Q8_0", ref, far, [3, 4], [3, 4])["below_flag"] is True


# ---- assembly ----


def engine_scores(engine, ids, d2s, s2d=None, max_seq=32768):
    s2d = d2s if s2d is None else s2d

    def block(rr):
        vals = list(rr.values())
        return {
            "queries": len(rr),
            "mrr": sum(vals) / len(vals),
            "recall_at_1": 0.0,
            "recall_at_10": 0.0,
            "reciprocal_ranks": rr,
        }

    return {
        "engine": engine,
        "max_seq_length": max_seq,
        "test_rows": len(ids),
        "directions": {
            "decomp_to_src": block({str(i): d2s for i in ids}),
            "src_to_decomp": block({str(i): s2d for i in ids}),
        },
        "run": {"engine": engine},
    }


def full_scores(ids, q8_d2s=0.5):
    return {
        "reference": engine_scores("reference", ids, 0.5),
        "reference-2048": engine_scores("reference-2048", ids, 0.41, max_seq=2048),
        "F16": engine_scores("F16", ids, 0.5),
        "Q8_0": engine_scores("Q8_0", ids, q8_d2s),
    }


def test_assemble_decides_on_decomp_to_src_and_reports_everything():
    ids = list(range(50))
    fps = {"F16": {"min_cosine": 0.9999}, "Q8_0": {"min_cosine": 0.9995}}

    split = {"gpu_layers": 7, "total_layers": 29}
    run = {"gpu": "x", "F16": {"server": {"backend_split": split}}}

    report = assemble(full_scores(ids), fps, run)

    assert report["decision"]["default"] == "Q8_0"
    assert report["decision"]["direction"] == "decomp_to_src"
    assert report["decision"]["ci_low"] == pytest.approx(0.0)
    assert set(report["mrr"]) == {"reference", "reference-2048", "F16", "Q8_0"}
    assert report["mrr"]["F16"]["decomp_to_src"] == pytest.approx(0.5)
    assert report["sanity_2048"]["published_mrr"] == benchmark.PUBLISHED_D2S_MRR
    assert report["sanity_2048"]["mrr"] == pytest.approx(0.41)
    assert report["sanity_2048"]["difference"] == pytest.approx(0.41 - 0.4104)
    assert report["src_to_decomp_comparison"]["informational"] is True
    assert report["fingerprint_cuda"] == fps
    assert report["run"] == run
    assert report["backend_split"] == {"F16": split, "Q8_0": None}
    assert report["test_rows"] == 50
    rr = report["engines"]["Q8_0"]["directions"]["decomp_to_src"]["reciprocal_ranks"]
    assert len(rr) == 50
    json.dumps(report)  # serializable as written


FPS = {"F16": {"min_cosine": 0.9999}, "Q8_0": {"min_cosine": 0.9995}}


def test_assemble_chooses_f16_on_a_clear_drop():
    report = assemble(full_scores(list(range(100)), q8_d2s=0.4), FPS, {})

    assert report["decision"]["default"] == "F16"


def test_assemble_needs_every_engine():
    scores = full_scores([1, 2, 3])
    del scores["reference-2048"]
    with pytest.raises(BenchmarkError, match="reference-2048"):
        assemble(scores, FPS, {})


def test_assemble_needs_the_cuda_fingerprint_of_both_files():
    with pytest.raises(BenchmarkError, match="Q8_0"):
        assemble(full_scores([1, 2, 3]), {"F16": FPS["F16"]}, {})


def test_assemble_refuses_unpaired_queries():
    scores = full_scores([1, 2, 3])
    scores["Q8_0"] = engine_scores("Q8_0", [1, 2], 0.5)
    with pytest.raises(BenchmarkError, match="Q8_0"):
        assemble(scores, FPS, {})


# ---- arguments ----


def test_parse_args_run_defaults_to_the_production_context():
    ns = parse_args(
        ["run", "--engine", "F16", "--test-set", "/t", "--checkpoint", "/c", "--out", "/o"]
    )

    assert ns.command == "run"
    assert ns.engine == "F16"
    assert benchmark.max_seq_for(ns.engine) == 32768
    assert benchmark.max_seq_for("reference-2048") == 2048
    assert ns.server_threads == 4


def test_parse_args_rejects_an_unknown_engine():
    with pytest.raises(SystemExit):
        parse_args(["run", "--engine", "BF16", "--test-set", "/t", "--checkpoint", "/c"])


def test_parse_args_assemble():
    ns = parse_args(["assemble", "--out", "/o"])

    assert ns.command == "assemble"
    assert str(ns.out) == "/o"
    assert str(ns.build_out) == "/o"


def test_parse_args_assemble_takes_the_build_folder():
    ns = parse_args(["assemble", "--out", "/o", "--build-out", "/b"])

    assert str(ns.build_out) == "/b"


FIT_LOG = "\n".join(
    [
        "0.00.470.091 I cmn  common_fit_a: fitting params to device memory ...",
        "0.00.499.714 I common_params_fit_impl: projected to use 8433 MiB of device memory"
        " vs. 6192 MiB of free device memory",
        "0.01.273.760 I common_params_fit_impl:   - CUDA0 (NVIDIA H100 NVL):  7 layers,"
        "   5084 MiB used,   1108 MiB free",
        "0.01.677.591 I load_tensors: offloaded 7/29 layers to GPU",
    ]
)


def test_parse_backend_split_reads_the_layers_llama_cpp_put_on_the_gpu():
    split = parse_backend_split(FIT_LOG)

    assert split == {
        "gpu_layers": 7,
        "total_layers": 29,
        "cpu_layers": 22,
        "fit_projected_mib": 8433,
        "fit_free_mib": 6192,
        "devices": ["CUDA0 (NVIDIA H100 NVL):  7 layers,   5084 MiB used,   1108 MiB free"],
    }


def test_parse_backend_split_is_none_without_the_offload_line():
    assert parse_backend_split("0.00.1 I srv  load_model: loading model\n") is None


# ---- truncated_ids ----


class StubTokenizer:
    """Tokenizes one id per character and truncates the way sentence-transformers asks.

    With ``truncation="longest_first"`` and ``max_length`` the stub keeps the first
    ``max_length - 1`` ids and then the end-of-text id, as the Qwen3 tokenizer does.
    """

    EOS = 0

    def __init__(self):
        self.calls = []

    def __call__(self, batch, truncation=None, max_length=None):
        self.calls.append({"batch": batch, "truncation": truncation, "max_length": max_length})
        ids = [[ord(c) for c in text] + [self.EOS] for text in batch]
        if truncation == "longest_first" and max_length is not None:
            ids = [x if len(x) <= max_length else [*x[: max_length - 1], self.EOS] for x in ids]
        return {"input_ids": ids}


def test_truncated_ids_cuts_only_inputs_over_the_limit_and_keeps_end_of_text():
    tok = StubTokenizer()
    texts = ["ab", "  abcdefgh\n", "abc"]
    full = [3, 9, 4]  # tokens of the trimmed model input, end-of-text included

    out = truncated_ids(tok, texts, full, limit=4)

    assert list(out) == [1]
    assert out[1] == [ord("a"), ord("b"), ord("c"), StubTokenizer.EOS]
    assert len(out[1]) == 4
    # Only the over-limit input is re-tokenized: trimmed, with sentence-transformers' settings.
    assert tok.calls == [{"batch": ["abcdefgh"], "truncation": "longest_first", "max_length": 4}]


def test_truncated_ids_is_empty_when_nothing_is_over_the_limit():
    tok = StubTokenizer()

    assert truncated_ids(tok, ["ab", "abc"], [3, 4], limit=4) == {}
    assert tok.calls == []


# ---- provenance of the scores ----

CKPT = "c" * 64
ARROW = {"data-00000-of-00001.arrow": "a" * 64}
GGUF = {"F16": ("m-F16.gguf", "1" * 64, 10), "Q8_0": ("m-Q8_0.gguf", "2" * 64, 5)}


def build_manifest():
    return {
        "checkpoint": {"model_safetensors_sha256": CKPT},
        "files": [
            {"name": n, "kind": "model", "quant": q, "sha256": h, "size": z}
            for q, (n, h, z) in GGUF.items()
        ],
    }


def engine_run(engine, ckpt=CKPT, arrow=None, gguf_sha=None, rows=3):
    run = {
        "engine": engine,
        "checkpoint": {"model_safetensors_sha256": ckpt},
        "test_set": {"rows": rows, "arrow_sha256": dict(arrow or ARROW)},
    }
    if engine in GGUF:
        name, sha, size = GGUF[engine]
        run["server"] = {"gguf": {"name": name, "sha256": gguf_sha or sha, "size": size}}
    return run


def all_runs(**overrides):
    return {e: overrides.get(e, engine_run(e)) for e in benchmark.ENGINES}


def test_check_provenance_accepts_one_checkpoint_test_set_and_the_built_files():
    check_provenance(all_runs(), build_manifest())


def test_check_provenance_refuses_scores_from_another_checkpoint():
    runs = all_runs(**{"reference-2048": engine_run("reference-2048", ckpt="d" * 64)})

    with pytest.raises(BenchmarkError, match=r"reference-2048.*checkpoint"):
        check_provenance(runs, build_manifest())


def test_check_provenance_refuses_scores_from_another_test_set():
    runs = all_runs(F16=engine_run("F16", arrow={"data-00000-of-00001.arrow": "b" * 64}))

    with pytest.raises(BenchmarkError, match=r"F16.*test set"):
        check_provenance(runs, build_manifest())


def test_check_provenance_refuses_a_gguf_other_than_the_built_one():
    runs = all_runs(Q8_0=engine_run("Q8_0", gguf_sha="9" * 64))

    with pytest.raises(BenchmarkError, match=r"Q8_0.*GGUF"):
        check_provenance(runs, build_manifest())


def test_check_provenance_refuses_scores_without_provenance():
    runs = all_runs(reference={"engine": "reference"})

    with pytest.raises(BenchmarkError, match="reference"):
        check_provenance(runs, build_manifest())


def write_scores(out, runs, ids=(1, 2, 3)):
    for engine, run in runs.items():
        scores = engine_scores(engine, list(ids), 0.5, max_seq=benchmark.max_seq_for(engine))
        scores["run"] = run
        if engine in GGUF:
            scores["fingerprint_cuda"] = {"min_cosine": 0.999}
        (out / f"scores-{engine}.json").write_text(json.dumps(scores), encoding="utf-8")


def test_assemble_out_writes_benchmark_json_for_one_consistent_run(tmp_path):
    (tmp_path / "build-manifest.json").write_text(json.dumps(build_manifest()), "utf-8")
    write_scores(tmp_path, all_runs())

    report = assemble_out(tmp_path, tmp_path)

    assert report["decision"]["default"] == "Q8_0"
    assert (tmp_path / "benchmark.json").is_file()


def test_assemble_out_refuses_a_stale_scores_file_and_writes_nothing(tmp_path):
    (tmp_path / "build-manifest.json").write_text(json.dumps(build_manifest()), "utf-8")
    write_scores(tmp_path, all_runs(F16=engine_run("F16", ckpt="d" * 64)))

    with pytest.raises(BenchmarkError, match="F16"):
        assemble_out(tmp_path, tmp_path)
    assert not (tmp_path / "benchmark.json").exists()


def test_discard_scores_removes_only_this_engines_earlier_scores(tmp_path):
    (tmp_path / "scores-F16.json").write_text("{}", "utf-8")
    (tmp_path / "scores-Q8_0.json").write_text("{}", "utf-8")

    benchmark.discard_scores(tmp_path, "F16")
    benchmark.discard_scores(tmp_path, "reference")  # nothing there: no error

    assert not (tmp_path / "scores-F16.json").exists()
    assert (tmp_path / "scores-Q8_0.json").exists()


def test_mismatch_rows_name_the_test_row_and_side_only():
    from model_artifacts.benchmark import mismatch_rows

    ids = [10, 11, 12]  # three rows: inputs 0-2 are sources, 3-5 decompilations

    assert mismatch_rows([1, 4], ids) == [
        {"function_id": 11, "input": "source"},
        {"function_id": 11, "input": "decompilation"},
    ]
    assert mismatch_rows([], ids) == []


# ---- probe-reference.json provenance ----


def test_probe_reference_round_trips_for_the_same_checkpoint_and_probes(tmp_path):
    from model_artifacts.benchmark import load_probe_reference, probe_reference

    path = tmp_path / "probe-reference.json"
    data = probe_reference([[0.5, 0.5]], [3], "c" * 64, ["int f(void);"])
    path.write_text(json.dumps(data), "utf-8")

    got = load_probe_reference(path, "c" * 64, ["int f(void);"])

    assert got["vectors"] == [[0.5, 0.5]] and got["tokens"] == [3]


@pytest.mark.parametrize(
    ("ckpt", "probes", "match"),
    [("d" * 64, ["int f(void);"], "checkpoint"), ("c" * 64, ["int g(void);"], "probes")],
)
def test_probe_reference_from_another_run_is_refused(tmp_path, ckpt, probes, match):
    from model_artifacts.benchmark import load_probe_reference, probe_reference

    path = tmp_path / "probe-reference.json"
    path.write_text(json.dumps(probe_reference([[1.0]], [1], "c" * 64, ["int f(void);"])))

    with pytest.raises(BenchmarkError, match=match):
        load_probe_reference(path, ckpt, probes)


def test_probe_reference_without_provenance_is_refused(tmp_path):
    from model_artifacts.benchmark import load_probe_reference

    path = tmp_path / "probe-reference.json"
    path.write_text(json.dumps({"vectors": [[1.0]], "tokens": [1]}))

    with pytest.raises(BenchmarkError, match="reference engine"):
        load_probe_reference(path, "c" * 64, ["int f(void);"])


def test_cuda_benchmark_passes_the_parts_library_path_to_the_server(tmp_path, monkeypatch):
    manifest = make_build_manifest(write_ggufs(tmp_path))
    (tmp_path / "build-manifest.json").write_text(json.dumps(manifest))
    ns = parse_args(
        [
            "run",
            "--engine",
            "F16",
            "--test-set",
            str(tmp_path),
            "--checkpoint",
            str(tmp_path),
            "--out",
            str(tmp_path),
            "--build-out",
            str(tmp_path),
        ]
    )
    monkeypatch.setattr(benchmark, "os", SimpleNamespace(environ={}))
    monkeypatch.setattr(
        benchmark, "_nvidia_smi", lambda *query: "1.0" if len(query) == 1 else "0, GPU, 65536, 0"
    )
    monkeypatch.setattr(benchmark, "sha256_file", lambda _: CHECKPOINT_SHA)
    monkeypatch.setattr(benchmark, "load_test_set", lambda _: (["source"], ["decomp"], ["id"], {}))
    monkeypatch.setattr(benchmark, "load_probe_reference", lambda *_: {})
    monkeypatch.setattr(benchmark, "library_versions", lambda: {})

    def tokenizer(texts):
        return {"input_ids": [[1] for _ in texts]}

    auto_tokenizer = SimpleNamespace(from_pretrained=lambda _: tokenizer)
    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(AutoTokenizer=auto_tokenizer))
    folders = [tmp_path / "cudart"]
    pinned = Mock(return_value=(tmp_path / "llama-server", {}, folders))
    monkeypatch.setattr(benchmark, "pinned_server", pinned)
    stopped = RuntimeError("stop at server construction")
    launcher = Mock(side_effect=stopped)
    monkeypatch.setattr(benchmark, "LlamaServer", launcher)

    with pytest.raises(RuntimeError, match="stop at server construction"):
        benchmark.run_engine(ns)

    pinned.assert_called_once_with(ns.pins, ns.cache, variant=benchmark.CUDA_VARIANT)
    launcher.assert_called_once()
    assert launcher.call_args.kwargs["library_path"] == folders


def test_parse_args_expands_and_resolves_the_folders(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    ns = parse_args(
        [
            "run",
            "--engine",
            "F16",
            "--test-set",
            "/t",
            "--checkpoint",
            "/c",
            "--out",
            "~/o",
            "--build-out",
            "~/b",
        ]
    )

    assert ns.out == (tmp_path / "o").resolve()
    assert ns.build_out == (tmp_path / "b").resolve()
    assert parse_args(["assemble", "--out", "~/o"]).build_out == (tmp_path / "o").resolve()
