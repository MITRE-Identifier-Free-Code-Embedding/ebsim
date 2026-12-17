"""Tests for the parity statistics, thresholds and server lifecycle (no model needed)."""

import json
import os
import socket
import sys
import urllib.error
from pathlib import Path
from typing import ClassVar

import numpy as np
import pytest

from model_artifacts import parity
from model_artifacts.parity import (
    LONG_INPUT_TOKENS,
    QUERY_COUNT,
    THRESHOLDS,
    Agreement,
    LlamaServer,
    ParityError,
    agreement,
    check_thresholds,
    compare,
    cosine_summary,
    free_port,
    gate_token_counts,
    main,
    model_input,
    overall_passed,
    reference_key,
    request_body,
    rowwise_cosine,
    server_command,
    top_k,
)


def unit(rows: np.ndarray) -> np.ndarray:
    return rows / np.linalg.norm(rows, axis=1, keepdims=True)


def tilted(base: np.ndarray, cosine: float, seed: int = 0) -> np.ndarray:
    """Each row of ``base`` (unit) turned so its cosine to the original is exactly ``cosine``."""
    rng = np.random.default_rng(seed)
    noise = rng.standard_normal(base.shape)
    noise -= np.einsum("ij,ij->i", noise, base)[:, None] * base
    noise = unit(noise)
    return cosine * base + np.sqrt(1.0 - cosine * cosine) * noise


# ---- cosine ----


def test_rowwise_cosine_of_identical_rows_is_one():
    a = unit(np.random.default_rng(1).standard_normal((5, 8)))

    assert rowwise_cosine(a, a) == pytest.approx(np.ones(5))


def test_rowwise_cosine_ignores_length_and_sees_orthogonal_rows():
    a = np.array([[1.0, 0.0], [0.0, 2.0]])
    b = np.array([[3.0, 0.0], [5.0, 0.0]])

    assert rowwise_cosine(a, b) == pytest.approx([1.0, 0.0])


def test_rowwise_cosine_matches_a_known_tilt():
    a = unit(np.random.default_rng(2).standard_normal((4, 16)))

    assert rowwise_cosine(a, tilted(a, 0.9995)) == pytest.approx([0.9995] * 4)


def test_rowwise_cosine_rejects_shape_mismatch():
    with pytest.raises(ValueError, match="shape"):
        rowwise_cosine(np.ones((3, 4)), np.ones((3, 5)))


def test_rowwise_cosine_rejects_zero_rows():
    with pytest.raises(ValueError, match="zero"):
        rowwise_cosine(np.array([[1.0, 0.0]]), np.array([[0.0, 0.0]]))


def test_cosine_summary_reports_mean_min_and_where_the_min_is():
    cos = np.array([0.99999, 0.9998, 0.99995])
    tokens = [10, 3000, 2048]

    s = cosine_summary(cos, tokens, ["a", "b", "c"])

    assert s["n"] == 3
    assert s["mean"] == pytest.approx(cos.mean())
    assert s["min"] == pytest.approx(0.9998)
    assert s["min_id"] == "b"


def test_cosine_summary_counts_long_inputs_strictly_above_2048_tokens():
    assert LONG_INPUT_TOKENS == 2048
    cos = np.array([0.9, 0.8, 0.7, 0.6])
    tokens = [2048, 2049, 100, 30000]

    s = cosine_summary(cos, tokens, ["a", "b", "c", "d"])

    assert s["long"]["n"] == 2
    assert s["long"]["mean"] == pytest.approx(0.7)
    assert s["long"]["min"] == pytest.approx(0.6)


def test_cosine_summary_with_no_long_inputs():
    s = cosine_summary(np.array([0.99]), [5], ["a"])

    assert s["long"] == {"n": 0, "mean": None, "min": None}


def test_cosine_summary_rejects_length_mismatch():
    with pytest.raises(ValueError, match="length"):
        cosine_summary(np.array([0.9, 0.8]), [1], ["a", "b"])


# ---- ranking and agreement ----


def test_top_k_orders_by_score_and_breaks_ties_by_index():
    queries = np.array([[1.0, 0.0]])
    corpus = np.array([[0.0, 1.0], [1.0, 0.0], [0.5, 0.5], [1.0, 0.0]])

    assert top_k(queries, corpus, 3).tolist() == [[1, 3, 2]]


def test_top_k_rejects_k_larger_than_the_corpus():
    with pytest.raises(ValueError, match="corpus"):
        top_k(np.ones((1, 2)), np.ones((3, 2)), 4)


def corpus_and_queries(n_corpus: int = 40, n_queries: int = 50, dim: int = 32):
    """Queries that each sit next to their own corpus row, so every ranking is clear."""
    rng = np.random.default_rng(7)
    corpus = unit(rng.standard_normal((n_corpus, dim)))
    targets = np.arange(n_queries) % n_corpus
    queries = unit(corpus[targets] + 0.05 * rng.standard_normal((n_queries, dim)))
    return corpus, queries


def test_agreement_of_identical_vectors_is_complete():
    corpus, queries = corpus_and_queries()

    a = agreement(queries, corpus, queries, corpus, k=10)

    assert isinstance(a, Agreement)
    assert (a.top1_kept, a.queries) == (50, 50)
    assert a.top10_mean == pytest.approx(1.0)
    assert a.top1_lost == []


def test_agreement_counts_queries_whose_top_1_moved():
    corpus, queries = corpus_and_queries()
    cand_queries = queries.copy()
    lost = [3, 17, 42]
    for q in lost:
        # Point the candidate query straight at another corpus row.
        cand_queries[q] = corpus[(q + 1) % len(corpus)]

    a = agreement(queries, corpus, cand_queries, corpus, k=10)

    assert a.top1_kept == 47
    assert a.top1_lost == lost


def test_agreement_top10_is_the_mean_overlap_fraction():
    corpus = np.eye(12)
    queries = unit(np.array([[12.0 - i for i in range(12)]]))
    # Reference top-10 is rows 0..9; the candidate swaps row 9 for row 11.
    cand = queries.copy()
    cand[0, 9], cand[0, 11] = cand[0, 11], cand[0, 9]

    a = agreement(queries, corpus, unit(cand), corpus, k=10)

    assert a.top1_kept == 1
    assert a.top10_mean == pytest.approx(0.9)


def test_agreement_rejects_query_count_mismatch():
    corpus, queries = corpus_and_queries()

    with pytest.raises(ValueError, match="quer"):
        agreement(queries, corpus, queries[:-1], corpus, k=10)


# ---- thresholds ----


def test_agreed_thresholds():
    assert QUERY_COUNT == 50
    assert THRESHOLDS["F16"].min_cosine == 0.9999
    assert THRESHOLDS["F16"].min_top1_kept is None
    assert THRESHOLDS["Q8_0"].min_cosine == 0.999
    assert THRESHOLDS["Q8_0"].min_top1_kept == 48


def agree(kept: int, queries: int = 50) -> Agreement:
    return Agreement(top1_kept=kept, queries=queries, top10_mean=1.0, top1_lost=[])


def test_f16_passes_at_0_99995():
    assert check_thresholds("F16", 0.99995, agree(45)) == []


def test_f16_passes_exactly_at_the_threshold():
    assert check_thresholds("F16", 0.9999, agree(50)) == []


def test_f16_fails_below_0_9999():
    failures = check_thresholds("F16", 0.99989, agree(50))

    assert len(failures) == 1
    assert "minimum cosine 0.99989" in failures[0]
    assert "0.9999" in failures[0]


def test_q8_passes_with_48_of_50():
    assert check_thresholds("Q8_0", 0.9995, agree(48)) == []


def test_q8_fails_with_47_of_50():
    failures = check_thresholds("Q8_0", 0.9995, agree(47))

    assert failures == ["top-1 kept on 47 of 50 queries, needs at least 48"]


def test_q8_fails_below_0_999():
    failures = check_thresholds("Q8_0", 0.9989, agree(50))

    assert len(failures) == 1
    assert "minimum cosine 0.9989" in failures[0]


def test_q8_reports_both_failures():
    assert len(check_thresholds("Q8_0", 0.99, agree(40))) == 2


def test_thresholds_need_exactly_50_queries():
    with pytest.raises(ValueError, match="50 queries"):
        check_thresholds("Q8_0", 0.9995, agree(49, queries=49))


def test_thresholds_reject_an_unknown_quantization():
    with pytest.raises(ValueError, match="Q4_K"):
        check_thresholds("Q4_K", 0.9995, agree(50))


def test_q8_top1_check_leaves_out_excluded_queries():
    a = Agreement(top1_kept=47, queries=50, top10_mean=1.0, top1_lost=[3, 7, 9])

    assert check_thresholds("Q8_0", 0.9995, a, excluded=[9]) == []


def test_q8_top1_check_still_counts_changes_outside_the_excluded_queries():
    a = Agreement(top1_kept=46, queries=50, top10_mean=1.0, top1_lost=[1, 3, 7, 9])

    failures = check_thresholds("Q8_0", 0.9995, a, excluded=[9, 20])

    # 20 was kept, 9 was lost; of the 48 checked queries 45 kept their top-1, 46 needed.
    assert failures == [
        "top-1 kept on 45 of 48 checked queries (2 left out: cut inputs), needs at least 46"
    ]


def test_thresholds_reject_a_nan_cosine():
    failures = check_thresholds("F16", float("nan"), agree(50))

    assert failures and "nan" in failures[0]


# ---- one file ----


def file_inputs(cosine: float, seed: int = 3):
    corpus, queries = corpus_and_queries()
    corpus_tokens = [100] * 30 + [5000] * 10
    query_tokens = [200] * 50
    return (
        corpus,
        queries,
        tilted(corpus, cosine, seed),
        tilted(queries, cosine, seed + 1),
        corpus_tokens,
        query_tokens,
    )


def run_compare(quant: str, cosine: float):
    ref_c, ref_q, cand_c, cand_q, c_tok, q_tok = file_inputs(cosine)
    return compare(
        quant,
        ref_corpus=ref_c,
        ref_queries=ref_q,
        cand_corpus=cand_c,
        cand_queries=cand_q,
        corpus_ids=[f"c{i}" for i in range(len(ref_c))],
        query_ids=[f"q{i}" for i in range(len(ref_q))],
        corpus_tokens=c_tok,
        query_tokens=q_tok,
    )


def test_compare_passes_a_close_f16_file():
    r = run_compare("F16", 0.99995)

    assert r["passed"] is True
    assert r["failures"] == []
    assert r["cosine"]["n"] == 90
    assert r["cosine"]["min"] == pytest.approx(0.99995)
    assert r["cosine"]["long"]["n"] == 10
    assert r["top1_kept"] == 50
    assert r["queries"] == 50
    # Ranks 2-10 of random synthetic rows are near-ties, so a tiny tilt may swap one or two.
    assert 0.95 < r["top10_agreement"] <= 1.0
    assert len(r["per_input"]) == 90
    assert r["per_input"][0] == {"id": "c0", "tokens": 100, "cosine": pytest.approx(0.99995)}


def test_compare_fails_a_drifted_f16_file():
    r = run_compare("F16", 0.9995)

    assert r["passed"] is False
    assert any("minimum cosine" in f for f in r["failures"])


def test_compare_passes_q8_at_the_same_drift():
    assert run_compare("Q8_0", 0.9995)["passed"] is True


def test_compare_reports_the_vector_norms():
    r = run_compare("F16", 0.99995)

    assert r["norm_max_deviation"] == pytest.approx(0.0, abs=1e-9)


# ---- server ----


def test_server_command_uses_the_production_embedding_settings():
    cmd = server_command("/bin/llama-server", "/m/model.gguf", 8021)

    joined = " ".join(cmd)
    assert cmd[0] == "/bin/llama-server"
    assert "--embedding" in cmd
    assert "--pooling last" in joined
    assert "-c 32768" in joined
    assert "-ub 32768" in joined and "-b 32768" in joined
    assert "-np 1" in joined
    assert "--host 127.0.0.1" in joined
    assert "--port 8021" in joined
    assert "-m /m/model.gguf" in joined


def test_server_command_appends_extra_arguments_after_the_production_settings():
    cmd = server_command("/bin/llama-server", "/m/model.gguf", 8021, ("-t", "4", "--poll", "0"))

    assert cmd[-4:] == ["-t", "4", "--poll", "0"]
    assert cmd[:-4] == server_command("/bin/llama-server", "/m/model.gguf", 8021)


def test_llama_server_keeps_extra_arguments_in_its_command(tmp_path):
    server = parity.LlamaServer(
        tmp_path / "llama-server", tmp_path / "m.gguf", tmp_path / "log", extra_args=("-t", "4")
    )

    assert server.extra_args == ("-t", "4")


def test_free_port_stays_inside_8020_to_8029():
    port = free_port(range(8020, 8030))

    assert 8020 <= port <= 8029


def test_free_port_refuses_8000_and_8011():
    with pytest.raises(ValueError, match="8000"):
        free_port(range(8000, 8001))
    with pytest.raises(ValueError, match="8011"):
        free_port(range(8011, 8012))


def fake_server(tmp_path, body: str):
    script = tmp_path / "llama-server"
    script.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def free_ports(n: int) -> list[int]:
    """``n`` distinct ports nothing listens on right now (outside 8020-8029)."""
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def python_server(tmp_path, busy: tuple[int, ...] = (), announce: bool = True):
    """A stand-in llama-server: fails to bind on ``busy`` ports, else serves /health."""
    script = tmp_path / "llama-server"
    script.write_text(
        f"""#!{sys.executable}
import http.server, sys
port = int(sys.argv[sys.argv.index("--port") + 1])
if port in {busy!r}:
    print(f"E srv start: couldn't bind HTTP server socket, hostname: 127.0.0.1, port: {{port}}")
    sys.exit(1)

class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{{}}")

    def log_message(self, *args):
        pass

httpd = http.server.HTTPServer(("127.0.0.1", port), Health)
if {announce!r}:
    print(f"I srv server_on_li: listening on http://127.0.0.1:{{port}}", flush=True)
httpd.serve_forever()
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_server_env_puts_the_bundled_runtime_ahead_of_any_system_cuda():
    env = parity.server_env(
        [Path("/c/cudart-x"), Path("/c/more")],
        {"LD_LIBRARY_PATH": "/usr/local/cuda/lib64", "HOME": "/h"},
    )

    assert env is not None
    assert env["LD_LIBRARY_PATH"] == os.pathsep.join(
        ["/c/cudart-x", "/c/more", "/usr/local/cuda/lib64"]
    )
    assert env["HOME"] == "/h"


def test_server_env_without_a_system_library_path():
    env = parity.server_env([Path("/c/cudart-x")], {"HOME": "/h"})

    assert env == {"HOME": "/h", "LD_LIBRARY_PATH": "/c/cudart-x"}


def test_server_env_without_parts_inherits_the_environment():
    assert parity.server_env([], {"HOME": "/h"}) is None


@pytest.mark.parametrize(
    ("os_name", "expected"), [("linux", ["part"]), ("windows", []), ("macos", [])]
)
def test_only_linux_puts_part_folders_on_the_library_path(tmp_path, os_name, expected):
    part = make_part(tmp_path)

    folders = parity.library_path(os_name, tmp_path / "tree", [part])

    assert folders == [tmp_path / "tree" / name for name in expected]


def make_part(tmp_path):
    import io
    import tarfile

    path = tmp_path / "part.tar.gz"
    with tarfile.open(path, "w:gz") as t:
        info = tarfile.TarInfo("part/libcudart.so.12")
        info.size = 2
        t.addfile(info, io.BytesIO(b"rt"))
    return path


def test_server_process_gets_the_part_folders_first(tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", "/usr/local/cuda/lib64")
    folders = [tmp_path / "cudart-x", tmp_path / "more"]
    server = LlamaServer(
        fake_server(tmp_path, 'echo "LD=$LD_LIBRARY_PATH"; exit 3'),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ports=free_ports(1),
        library_path=folders,
    )

    with pytest.raises(ParityError, match="exited"), server:
        pass

    expected = os.pathsep.join([*map(str, folders), "/usr/local/cuda/lib64"])
    assert f"LD={expected}" in (tmp_path / "log").read_text()


def test_server_that_never_gets_ready_is_stopped(tmp_path):
    server = LlamaServer(
        fake_server(tmp_path, "exec sleep 60"),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ready_timeout=2,
        ports=free_ports(1),
    )

    with pytest.raises(ParityError, match="ready"), server:
        pass

    assert server.proc is not None
    assert server.proc.poll() is not None


def test_server_that_exits_reports_its_log(tmp_path):
    server = LlamaServer(
        fake_server(tmp_path, "echo boom; exit 3"),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ports=free_ports(1),
    )

    with pytest.raises(ParityError, match="exited"), server:
        pass

    assert "boom" in (tmp_path / "log").read_text()


def test_server_moves_to_the_next_port_when_its_bind_loses_a_race(tmp_path):
    first, second = free_ports(2)
    server = LlamaServer(
        python_server(tmp_path, busy=(first,)),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ready_timeout=20,
        ports=[first, second],
    )

    with server:
        assert server.port == second
        assert f"--port {second}" in " ".join(server.command)
        proc = server.proc

    assert proc is not None and proc.poll() is not None
    assert "couldn't bind" in (tmp_path / "log").read_text()


def test_server_fails_when_every_port_is_taken(tmp_path):
    ports = free_ports(2)
    server = LlamaServer(
        python_server(tmp_path, busy=tuple(ports)),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ports=ports,
    )

    with pytest.raises(ParityError, match="no free port"), server:
        pass


def test_server_skips_ports_another_process_already_holds(tmp_path):
    held, free = free_ports(2)
    with socket.socket() as other:
        other.bind(("127.0.0.1", held))
        other.listen()
        server = LlamaServer(
            python_server(tmp_path), tmp_path / "m.gguf", tmp_path / "log", ports=[held, free]
        )
        with server:
            assert server.port == free


def test_a_health_answer_alone_does_not_make_the_server_ready(tmp_path):
    # /health answers 200, but the server never logged that it listens on our port:
    # the answer could come from another process, so it is not ready.
    server = LlamaServer(
        python_server(tmp_path, announce=False),
        tmp_path / "m.gguf",
        tmp_path / "log",
        ready_timeout=3,
        ports=free_ports(1),
    )

    with pytest.raises(ParityError, match="ready"), server:
        pass


# ---- model input ----


def test_model_input_strips_surrounding_whitespace_like_sentence_transformers():
    pseudo_c = "\nundefined8 f(void)\n\n{\n  return 0;\n}\n\n"

    assert model_input(pseudo_c) == "undefined8 f(void)\n\n{\n  return 0;\n}"


def test_model_input_keeps_inner_whitespace_and_clean_text():
    assert model_input("int f(void) {\n  return 0;\n}") == "int f(void) {\n  return 0;\n}"
    assert model_input("  \t a  b \n") == "a  b"


def test_request_body_sends_the_model_input_as_ebsim_sends_requests():
    body = request_body("\nint f(void);\n\n")

    assert body == {"model": "parity", "input": "int f(void);", "truncate_prompt_tokens": -1}


def test_request_body_passes_token_ids_through():
    body = request_body([151643, 42])

    assert body == {"model": "parity", "input": [151643, 42], "truncate_prompt_tokens": -1}


def test_pinned_server_can_pick_the_cuda_variant(tmp_path, monkeypatch):
    pins = tmp_path / "pins.toml"
    pins.write_text(
        "[llama_cpp]\n"
        'tag = "b1"\ncommit = "c"\nrelease_url = "https://r"\nsource_url = "https://s"\n'
        f'source_sha256 = "{"0" * 64}"\ngguf_version = "0.1"\n'
        "[[server]]\n"
        'os = "linux"\narch = "x64"\nvariant = "cpu"\nasset = "cpu.tar.gz"\nsize = 1\n'
        f'sha256 = "{"1" * 64}"\n'
        "[[server]]\n"
        'os = "linux"\narch = "x64"\nvariant = "cuda-12.8"\nasset = "cuda.tar.gz"\nsize = 2\n'
        f'sha256 = "{"2" * 64}"\n'
    )
    fetched = []
    monkeypatch.setattr(parity, "host_platform", lambda: ("linux", "x64"))
    monkeypatch.setattr(parity, "fetch", lambda _r, url, dest, *_a: fetched.append(url) or dest)
    monkeypatch.setattr(parity, "extract", lambda _a, dest, _s, _parts: dest)
    monkeypatch.setattr(parity, "find_one", lambda root, name: root / name)
    monkeypatch.setattr(parity.Runner, "run", lambda *_a, **_k: "version: b1\n")

    server, info, library = parity.pinned_server(pins, tmp_path / "cache", variant="cuda-12.8")

    assert fetched == ["https://r/cuda.tar.gz"]
    assert server == tmp_path / "cache" / "b1" / "bin-linux-x64-cuda-12.8" / "llama-server"
    assert info["asset"]["variant"] == "cuda-12.8"
    assert info["version"] == "version: b1"
    assert library == []  # no parts


def test_pinned_server_unpacks_the_cuda_runtime_part_into_the_servers_tree(tmp_path, monkeypatch):
    import hashlib
    import io
    import tarfile

    remote = tmp_path / "remote"
    remote.mkdir()

    def fake_archive(name, files):
        path = remote / name
        with tarfile.open(path, "w:gz") as t:
            for member, (data, mode) in files.items():
                info = tarfile.TarInfo(member)
                info.size, info.mode = len(data), mode
                t.addfile(info, io.BytesIO(data))
        body = path.read_bytes()
        return (
            f'asset = "{name}", size = {len(body)}, sha256 = "{hashlib.sha256(body).hexdigest()}"'
        )

    script = b'#!/bin/sh\necho "version: b1 LD=$LD_LIBRARY_PATH"\n'
    server = fake_archive("cuda.tar.gz", {"build/bin/llama-server": (script, 0o755)})
    part = fake_archive("cudart.tar.gz", {"cudart-x/libcudart.so.12": (b"runtime", 0o644)})
    pins = tmp_path / "pins.toml"
    pins.write_text(
        "[llama_cpp]\n"
        f'tag = "b1"\ncommit = "c"\nrelease_url = "{remote.as_uri()}"\n'
        f'source_url = "https://s"\nsource_sha256 = "{"0" * 64}"\ngguf_version = "0.1"\n'
        '[[server]]\nos = "linux"\narch = "x64"\nvariant = "cuda-12.8"\n'
        f"{server.replace(', ', chr(10))}\nparts = [{{ {part} }}]\n"
    )
    monkeypatch.setattr(parity, "host_platform", lambda: ("linux", "x64"))

    monkeypatch.delenv("LD_LIBRARY_PATH", raising=False)
    binary, info, library = parity.pinned_server(pins, tmp_path / "cache", variant="cuda-12.8")

    tree = binary.parents[2]  # <tree>/build/bin/llama-server
    assert binary.name == "llama-server"
    assert (tree / "cudart-x" / "libcudart.so.12").read_bytes() == b"runtime"  # same tree
    assert library == [tree / "cudart-x"]  # the part's top folder, for LD_LIBRARY_PATH
    assert (tmp_path / "cache" / "b1" / "cudart.tar.gz").is_file()  # fetched and cached
    assert [p["asset"] for p in info["asset"]["parts"]] == ["cudart.tar.gz"]
    assert info["version"] == f"version: b1 LD={tree / 'cudart-x'}"  # --version gets it too


VERSIONS = {"sentence_transformers": "5.2.0", "transformers": "4.57.6", "torch": "2.11.0"}


def test_reference_cache_key_follows_the_texts_not_the_file_metadata():
    a = reference_key(["x", "y"], "sha", "cpu", VERSIONS)

    assert a == reference_key(["x", "y"], "sha", "cpu", dict(VERSIONS))
    assert a != reference_key(["x", "z"], "sha", "cpu", VERSIONS)
    assert a != reference_key(["x", "y"], "other", "cpu", VERSIONS)
    assert a != reference_key(["x", "y"], "sha", "mps", VERSIONS)
    assert a != reference_key(["xy"], "sha", "cpu", VERSIONS)


@pytest.mark.parametrize("library", sorted(VERSIONS))
def test_reference_cache_key_changes_with_each_reference_library_version(library):
    upgraded = {**VERSIONS, library: "99.0"}

    assert reference_key(["x"], "sha", "cpu", VERSIONS) != reference_key(
        ["x"], "sha", "cpu", upgraded
    )


def test_reference_cache_key_needs_every_reference_library_version():
    with pytest.raises(ValueError, match="torch"):
        reference_key(["x"], "sha", "cpu", {"sentence_transformers": "1", "transformers": "1"})


# ---- which files are compared ----


def manifest(*quants: str) -> dict:
    files = [
        {"name": f"m-{q}.gguf", "kind": "model", "quant": q, "size": 1, "sha256": "a" * 64}
        for q in quants
    ]
    files.append({"name": "server.zip", "kind": "server", "quant": None})
    return {"files": files}


def result(quant: str, passed: bool = True) -> dict:
    return {"quant": quant, "passed": passed}


@pytest.mark.parametrize(
    "results",
    [[], [result("F16")], [result("Q8_0")], [result("F16"), result("F16")]],
    ids=["none", "F16 only", "Q8_0 only", "F16 twice"],
)
def test_overall_verdict_never_passes_without_every_quantization(results):
    assert overall_passed(results) is False


def test_overall_verdict_passes_only_when_both_files_pass():
    assert overall_passed([result("F16"), result("Q8_0")]) is True
    assert overall_passed([result("F16"), result("Q8_0", passed=False)]) is False


# ---- token counts ----


def test_token_count_mismatch_fails_the_file_and_names_the_inputs():
    r = {"quant": "Q8_0", "passed": True, "failures": []}

    gated = gate_token_counts(r, ["a", "b", "c"], [10, 20, 30], [10, 21, 29])

    assert gated["passed"] is False
    assert gated["token_count_mismatches"] == ["b", "c"]
    assert any("b, c" in f for f in gated["failures"])


def test_matching_token_counts_leave_the_verdict_alone():
    r = {"quant": "F16", "passed": True, "failures": []}

    gated = gate_token_counts(r, ["a", "b"], [10, 20], [10, 20])

    assert gated["passed"] is True
    assert gated["token_count_mismatches"] == []
    assert gated["failures"] == []


# ---- exit codes ----


def run_main(monkeypatch, tmp_path, outcome):
    def fake_run(ns):
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(parity, "run", fake_run)
    return main(["--checkpoint", str(tmp_path / "ckpt"), "--out", str(tmp_path)])


def test_main_exits_0_when_every_file_passes(monkeypatch, tmp_path):
    assert run_main(monkeypatch, tmp_path, {"passed": True, "files": []}) == 0
    assert json.loads((tmp_path / "parity.json").read_text())["passed"] is True


def test_main_exits_1_on_a_threshold_failure(monkeypatch, tmp_path):
    assert run_main(monkeypatch, tmp_path, {"passed": False, "files": []}) == 1
    assert json.loads((tmp_path / "parity.json").read_text())["passed"] is False


@pytest.mark.parametrize(
    "error",
    [
        ParityError("bad corpus"),
        FileNotFoundError("no build-manifest.json"),
        urllib.error.URLError("connection refused"),
        TimeoutError("timed out"),
        ValueError("no agreed thresholds"),
        KeyError("checkpoint"),
    ],
    ids=["parity", "missing file", "url", "timeout", "value", "key"],
)
def test_main_exits_2_on_any_error_and_writes_no_verdict(monkeypatch, tmp_path, capsys, error):
    assert run_main(monkeypatch, tmp_path, error) == 2
    assert not (tmp_path / "parity.json").exists()
    assert "parity: error:" in capsys.readouterr().err


def test_main_exits_2_on_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--no-such-flag"])

    assert exc.value.code == 2


# ---- the server prompt limit ----


def test_server_prompt_limit_is_one_below_the_context():
    from model_artifacts.parity import SERVER_PROMPT_LIMIT, server_prompt_limit

    assert server_prompt_limit(32768) == 32767
    assert SERVER_PROMPT_LIMIT == 32767


def test_check_prompt_lengths_refuses_an_input_that_fills_the_context():
    from model_artifacts.parity import check_prompt_lengths

    check_prompt_lengths([10, 32767])
    with pytest.raises(ParityError, match="32767"):
        check_prompt_lengths([10, 32768])


def test_cached_reference_vectors_are_length_checked_too(tmp_path):
    from model_artifacts.parity import cached_reference

    cache = tmp_path / "parity-reference.npz"

    def old_cache():  # what the code before the 32767 cap could have cached
        return np.zeros((2, 4), dtype=np.float32), [10, 32768], {"device": "cpu"}

    with pytest.raises(ParityError, match="32767"):
        cached_reference(cache, "k", old_cache)
    np.savez(
        cache,
        key=np.array("k"),
        vectors=np.zeros((2, 4), dtype=np.float32),
        tokens=np.array([10, 32768]),
        info=np.array("{}"),
    )
    with pytest.raises(ParityError, match="32767"):
        cached_reference(cache, "k", lambda: pytest.fail("must reuse the cache"))


# ---- options for engine measurements ----


def test_parse_args_collects_repeated_server_args():
    ns = parity.parse_args(["--checkpoint", "c", "--server-arg=-fa", "--server-arg=on"])

    assert ns.server_arg == ["-fa", "on"]


def test_parse_args_defaults_for_the_measurement_options():
    ns = parity.parse_args(["--checkpoint", "c"])

    assert ns.server_arg == []
    assert ns.result is None
    assert ns.max_tokens is None


@pytest.mark.parametrize("value", ["0", "-1", "32768"])
def test_parse_args_refuses_a_max_tokens_outside_the_server_prompt_limit(value, capsys):
    with pytest.raises(SystemExit) as exc:
        parity.parse_args(["--checkpoint", "c", "--max-tokens", value])

    assert exc.value.code == 2
    assert "--max-tokens" in capsys.readouterr().err


def test_result_path_defaults_to_out_parity_json_and_expands_both(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    default = parity.parse_args(["--checkpoint", "c", "--out", "~/outputs"])
    chosen = parity.parse_args(["--checkpoint", "c", "--result", "~/scratch/parity-fa.json"])

    assert parity.result_path(default) == (tmp_path / "home" / "outputs" / "parity.json").resolve()
    assert parity.result_path(chosen) == (tmp_path / "home/scratch/parity-fa.json").resolve()


def test_result_option_writes_the_verdict_elsewhere(monkeypatch, tmp_path):
    monkeypatch.setattr(parity, "run", lambda ns: {"passed": True, "files": []})
    result = tmp_path / "scratch" / "parity-fa.json"
    result.parent.mkdir()

    code = main(["--checkpoint", "c", "--out", str(tmp_path), "--result", str(result)])

    assert code == 0
    assert json.loads(result.read_text())["passed"] is True
    assert not (tmp_path / "parity.json").exists()


def test_server_log_path_sits_next_to_the_result(tmp_path):
    assert parity.server_log_path(tmp_path / "parity.json", "Q8_0") == (
        tmp_path / "parity-server-Q8_0.log"
    )
    assert parity.server_log_path(tmp_path / "parity-fa.json", "F16") == (
        tmp_path / "parity-fa-server-F16.log"
    )


def test_server_payloads_send_inputs_over_max_tokens_as_cut_ids():
    texts = ["\na\n", "\nb\n", "\nc\n"]
    tokens = [10, 20, 30]
    cut = {2: list(range(20))}

    payloads = parity.server_payloads(texts, tokens, cut, limit=20)

    assert payloads == ["a", "b", list(range(20))]


def test_expected_server_tokens_are_capped_at_max_tokens():
    assert parity.expected_server_tokens([10, 20, 30], None) == [10, 20, 30]
    assert parity.expected_server_tokens([10, 20, 30], 20) == [10, 20, 20]


def run_compare_with_cut(cut_cosine: float, cut_ids=("c39",)):
    ref_c, ref_q, cand_c, cand_q, c_tok, q_tok = file_inputs(0.99995)
    cand_c = cand_c.copy()
    # Corpus row 39 (the top-1 of query 39 only) is the over-long input the server got cut.
    cand_c[39] = tilted(ref_c[39:40], cut_cosine, seed=11)[0]
    c_tok = [*c_tok[:39], 30000]
    return compare(
        "F16",
        ref_corpus=ref_c,
        ref_queries=ref_q,
        cand_corpus=cand_c,
        cand_queries=cand_q,
        corpus_ids=[f"c{i}" for i in range(len(ref_c))],
        query_ids=[f"q{i}" for i in range(len(ref_q))],
        corpus_tokens=c_tok,
        query_tokens=q_tok,
        cut_ids=list(cut_ids),
    )


def test_cut_inputs_are_excluded_from_the_cosine_threshold():
    r = run_compare_with_cut(0.99)

    assert r["passed"] is True, r["failures"]
    assert r["cosine"]["n"] == 89
    assert r["cosine"]["min"] == pytest.approx(0.99995)
    assert r["cut_inputs"] == [{"id": "c39", "tokens": 30000, "cosine": pytest.approx(0.99)}]
    # Every input still appears with its cosine.
    assert len(r["per_input"]) == 90


def test_compare_without_cut_inputs_lists_none():
    assert run_compare("F16", 0.99995)["cut_inputs"] == []


def test_the_same_low_cosine_fails_the_check_when_the_input_was_not_cut():
    r = run_compare_with_cut(0.99, cut_ids=())

    assert r["passed"] is False
    assert r["cosine"]["min"] == pytest.approx(0.99)


def compare_q8_with_cut_top1s(cut_ids):
    """Q8_0 file in which cut rows change 6 top-1s, 2 more than the threshold allows."""
    ref_c, ref_q, cand_c, cand_q, c_tok, q_tok = file_inputs(0.9999)
    cand_c = cand_c.copy()
    # Rows 30 to 32 (each the reference top-1 of one query) are cut and moved, but stay those
    # queries' top-1. Rows 33 to 35, also cut, land on queries 20 to 22: queries 20 to 22 now
    # find them, and queries 33 to 35 lose their own row.
    cand_c[30:33] = tilted(ref_c[30:33], 0.5, seed=11)
    cand_c[33:36] = cand_q[20:23]
    return compare(
        "Q8_0",
        ref_corpus=ref_c,
        ref_queries=ref_q,
        cand_corpus=cand_c,
        cand_queries=cand_q,
        corpus_ids=[f"c{i}" for i in range(len(ref_c))],
        query_ids=[f"q{i}" for i in range(len(ref_q))],
        corpus_tokens=c_tok,
        query_tokens=q_tok,
        cut_ids=list(cut_ids),
    )


def test_cut_inputs_are_excluded_from_the_top1_threshold():
    r = compare_q8_with_cut_top1s([f"c{i}" for i in range(30, 36)])

    assert r["passed"] is True, r["failures"]
    assert r["top1_lost"] == ["q20", "q21", "q22", "q33", "q34", "q35"]
    # Queries whose reference or served top-1 is a cut input are left out and reported,
    # whether or not their top-1 changed (30 to 32 kept theirs).
    assert r["top1_excluded"] == ["q20", "q21", "q22", "q30", "q31", "q32", "q33", "q34", "q35"]
    # The reported top-1 count still covers every query, as a search would see it.
    assert r["top1_kept"] == 44


def test_the_same_top1_changes_fail_q8_when_the_inputs_were_not_cut():
    r = compare_q8_with_cut_top1s([])

    assert r["passed"] is False
    assert any("top-1 kept on 44 of 50 queries" in f for f in r["failures"])
    assert r["top1_excluded"] == []


def test_a_cut_query_is_left_out_of_the_top1_threshold():
    r = compare_q8_with_cut_top1s([*(f"c{i}" for i in range(30, 36)), "q5"])

    assert "q5" in r["top1_excluded"]
    assert [c["id"] for c in r["cut_inputs"]][-1] == "q5"


# ---- run, with the model and the server faked ----


class FakeServer:
    """Answers every input with the reference vector, or a tilted one for cut inputs."""

    instances: ClassVar[list["FakeServer"]] = []

    def __init__(self, server_bin, gguf, log_path, extra_args=(), library_path=()):
        self.log_path = log_path
        self.extra_args = tuple(extra_args)
        self.library_path = list(library_path)
        self.payloads: list = []
        self.command = ["srv", "-m", str(gguf), *self.extra_args]
        FakeServer.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def embed(self, payload):
        i = len(self.payloads)
        self.payloads.append(payload)
        vec = FAKE_REF[i]
        if isinstance(payload, list):
            return list(tilted(vec[None, :], 0.98, seed=i)[0]), len(payload)
        return list(vec), FAKE_TOKENS[i]


FAKE_CORPUS, FAKE_QUERIES = corpus_and_queries()
FAKE_REF = np.vstack([FAKE_CORPUS, FAKE_QUERIES])
# Corpus row 38 is exactly at max_tokens=20 (sent whole), row 39 is over it (cut).
FAKE_TOKENS = [10] * 38 + [20, 30] + [10] * 50


def fake_run_inputs(monkeypatch, tmp_path):
    FakeServer.instances.clear()
    out = tmp_path / "out"
    out.mkdir()
    build = {"checkpoint": {"model_safetensors_sha256": "c" * 64}, **manifest("F16", "Q8_0")}
    (out / "build-manifest.json").write_text(json.dumps(build))
    functions = [{"id": f"c{i}", "text": f"\nf{i}\n"} for i in range(len(FAKE_CORPUS))]
    queries = [{"id": f"q{i}", "text": f"\nq{i}\n"} for i in range(len(FAKE_QUERIES))]
    info = {"files": {}, "projects": []}
    monkeypatch.setattr(parity, "sha256_file", lambda _p: "c" * 64)
    monkeypatch.setattr(parity, "load_corpus", lambda _d: (functions, queries, info))
    monkeypatch.setattr(parity, "reference_versions", lambda: {})
    monkeypatch.setattr(parity, "reference_key", lambda *_a: "k")
    monkeypatch.setattr(
        parity, "cached_reference", lambda *_a: (FAKE_REF, FAKE_TOKENS, {"device": "cpu"})
    )
    monkeypatch.setattr(
        parity, "pinned_server", lambda *_a, **_k: ("srv", {"tag": "b1"}, [Path("/b/cudart-x")])
    )
    monkeypatch.setattr(parity, "verify_file", lambda *_a: None)
    monkeypatch.setattr(parity, "LlamaServer", FakeServer)
    cut_calls = []

    def fake_cut(checkpoint, texts, tokens, limit):
        cut_calls.append(limit)
        return {i: list(range(limit)) for i, n in enumerate(tokens) if n > limit}

    monkeypatch.setattr(parity, "cut_token_ids", fake_cut)
    return out, cut_calls


def test_parity_starts_each_server_with_the_parts_library_path(monkeypatch, tmp_path):
    out, _ = fake_run_inputs(monkeypatch, tmp_path)
    ns = parity.parse_args(["--checkpoint", str(tmp_path / "ckpt"), "--out", str(out)])

    parity.run(ns)

    assert FakeServer.instances
    assert all(s.library_path == [Path("/b/cudart-x")] for s in FakeServer.instances)


def test_inputs_over_max_tokens_are_cut_and_excluded_from_thresholds(monkeypatch, tmp_path):
    out, cut_calls = fake_run_inputs(monkeypatch, tmp_path)
    result = tmp_path / "scratch" / "parity-c8k.json"
    result.parent.mkdir()
    ns = parity.parse_args(
        [
            "--checkpoint",
            str(tmp_path / "ckpt"),
            "--out",
            str(out),
            "--result",
            str(result),
            "--max-tokens",
            "20",
            "--server-arg=-c",
            "--server-arg=8192",
        ]
    )

    report = parity.run(ns)

    assert cut_calls == [20]
    assert report["max_tokens"] == 20
    assert report["server_args"] == ["-c", "8192"]
    for server in FakeServer.instances:
        assert server.extra_args == ("-c", "8192")
        # The 30-token input goes as 20 ids; the 20-token input goes whole, as text.
        assert server.payloads[39] == list(range(20))
        assert server.payloads[38] == "f38"
    for f in report["files"]:
        assert f["passed"] is True, f["failures"]
        assert [c["id"] for c in f["cut_inputs"]] == ["c39"]
        assert f["cut_inputs"][0]["cosine"] == pytest.approx(0.98)
        # c39 is the top-1 of q39 only, so only q39 is left out of the top-1 check.
        assert f["top1_excluded"] == ["q39"]
        assert f["token_count_mismatches"] == []
    assert report["passed"] is True
    assert sorted(s.log_path.name for s in FakeServer.instances) == [
        "parity-c8k-server-F16.log",
        "parity-c8k-server-Q8_0.log",
    ]


def test_a_missing_result_folder_stops_before_the_reference(monkeypatch, tmp_path):
    out, _ = fake_run_inputs(monkeypatch, tmp_path)
    monkeypatch.setattr(
        parity, "cached_reference", lambda *_a: pytest.fail("must stop before the reference")
    )
    missing = tmp_path / "no-such-folder" / "parity-fa.json"
    ns = parity.parse_args(
        ["--checkpoint", str(tmp_path / "ckpt"), "--out", str(out), "--result", str(missing)]
    )

    with pytest.raises(ParityError, match="no-such-folder"):
        parity.run(ns)


def test_cutting_every_input_is_a_parity_error_before_any_server(monkeypatch, tmp_path):
    out, _ = fake_run_inputs(monkeypatch, tmp_path)
    ns = parity.parse_args(
        ["--checkpoint", str(tmp_path / "ckpt"), "--out", str(out), "--max-tokens", "1"]
    )

    with pytest.raises(ParityError, match="every input"):
        parity.run(ns)
    assert FakeServer.instances == []


def test_run_without_max_tokens_cuts_nothing_and_records_it(monkeypatch, tmp_path):
    out, cut_calls = fake_run_inputs(monkeypatch, tmp_path)
    ns = parity.parse_args(["--checkpoint", str(tmp_path / "ckpt"), "--out", str(out)])

    report = parity.run(ns)

    assert cut_calls == []
    assert report["max_tokens"] is None
    assert report["server_args"] == []
    assert all(f["cut_inputs"] == [] for f in report["files"])
    assert sorted(s.log_path for s in FakeServer.instances) == [
        out / "parity-server-F16.log",
        out / "parity-server-Q8_0.log",
    ]
