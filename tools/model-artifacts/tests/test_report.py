import json
import re
from dataclasses import replace

import pytest
from artifact_fixtures import (
    benchmark_report,
    build_manifest,
    fingerprint_report,
    gguf_name,
    parity_report,
    write_run_outputs,
)

from model_artifacts import finalize, report
from model_artifacts.build import PROJECT_DIR, load_pins
from model_artifacts.manifest import write_manifest


def inputs(tmp_path):
    ggufs = write_run_outputs(tmp_path)
    args = {
        "build": build_manifest(ggufs),
        "parity": parity_report(ggufs),
        "fingerprint": fingerprint_report(ggufs),
        "benchmark": benchmark_report(ggufs),
    }
    pins = replace(load_pins(PROJECT_DIR / "pins.toml"), hf_checkpoint=None)
    manifest = finalize.final_manifest(
        args["build"], pins, args["parity"], args["fingerprint"], args["benchmark"]
    )
    path = tmp_path / "manifest.json"
    write_manifest(manifest, path)
    return {**args, "manifest": json.loads(path.read_text("utf-8"))}


@pytest.fixture
def page(tmp_path):
    return report.render(**inputs(tmp_path))


def section(page: str, heading: str) -> str:
    """The HTML from ``heading``'s h2 to the next h2."""
    start = page.index(f">{heading}</h2>")
    end = page.find("<h2", start)
    return page[start : end if end != -1 else len(page)]


def test_page_is_one_self_contained_html_document(page):
    assert page.startswith("<!doctype html>")
    assert "<title>" in page
    assert "<style>" in page
    for external in ("<script", "<link", "src=", "http://", "https://", "@import", "url("):
        assert external not in page


def test_page_has_no_em_dash_and_no_emoji(page):
    assert "\u2014" not in page
    assert not re.search("[\U0001f300-\U0001faff☀-➿]", page)


def test_build_facts_list_tag_gguf_version_and_both_files(page):
    s = section(page, "Build")
    assert "b12651" in s
    assert "0.19.0" in s
    for quant in ("F16", "Q8_0"):
        assert gguf_name(quant) in s
    assert "c" * 64 in s  # checkpoint SHA-256


def test_parity_table_shows_each_file_against_its_thresholds(page):
    s = section(page, "Parity")
    assert "0.9999968" in s  # F16 minimum cosine
    assert "0.9993480" in s  # Q8_0 minimum cosine
    assert "49 of 50" in s
    assert "0.9999" in s and "0.999" in s
    assert "pass" in s


def test_fingerprint_shows_cpu_and_hybrid_cuda_numbers_and_the_threshold(page):
    s = section(page, "Fingerprint")
    assert "0.995" in s
    assert "0.9995648" in s  # Q8_0 CPU
    assert "0.9991136" in s  # Q8_0 hybrid CUDA
    assert "0.9999805" in s  # F16 hybrid CUDA
    assert "0.2045687" in s  # base model, rejected
    assert "0.999" in s  # the earlier threshold is named


def test_benchmark_shows_both_directions_and_the_decision(page):
    s = section(page, "Benchmark")
    for value in ("0.4217", "0.4220", "0.4218", "0.4111", "0.4110", "0.4112"):
        assert value in s
    assert "Decomp-to-Src" in s and "Src-to-Decomp" in s
    assert "-0.00024" in s and "0.00064" in s
    assert gguf_name("Q8_0") in s
    assert "contains 0" in s


def test_sanity_check_states_the_gap_as_unexplained(page):
    s = section(page, "Sanity check at 2048 tokens")
    assert "0.4172" in s
    assert "0.4104" in s
    assert "+0.0068" in s
    assert "unexplained" in s


def test_backend_split_deviation_names_the_layers_per_file(page):
    s = section(page, "Benchmark backend")
    assert "7 of 29" in s
    assert "9 of 29" in s
    assert "CPU" in s


def test_token_cap_explains_32767(page):
    s = section(page, "Input cap: 32767 tokens")
    assert "32768" in s
    assert "17" in s  # inputs sent as truncated token ids


def test_manifest_section_lists_every_file_and_the_default(page):
    s = section(page, "Manifest")
    assert "llama-b12651-bin-win-cpu-arm64.zip" in s
    assert "cuda-12.8" in s
    assert gguf_name("Q8_0") in s


def test_manifest_section_shows_each_part_with_its_server(page):
    rows = section(page, "Manifest").split("<tr>")
    [part] = [r for r in rows if "cudart-llama-bin-win-cuda-12.4-x64.zip" in r]
    [server] = [r for r in rows if "llama-b12651-bin-win-cuda-12.4-x64.zip" in r and r != part]

    assert "server-part" in part
    assert "windows/x64 cuda-12.4" in part
    assert "part of <code>llama-b12651-bin-win-cuda-12.4-x64.zip</code>" in part
    assert "1 part" in server
    assert "server archive and its parts" in section(page, "Manifest")


def test_values_from_the_inputs_are_escaped(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["decision"]["reason"] = "<b>bold</b> & more"

    page = report.render(**args)

    assert "<b>bold</b>" not in page
    assert "&lt;b&gt;bold&lt;/b&gt; &amp; more" in page


def test_main_writes_report_html(tmp_path, capsys):
    inputs(tmp_path)

    code = report.main(["--build-out", str(tmp_path)])

    assert code == 0
    page = (tmp_path / "report.html").read_text("utf-8")
    assert "Fingerprint" in page
    assert "report.html" in capsys.readouterr().out


def test_main_fails_without_a_manifest(tmp_path, capsys):
    write_run_outputs(tmp_path)

    code = report.main(["--build-out", str(tmp_path)])

    assert code == 2
    assert not (tmp_path / "report.html").exists()
    assert "manifest.json" in capsys.readouterr().err


# ---- prose follows the inputs ----


def test_fingerprint_headings_name_the_measured_backends(tmp_path):
    args = inputs(tmp_path)
    args["fingerprint"]["llama_server"]["asset"] = {"os": "linux", "arch": "x64", "variant": "cpu"}

    s = section(report.render(**args), "Fingerprint")

    assert "linux/x64" in s
    assert "macos" not in s.lower()
    assert "hybrid CUDA and CPU layers" in s


def test_fingerprint_intro_names_the_file_with_the_lowest_probe(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["fingerprint_cuda"]["F16"]["min_cosine"] = 0.9990001

    s = section(report.render(**args), "Fingerprint")

    assert "F16 file reached only 0.9990001" in s


def test_backend_says_different_gpus_only_when_they_differ(tmp_path):
    args = inputs(tmp_path)
    page = report.render(**args)
    assert "different GPUs (F16 on GPU 0, Q8_0 on GPU 1)" in section(page, "Benchmark backend")

    args["benchmark"]["run"]["F16"]["gpu"]["index"] = 1
    s = section(report.render(**args), "Benchmark backend")

    assert "different GPUs" not in s
    assert "the same GPU" in s


def test_backend_reads_the_extra_flags_from_the_run(tmp_path):
    args = inputs(tmp_path)
    for split in args["benchmark"]["backend_split"].values():
        split["extra_flags"] = ["-t", "8"]

    s = section(report.render(**args), "Benchmark backend")

    assert "-t 8" in s
    assert "--poll" not in s
    assert "The flags were identical" in s

    args["benchmark"]["backend_split"]["F16"]["extra_flags"] = ["-t", "4"]
    s = section(report.render(**args), "Benchmark backend")

    assert "The extra flags differed" in s


def test_backend_compares_the_difference_with_the_tolerance(tmp_path):
    args = inputs(tmp_path)
    s = section(report.render(**args), "Benchmark backend")
    assert "within the 0.005 tolerance" in s

    args["benchmark"]["decision"]["delta"] = 0.012
    s = section(report.render(**args), "Benchmark backend")

    assert "within" not in s
    assert "exceeds the 0.005 tolerance" in s


def test_backend_fit_sentence_follows_the_recorded_layers(tmp_path):
    args = inputs(tmp_path)
    s = section(report.render(**args), "Benchmark backend")
    assert "kept only some layers on the GPU (F16 7 of 29, Q8_0 9 of 29)" in s

    for split in args["benchmark"]["backend_split"].values():
        split["gpu_layers"], split["cpu_layers"] = 29, 0
    s = section(report.render(**args), "Benchmark backend")

    assert "only some layers" not in s
    assert "every layer of both files ran on the GPU" in s

    args["benchmark"]["backend_split"]["Q8_0"]["gpu_layers"] = 9
    s = section(report.render(**args), "Benchmark backend")

    assert "F16 ran every layer on the GPU; Q8_0 kept 9 of 29 on the GPU" in s


# ---- signed delta (Q8_0 better is not "beyond the tolerance") ----


def test_a_negative_delta_says_q8_0_ranked_better(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["decision"]["delta"] = -0.012

    s = section(report.render(**args), "Benchmark backend")

    assert "exceeds" not in s
    assert "Q8_0 ranked better" in s


# ---- token-count mismatches are shown ----


def test_cap_section_shows_the_token_count_mismatches(tmp_path):
    args = inputs(tmp_path)
    server = args["benchmark"]["run"]["Q8_0"]["server"]
    server["token_count_mismatch_ids"] = [{"function_id": 41, "input": "decompilation"}]

    s = section(report.render(**args), "Input cap: 32767 tokens")

    assert "Token count differs from the reference" in s
    assert ">6<" in s  # the fixture records 6 per file
    assert "41 (decompilation)" in s


# ---- inputs must describe the manifest's files ----


def write_all(tmp_path, args):
    for name, key in (
        ("manifest.json", "manifest"),
        ("build-manifest.json", "build"),
        ("parity.json", "parity"),
        ("fingerprint.json", "fingerprint"),
        ("benchmark.json", "benchmark"),
    ):
        (tmp_path / name).write_text(json.dumps(args[key]), "utf-8")


def test_main_refuses_parity_measured_on_other_bytes(tmp_path, capsys):
    args = inputs(tmp_path)
    args["parity"]["files"][0]["sha256"] = "9" * 64
    write_all(tmp_path, args)

    assert report.main(["--build-out", str(tmp_path)]) == 2
    assert "parity" in capsys.readouterr().err
    assert not (tmp_path / "report.html").exists()


def test_main_refuses_a_build_manifest_for_other_files(tmp_path, capsys):
    args = inputs(tmp_path)
    args["build"]["files"][1]["sha256"] = "9" * 64
    write_all(tmp_path, args)

    assert report.main(["--build-out", str(tmp_path)]) == 2
    assert "build-manifest.json" in capsys.readouterr().err


def test_main_refuses_a_fingerprint_other_than_the_manifests(tmp_path, capsys):
    args = inputs(tmp_path)
    args["fingerprint"]["fingerprint"]["vectors"][0][0] = 0.5
    write_all(tmp_path, args)

    assert report.main(["--build-out", str(tmp_path)]) == 2
    assert "fingerprint" in capsys.readouterr().err


def test_main_refuses_a_benchmark_default_other_than_the_manifests(tmp_path, capsys):
    args = inputs(tmp_path)
    args["manifest"]["default_model_file"] = args["manifest"]["files"][0]["name"]  # F16
    write_all(tmp_path, args)

    assert report.main(["--build-out", str(tmp_path)]) == 2
    assert "default" in capsys.readouterr().err


# ---- nits from the fix-wave re-review ----


def test_cap_table_says_none_when_zero_mismatches_were_recorded(tmp_path):
    args = inputs(tmp_path)
    for q in ("F16", "Q8_0"):
        server = args["benchmark"]["run"][q]["server"]
        server["token_count_mismatches"] = 0
        server["token_count_mismatch_ids"] = []

    s = section(report.render(**args), "Input cap: 32767 tokens")

    assert "not recorded" not in s
    assert ">none<" in s
    assert "differed from the reference" not in s  # no "on a few inputs" text at zero


def test_tolerance_wording_uses_the_rules_epsilon(tmp_path):
    from model_artifacts.default_rule import EPS, TOLERANCE

    args = inputs(tmp_path)
    args["benchmark"]["decision"]["delta"] = TOLERANCE + EPS / 2  # within the rule

    s = section(report.render(**args), "Benchmark backend")

    assert "within the 0.005 tolerance" in s
    assert report.TOLERANCE == TOLERANCE


@pytest.mark.parametrize("position", ["F16", "Q8_0"])
def test_a_non_finite_cuda_probe_minimum_is_shown_as_the_lowest(tmp_path, position):
    args = inputs(tmp_path)
    args["benchmark"]["fingerprint_cuda"][position]["min_cosine"] = None

    page = report.render(**args)
    s = section(page, "Fingerprint")

    assert f"correct {position} file reached only non-finite" in s
    assert "non-finite (lowest)" in page


# ---- absent data is said to be absent ----


def test_no_cuda_fingerprint_reads_not_recorded(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["fingerprint_cuda"] = {}

    page = report.render(**args)

    assert "non-finite" not in page
    assert "lowest same-model probe not recorded" in page
    assert "n/a" not in page
    assert "not recorded" in section(page, "Fingerprint")


def test_cap_section_says_counts_were_not_recorded(tmp_path):
    args = inputs(tmp_path)
    for q in ("F16", "Q8_0"):
        del args["benchmark"]["run"][q]["server"]["token_count_mismatches"]

    s = section(report.render(**args), "Input cap: 32767 tokens")

    assert "differed" not in s
    assert "not recorded" in s and "matched" not in s


def test_cap_section_says_matched_only_when_both_files_were_recorded(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["run"]["F16"]["server"]["token_count_mismatches"] = 0
    del args["benchmark"]["run"]["Q8_0"]["server"]

    s = section(report.render(**args), "Input cap: 32767 tokens")

    assert "matched" not in s
    assert "not recorded" in s


def test_the_report_never_says_n_a(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["fingerprint_cuda"] = {}
    args["parity"]["files"][0]["top10_agreement"] = None

    assert "n/a" not in report.render(**args)


def test_got_treats_a_null_value_like_a_missing_one():
    assert report.got({"k": None}, "k") == "not recorded"
    assert report.got({}, "k") == "not recorded"
    assert report.got({"k": 0}, "k") == "0"


def test_null_input_values_read_not_recorded_everywhere(tmp_path):
    args = inputs(tmp_path)
    args["build"]["checkpoint"]["model_safetensors_sha256"] = None
    args["build"]["llama_cpp"]["commit"] = None
    args["parity"]["files"][0]["cosine"]["min_id"] = None
    args["fingerprint"]["llama_server"]["asset"]["os"] = None
    args["fingerprint"]["files"][0]["min_probe"] = None
    args["benchmark"]["fingerprint_cuda"]["F16"]["min_probe"] = None
    args["benchmark"]["run"]["F16"]["server"]["prompt_limit"] = None

    page = report.render(**args)

    assert "None" not in page


# ---- hand-made inputs full of nulls ----


def null_leaves(data):
    """Every scalar (number, string, bool) replaced by None; structure kept."""
    if isinstance(data, dict):
        return {k: null_leaves(v) for k, v in data.items()}
    if isinstance(data, list):
        return [null_leaves(v) for v in data]
    return None


def null_objects(data):
    """Every nested object and list replaced by None at the first level below the top."""
    return {k: (None if isinstance(v, dict | list) else v) for k, v in data.items()}


@pytest.mark.parametrize("nullify", [null_leaves, null_objects])
def test_the_report_renders_null_filled_inputs_as_not_recorded(tmp_path, nullify):
    args = inputs(tmp_path)
    for key in ("build", "parity", "fingerprint", "benchmark"):
        args[key] = nullify(args[key])

    page = report.render(**args)

    assert "None" not in page
    assert "not recorded" in page


def test_every_printed_input_value_is_escaped_and_odd_shapes_do_not_crash(tmp_path):
    args = inputs(tmp_path)
    evil = "<script>x</script>"
    args["parity"]["files"][0]["thresholds"]["min_cosine"] = evil
    args["parity"]["files"][0]["quant"] = evil
    args["benchmark"]["decision"]["reason"] = evil
    args["benchmark"]["rule"] = evil
    args["benchmark"]["backend_split"]["F16"]["backend"] = ["not", "hashable"]
    args["benchmark"]["backend_split"]["F16"]["gpu_layers"] = {"odd": 1}
    args["benchmark"]["backend_split"]["Q8_0"]["extra_flags"] = [evil]
    args["benchmark"]["run"]["Q8_0"]["server"]["token_count_mismatch_ids"] = "oops"
    args["fingerprint"]["llama_server"]["asset"]["os"] = evil
    args["build"]["files"].append({"name": evil, "size": 1, "sha256": "x"})  # no kind

    page = report.render(**args)

    assert "<script>" not in page
    s = section(page, "Build")
    assert "&lt;script&gt;" not in s  # an entry without kind is not a model file
    assert "not recorded" in section(page, "Input cap: 32767 tokens")


def test_equal_layer_counts_compare_equal_whatever_the_number_type(tmp_path):
    args = inputs(tmp_path)
    args["benchmark"]["backend_split"]["F16"]["gpu_layers"] = 28
    args["benchmark"]["backend_split"]["Q8_0"]["gpu_layers"] = 28.0

    s = section(report.render(**args), "Benchmark backend")

    assert "the layer split was the same" in s


def test_28_and_28_0_are_the_same_everywhere_in_the_backend_section(tmp_path):
    args = inputs(tmp_path)
    split = args["benchmark"]["backend_split"]
    split["F16"].update(gpu_layers=28, total_layers=29)
    split["Q8_0"].update(gpu_layers=28.0, total_layers=29.0)

    s = section(report.render(**args), "Benchmark backend")

    assert "the layer split was the same" in s
    assert "not recorded for every file" not in s
    assert "28 of 29" in s


def test_layer_values_never_crash_or_merge_different_big_numbers(tmp_path):
    args = inputs(tmp_path)
    split = args["benchmark"]["backend_split"]
    split["F16"]["gpu_layers"] = 10**400  # too big for a float
    split["Q8_0"]["gpu_layers"] = 10**400 + 1

    s = section(report.render(**args), "Benchmark backend")

    assert "the layer split was not" in s
