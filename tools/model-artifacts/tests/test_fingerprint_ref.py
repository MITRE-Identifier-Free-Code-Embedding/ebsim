import json
import math
from unittest.mock import MagicMock

import numpy as np
import pytest
from artifact_fixtures import CHECKPOINT_SHA, write_ggufs
from artifact_fixtures import build_manifest as make_build_manifest

from model_artifacts import fingerprint_ref as fr
from model_artifacts.manifest import FileEntry, Fingerprint, Manifest, ModelInfo, validate

DIM = 8


def unit_rows(n: int, dim: int = DIM, seed: int = 0) -> np.ndarray:
    v = np.random.default_rng(seed).standard_normal((n, dim))
    return v / np.linalg.norm(v, axis=1, keepdims=True)


def tilted(ref: np.ndarray, cosine: float, seed: int = 1) -> np.ndarray:
    """Rows whose cosine to the matching ``ref`` row is exactly ``cosine``."""
    noise = np.random.default_rng(seed).standard_normal(ref.shape)
    noise -= np.sum(noise * ref, axis=1, keepdims=True) * ref
    noise /= np.linalg.norm(noise, axis=1, keepdims=True)
    return cosine * ref + math.sqrt(1.0 - cosine * cosine) * noise


def probes_file(tmp_path, probes):
    path = tmp_path / "probes.json"
    path.write_text(json.dumps({"description": "x", "probes": probes}), encoding="utf-8")
    return path


SIXTEEN = [f"int f{i}(void)\n{{\n  return {i};\n}}" for i in range(16)]


# ---- probes ----


def test_committed_probes_are_sixteen_unique_trimmed_snippets():
    probes = fr.load_probes(fr.PROBES_PATH)

    assert len(probes) == fr.PROBE_COUNT == 16
    assert len(set(probes)) == 16
    assert all(p == p.strip() and p for p in probes)


def test_load_probes_accepts_sixteen_trimmed(tmp_path):
    assert fr.load_probes(probes_file(tmp_path, SIXTEEN)) == SIXTEEN


@pytest.mark.parametrize(
    ("probes", "message"),
    [
        (SIXTEEN[:15], "16 probes"),
        ([*SIXTEEN, "int g(void) { return 0; }"], "16 probes"),
        ([*SIXTEEN[:15], SIXTEEN[0]], "repeated"),
        ([*SIXTEEN[:15], ""], "empty"),
        ([*SIXTEEN[:15], "\nint g(void) { return 0; }\n\n"], "trimmed"),
        ([*SIXTEEN[:15], " int g(void) { return 0; }"], "trimmed"),
        ([*SIXTEEN[:15], 7], "string"),
    ],
)
def test_load_probes_refuses_bad_files(tmp_path, probes, message):
    with pytest.raises(fr.FingerprintError, match=message):
        fr.load_probes(probes_file(tmp_path, probes))


def test_load_probes_refuses_a_file_without_a_probe_list(tmp_path):
    path = tmp_path / "probes.json"
    path.write_text(json.dumps(SIXTEEN), encoding="utf-8")

    with pytest.raises(fr.FingerprintError, match="probes"):
        fr.load_probes(path)


# ---- stored vectors ----


def test_float32_values_round_trip_exactly_and_stay_short():
    vectors = unit_rows(4, 64).astype(np.float32)

    stored = fr.to_float32_lists(vectors)

    assert np.array_equal(np.asarray(stored, dtype=np.float32), vectors)
    # Shortest float32 repr, not the 17-digit float64 expansion of the float32 value.
    assert max(len(repr(x)) for row in stored for x in row) <= 16
    assert all(type(x) is float for row in stored for x in row)


def test_float32_lists_refuse_non_finite_values():
    with pytest.raises(fr.FingerprintError, match="finite"):
        fr.to_float32_lists(np.array([[0.5, np.nan]], dtype=np.float32))


def test_fingerprint_section_matches_the_manifest_schema():
    vectors = fr.to_float32_lists(unit_rows(16))

    section = fr.fingerprint_section(SIXTEEN, vectors, dimension=DIM)

    assert section == {"probes": SIXTEEN, "vectors": vectors, "threshold": 0.995}
    manifest = Manifest(
        schema_version=1,
        model=ModelInfo("m", DIM, "last", True, 32768),
        llama_cpp_tag="b1",
        gguf_version="0.1",
        files=[FileEntry("m.gguf", "model", "gguf", "F16", 1, "0" * 64)],
        fingerprint=Fingerprint(**section),
        default_model_file="m.gguf",
    )
    validate(manifest)


def test_fingerprint_section_refuses_wrong_counts_and_dimensions():
    with pytest.raises(fr.FingerprintError, match="vectors for 16 probes"):
        fr.fingerprint_section(SIXTEEN, fr.to_float32_lists(unit_rows(15)), dimension=DIM)
    with pytest.raises(fr.FingerprintError, match="dimension"):
        fr.fingerprint_section(SIXTEEN, fr.to_float32_lists(unit_rows(16, 4)), dimension=DIM)


def test_fingerprint_threshold_is_the_lead_decided_0_995():
    # Lowered from 0.999: Q8_0 measured 0.99911 on a hybrid CUDA+CPU llama-server.
    assert fr.THRESHOLD == 0.995


# ---- checks ----


def test_check_file_passes_at_0_996_with_equal_token_counts():
    ref = unit_rows(16)

    result = fr.check_file("Q8_0", ref.tolist(), tilted(ref, 0.996).tolist(), [5] * 16, [5] * 16)

    assert result["quant"] == "Q8_0"
    assert result["passed"]
    assert result["failures"] == []
    assert result["min_cosine"] == pytest.approx(0.996)
    assert len(result["per_probe"]) == 16


def test_check_file_fails_at_0_994_on_one_probe():
    ref = unit_rows(16)
    cand = tilted(ref, 0.9995)
    cand[3] = tilted(ref[3:4], 0.994)[0]

    result = fr.check_file("F16", ref.tolist(), cand.tolist(), [5] * 16, [5] * 16)

    assert not result["passed"]
    assert result["min_cosine"] == pytest.approx(0.994)
    assert result["min_probe"] == 3
    assert "0.995" in result["failures"][0]


def test_check_file_fails_when_the_server_tokenizes_a_probe_differently():
    ref = unit_rows(16)
    server_tokens = [5] * 16
    server_tokens[7] = 6

    result = fr.check_file("F16", ref.tolist(), ref.tolist(), [5] * 16, server_tokens)

    assert not result["passed"]
    assert result["token_count_mismatches"] == [7]
    assert "token" in result["failures"][0]


def test_other_model_with_another_dimension_is_rejected_by_the_dimension_check():
    ref = unit_rows(16, 1024)
    other = unit_rows(16, 384, seed=5)

    result = fr.check_other_model("mini", ref.tolist(), other.tolist())

    assert result["model"] == "mini"
    assert result["dimension"] == 384
    assert result["matched"] is False
    assert "vector dimension differs" in result["rejected"]
    assert result["min_cosine"] is None


def test_other_model_with_the_same_dimension_is_compared_by_cosine():
    ref = unit_rows(16)

    far = fr.check_other_model("far", ref.tolist(), tilted(ref, 0.8).tolist())
    near = fr.check_other_model("near", ref.tolist(), tilted(ref, 0.9999).tolist())

    assert far["matched"] is False
    assert far["rejected"] is None
    assert far["min_cosine"] == pytest.approx(0.8)
    assert near["matched"] is True


def _file(quant: str, passed: bool = True) -> dict:
    return {"quant": quant, "passed": passed}


@pytest.mark.parametrize(
    ("files", "others", "expected"),
    [
        ([_file("F16"), _file("Q8_0")], [], True),
        ([_file("F16"), _file("Q8_0")], [{"matched": False}], True),
        ([_file("F16"), _file("Q8_0")], [{"matched": True}], False),
        ([_file("F16"), _file("Q8_0", passed=False)], [], False),
        ([_file("F16")], [], False),
        ([_file("Q8_0")], [], False),
        ([], [], False),
        ([_file("F16"), _file("F16")], [], False),
    ],
)
def test_overall_passed_needs_both_files_matching_and_no_other_model(files, others, expected):
    assert fr.overall_passed(files, others) is expected


# ---- manifest ----


def build_manifest() -> dict:
    return {
        "schema_version": 1,
        "partial": True,
        "model": {"id": "m", "dimension": DIM},
        "files": [],
    }


def test_the_fingerprint_lives_only_in_fingerprint_json():
    # finalize reads fingerprint.json; a second copy in build-manifest.json would be dead weight.
    assert not hasattr(fr, "with_fingerprint")


def test_fingerprint_passes_the_parts_library_path_for_each_model(tmp_path, monkeypatch):
    manifest = make_build_manifest(write_ggufs(tmp_path))
    (tmp_path / "build-manifest.json").write_text(json.dumps(manifest))
    ns = fr.parse_args(["--checkpoint", str(tmp_path), "--out", str(tmp_path)])
    probes = fr.load_probes(ns.probes)
    rows = unit_rows(len(probes), manifest["model"]["dimension"])
    sha256_file = fr.sha256_file
    monkeypatch.setattr(
        fr,
        "sha256_file",
        lambda path: CHECKPOINT_SHA if path.name == "model.safetensors" else sha256_file(path),
    )
    monkeypatch.setattr(fr, "reference_embed", lambda *_: (rows, [1] * len(probes), {}))
    folders = [tmp_path / "cudart"]
    server_bin = tmp_path / "llama-server"
    monkeypatch.setattr(fr, "pinned_server", lambda *_: (server_bin, {}, folders))
    launcher = MagicMock()
    server = launcher.return_value.__enter__.return_value
    server.embed.side_effect = [(row, 1) for row in rows.tolist()] * len(manifest["files"])
    monkeypatch.setattr(fr, "LlamaServer", launcher)

    result = fr.run(ns)

    assert result["passed"]
    assert launcher.call_count == len(manifest["files"])
    for call, entry in zip(launcher.call_args_list, manifest["files"], strict=True):
        assert call.args[:2] == (server_bin, tmp_path / entry["name"])
        assert call.kwargs["library_path"] == folders


def test_main_exits_2_on_an_environment_error(tmp_path, monkeypatch, capsys):
    def boom(ns):
        raise fr.FingerprintError("no build-manifest.json")

    monkeypatch.setattr(fr, "run", boom)

    code = fr.main(["--checkpoint", str(tmp_path), "--out", str(tmp_path)])

    assert code == 2
    assert "no build-manifest.json" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_main_exits_2_on_an_unexpected_exception(tmp_path, monkeypatch):
    def boom(ns):
        raise KeyError("model")

    monkeypatch.setattr(fr, "run", boom)

    assert fr.main(["--checkpoint", str(tmp_path), "--out", str(tmp_path)]) == 2


@pytest.mark.parametrize(("passed", "code"), [(True, 0), (False, 1)])
def test_main_exit_code_follows_the_verdict(tmp_path, monkeypatch, passed, code):
    monkeypatch.setattr(fr, "run", lambda ns: {"passed": passed})

    assert fr.main(["--checkpoint", str(tmp_path), "--out", str(tmp_path)]) == code


def test_parse_args_defaults_build_out_to_out(tmp_path):
    ns = fr.parse_args(["--checkpoint", "c", "--out", str(tmp_path)])

    assert ns.build_out is None
    assert ns.other_model == []
    assert ns.probes == fr.PROBES_PATH


def test_parse_args_collects_other_models():
    ns = fr.parse_args(["--checkpoint", "c", "--other-model", "a", "--other-model", "b"])

    assert ns.other_model == ["a", "b"]


def test_check_file_fails_on_a_null_probe_value_from_the_server():
    ref = unit_rows(16)
    cand = ref.tolist()
    cand[4][0] = None

    result = fr.check_file("Q8_0", ref.tolist(), cand, [5] * 16, [5] * 16)

    assert not result["passed"]
    assert result["min_probe"] == 4
    assert math.isnan(result["min_cosine"])


def test_a_non_finite_minimum_is_reported_as_not_finite():
    ref = unit_rows(16)
    cand = ref.tolist()
    cand[2] = [float("nan")] * DIM

    result = fr.check_file("F16", ref.tolist(), cand, [5] * 16, [5] * 16)

    assert "not finite" in result["failures"][0]
    assert "nan is below" not in result["failures"][0]
