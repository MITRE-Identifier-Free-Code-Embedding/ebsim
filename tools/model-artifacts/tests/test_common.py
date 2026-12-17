import json
import subprocess

import pytest

from model_artifacts import common
from model_artifacts.common import (
    QUANTS,
    ArtifactError,
    check_out_dir,
    find_one,
    model_entries,
    read_json,
    write_json_atomic,
)


def manifest(*quants):
    files = [
        {"name": f"m-{q}.gguf", "kind": "model", "quant": q, "size": 1, "sha256": "a" * 64}
        for q in quants
    ]
    files.append({"name": "server.zip", "kind": "server", "quant": None})
    return {"files": files}


# ---- model_entries ----


def test_model_entries_takes_both_files_in_quant_order():
    assert [e["quant"] for e in model_entries(manifest("Q8_0", "F16"))] == list(QUANTS)


def test_model_entries_refuses_a_manifest_without_model_files():
    with pytest.raises(ArtifactError, match="F16, Q8_0"):
        model_entries(manifest())


@pytest.mark.parametrize(("present", "missing"), [("F16", "Q8_0"), ("Q8_0", "F16")])
def test_model_entries_refuses_a_missing_quantization(present, missing):
    with pytest.raises(ArtifactError, match=f"missing {missing}"):
        model_entries(manifest(present))


def test_model_entries_refuses_unknown_and_duplicate_quantizations():
    with pytest.raises(ArtifactError, match="Q4_K_M"):
        model_entries(manifest("F16", "Q8_0", "Q4_K_M"))
    with pytest.raises(ArtifactError, match="more than once"):
        model_entries(manifest("F16", "Q8_0", "F16"))


def test_model_entries_names_the_source_and_no_particular_command():
    with pytest.raises(ArtifactError) as err:
        model_entries(manifest("F16"), source="manifest.json")

    assert "manifest.json" in str(err.value)
    assert "parity" not in str(err.value)


# ---- JSON ----


def test_write_json_atomic_writes_through_a_part_file(tmp_path):
    path = tmp_path / "a.json"

    write_json_atomic(path, {"a": 1}, indent=1)

    assert json.loads(path.read_text("utf-8")) == {"a": 1}
    assert not (tmp_path / "a.json.part").exists()


def test_read_json_reports_a_missing_or_broken_file(tmp_path):
    with pytest.raises(ArtifactError, match="no "):
        read_json(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{", "utf-8")
    with pytest.raises(ArtifactError, match="not valid JSON"):
        read_json(tmp_path / "bad.json")


# ---- files ----


def test_find_one_needs_exactly_one_match(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "llama-server").write_text("x")

    assert find_one(tmp_path, "llama-server") == tmp_path / "a" / "llama-server"
    (tmp_path / "llama-server").write_text("y")
    with pytest.raises(ArtifactError, match="found 2"):
        find_one(tmp_path, "llama-server")


def test_check_out_dir_refuses_a_tracked_folder(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)

    with pytest.raises(ArtifactError, match="not ignored by git"):
        check_out_dir(tmp_path / "out")
    (tmp_path / ".gitignore").write_text("out/\n")
    check_out_dir(tmp_path / "out")


def test_every_command_error_is_an_artifact_error():
    from model_artifacts import (
        benchmark,
        build,
        corpus,
        finalize,
        fingerprint_ref,
        parity,
        release,
        report,
    )

    for cls in (
        benchmark.BenchmarkError,
        build.BuildError,
        corpus.CorpusError,
        finalize.FinalizeError,
        fingerprint_ref.FingerprintError,
        parity.ParityError,
        release.ReleaseError,
        report.ReportError,
    ):
        assert issubclass(cls, common.ArtifactError), cls


def test_console_scripts_carry_the_toolkit_prefix():
    import tomllib

    from model_artifacts.build import PROJECT_DIR

    scripts = tomllib.loads((PROJECT_DIR / "pyproject.toml").read_text())["project"]["scripts"]

    assert set(scripts) == {
        f"ma-{c}"
        for c in (
            "build",
            "corpus",
            "parity",
            "fingerprint",
            "benchmark",
            "finalize",
            "report",
            "release",
        )
    }


def test_write_json_atomic_stores_non_finite_numbers_as_null(tmp_path):
    path = tmp_path / "a.json"

    write_json_atomic(
        path, {"a": float("nan"), "b": [1.0, float("inf")], "c": {"d": -float("inf")}}
    )

    text = path.read_text("utf-8")
    assert "NaN" not in text and "Infinity" not in text
    assert json.loads(text) == {"a": None, "b": [1.0, None], "c": {"d": None}}
